import React, { memo, useEffect, useMemo, useRef, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { useReducedMotion } from '../hooks/usePWA';
import type { CountryAnalyticsItem, EventAction, SecurityEvent, VpsServer } from '../types/security';
import { getWorldBordersMesh, getWorldCountriesGeoJson } from '../utils/worldGeo';

const COLOR: Record<EventAction, string> = {
  blocked: '#ff5a76',
  suspicious: '#ffb020',
  allowed: '#10d9a0',
  info: '#38bdf8',
};
const MAX_ARCS = 14;
const FRAME_MS = 1000 / 30;

interface Arc {
  id: string;
  x0: number;
  y0: number;
  cx: number;
  cy: number;
  x1: number;
  y1: number;
  color: string;
  start: number;
  life: number;
}

const placed = (event: SecurityEvent) =>
  event.geo.hasLocation !== false &&
  event.geo.countryCode !== 'XX' &&
  (event.geo.latitude !== 0 || event.geo.longitude !== 0);

/** Mixes land into heat red; `t` runs from 0 to 1. */
function heat(t: number): string {
  const mix = (a: number, b: number) => Math.round(a + (b - a) * t);
  return `rgb(${mix(27, 158)},${mix(48, 40)},${mix(84, 74)})`;
}

/**
 * Built for TV boxes: the world is painted once onto its own canvas and only
 * repainted when the numbers change. The layer above animates at 30 frames a
 * second while attacks are arriving and stops completely in between.
 */
export const TvMap = memo(function TvMap({
  countries,
  servers,
  events,
}: {
  countries: CountryAnalyticsItem[];
  servers: VpsServer[];
  events: SecurityEvent[];
}) {
  const boxRef = useRef<HTMLDivElement>(null);
  const worldRef = useRef<HTMLCanvasElement>(null);
  const liveRef = useRef<HTMLCanvasElement>(null);
  const arcs = useRef<Arc[]>([]);
  const seen = useRef<string | null>(null);
  const frame = useRef(0);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const reducedMotion = useReducedMotion();

  useEffect(() => {
    const box = boxRef.current;
    if (!box) return;
    const measure = () => setSize({ w: box.clientWidth, h: box.clientHeight });
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(box);
    return () => observer.disconnect();
  }, []);

  const projection = useMemo(
    () =>
      size.w > 0 && size.h > 0
        ? geoNaturalEarth1().fitExtent(
            [
              [8, 8],
              [size.w - 8, size.h * 0.93],
            ],
            getWorldCountriesGeoJson()
          )
        : null,
    [size]
  );

  useEffect(() => {
    const canvas = worldRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx || !projection) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    canvas.width = Math.round(size.w * dpr);
    canvas.height = Math.round(size.h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const path = geoPath(projection, ctx);
    const totals = new Map(countries.map((c) => [c.isoNumeric, c.totalEvents]));
    const top = Math.max(1, ...countries.map((c) => c.totalEvents));
    for (const country of getWorldCountriesGeoJson().features) {
      const total = totals.get(country.properties.isoNumeric) ?? 0;
      ctx.beginPath();
      path(country);
      ctx.fillStyle = total > 0 ? heat(0.25 + 0.75 * Math.sqrt(total / top)) : heat(0);
      ctx.fill();
    }
    ctx.beginPath();
    path(getWorldBordersMesh());
    ctx.strokeStyle = '#0b1428';
    ctx.lineWidth = 0.7;
    ctx.stroke();

    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
    const labels: Array<[number, number, number, number]> = [];
    ctx.font = `600 ${rem * 0.8}px "JetBrains Mono", monospace`;
    ctx.textBaseline = 'middle';
    for (const server of servers) {
      const point = projection([server.longitude, server.latitude]);
      if (!point) continue;
      const [x, y] = point;
      ctx.beginPath();
      ctx.arc(x, y, rem * 0.32, 0, Math.PI * 2);
      ctx.fillStyle = server.status === 'online' ? '#22d3ee' : '#ffb020';
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = '#060913';
      ctx.stroke();
      // Names that would sit on top of another one are left out.
      const width = ctx.measureText(server.name).width;
      const left = x + rem * 0.6 + width > size.w ? x - rem * 0.6 - width : x + rem * 0.6;
      const half = rem * 0.6;
      if (labels.some(([l, t, r, b]) => left < r && left + width > l && y - half < b && y + half > t)) continue;
      labels.push([left, y - half, left + width, y + half]);
      ctx.lineWidth = 4;
      ctx.strokeText(server.name, left, y);
      ctx.fillStyle = '#e2f5ff';
      ctx.fillText(server.name, left, y);
    }
  }, [projection, size, countries, servers]);

  useEffect(() => {
    const canvas = liveRef.current;
    if (!canvas) return;
    canvas.width = size.w;
    canvas.height = size.h;
    arcs.current = [];
    seen.current = null;
  }, [size]);

  useEffect(() => {
    const ctx = liveRef.current?.getContext('2d');
    if (!ctx || !projection || events.length === 0) return;

    const fresh: SecurityEvent[] = [];
    for (const event of events) {
      if (event.id === seen.current || fresh.length >= (seen.current ? 5 : 8)) break;
      if (placed(event)) fresh.push(event);
    }
    seen.current = events[0].id;
    const now = performance.now();
    for (const [index, event] of fresh.entries()) {
      const from = projection([event.geo.longitude, event.geo.latitude]);
      const to = projection([event.vpsLocation.longitude, event.vpsLocation.latitude]);
      if (!from || !to) continue;
      const lift = Math.min(size.h * 0.3, Math.hypot(to[0] - from[0], to[1] - from[1]) * 0.3);
      arcs.current.push({
        id: event.id,
        x0: from[0],
        y0: from[1],
        cx: (from[0] + to[0]) / 2,
        cy: (from[1] + to[1]) / 2 - lift,
        x1: to[0],
        y1: to[1],
        color: COLOR[event.action],
        start: now + index * 180,
        life: 2600,
      });
    }
    arcs.current = arcs.current.slice(-MAX_ARCS);

    const paint = (time: number) => {
      ctx.clearRect(0, 0, size.w, size.h);
      ctx.lineCap = 'round';
      for (const arc of arcs.current) {
        const t = reducedMotion ? 0.7 : (time - arc.start) / arc.life;
        if (t < 0 || t > 1) continue;
        const head = Math.min(1, t / 0.7);
        const fade = t > 0.7 ? 1 - (t - 0.7) / 0.3 : 1;
        // The part of the curve travelled so far (de Casteljau split).
        const mx = arc.x0 + (arc.cx - arc.x0) * head;
        const my = arc.y0 + (arc.cy - arc.y0) * head;
        const nx = arc.cx + (arc.x1 - arc.cx) * head;
        const ny = arc.cy + (arc.y1 - arc.cy) * head;
        const hx = mx + (nx - mx) * head;
        const hy = my + (ny - my) * head;
        ctx.globalAlpha = reducedMotion ? 0.8 : fade;
        ctx.strokeStyle = arc.color;
        ctx.fillStyle = arc.color;
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        ctx.moveTo(arc.x0, arc.y0);
        ctx.quadraticCurveTo(mx, my, hx, hy);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(arc.x0, arc.y0, 3.5, 0, Math.PI * 2);
        ctx.arc(hx, hy, 4, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    };

    if (reducedMotion) {
      paint(now);
      return;
    }
    if (frame.current) return; // already running; it picks up the new arcs
    let last = 0;
    const tick = (time: number) => {
      if (time - last >= FRAME_MS - 2) {
        last = time;
        arcs.current = arcs.current.filter((arc) => time - arc.start < arc.life);
        paint(time);
      }
      frame.current = arcs.current.length > 0 ? requestAnimationFrame(tick) : 0;
    };
    frame.current = requestAnimationFrame(tick);
  }, [events, projection, reducedMotion, size]);

  useEffect(
    () => () => {
      cancelAnimationFrame(frame.current);
      frame.current = 0;
    },
    [projection, size, reducedMotion]
  );

  return (
    <div ref={boxRef} className="tv-map" role="img" aria-label="World map of where traffic comes from">
      <canvas ref={worldRef} />
      <canvas ref={liveRef} />
    </div>
  );
});
