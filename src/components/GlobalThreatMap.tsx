import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { select } from 'd3-selection';
import { zoom, zoomIdentity, type ZoomBehavior, type ZoomTransform } from 'd3-zoom';
import {
  Flame,
  Gauge,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RotateCcw,
  Search,
  SlidersHorizontal,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { useApp } from '../context/AppContext';
import { useReducedMotion } from '../hooks/usePWA';
import type { CountryAnalyticsItem, EventAction, SecurityEvent } from '../types/security';
import {
  actionColorClass,
  actionLabel,
  countryCodeToFlag,
  formatCompactNumber,
  formatRelativeTime,
  maskIp,
  maskLocation,
} from '../utils/format';
import { getWorldBordersMesh, getWorldCountriesGeoJson } from '../utils/worldGeo';

interface GlobalThreatMapProps {
  countryStats: CountryAnalyticsItem[];
  heightClass?: string;
  expandedMode?: boolean;
}

interface AnimatedArc {
  id: string;
  from: [number, number]; // [lng, lat]
  to: [number, number];   // [lng, lat]
  action: EventAction;
  createdAt: number;
  durationMs: number;
  event: SecurityEvent;
}

interface InspectedTarget {
  countryCode: string;
  countryName: string;
  isoNumeric: string;
  city: string;
  ip: string;
  asn: string;
  isp: string;
  observedEvents: number;
  targetedPorts: number[];
  targetedVps: string;
  lastObserved: string;
  classification: string;
  action: EventAction;
}

interface HoverInfo {
  name: string;
  events: number;
  blocked: number;
  x: number;
  y: number;
}

// Cybersecurity Threat Map Palette
const MAP_COLORS = {
  ocean: '#080F20',
  land: '#1B3054',
  border: '#36547D',
  activeHighlight: '#8B2345',
  blocked: '#FF355D',
  suspicious: '#FFB020',
  allowed: '#10D9A0',
  vps: '#00D4FF',
} as const;

const ACTION_STYLE: Record<EventAction, { stroke: string; glow: string }> = {
  blocked: { stroke: MAP_COLORS.blocked, glow: 'rgba(255, 53, 93, 0.55)' },
  suspicious: { stroke: MAP_COLORS.suspicious, glow: 'rgba(255, 176, 32, 0.55)' },
  allowed: { stroke: MAP_COLORS.allowed, glow: 'rgba(16, 217, 160, 0.50)' },
  info: { stroke: MAP_COLORS.vps, glow: 'rgba(0, 212, 255, 0.45)' },
};

const MAX_ACTIVE_ARCS = 28;

function lerpHex(hexA: string, hexB: string, t: number): string {
  const clamped = Math.max(0, Math.min(1, t));
  const a = parseInt(hexA.slice(1), 16);
  const b = parseInt(hexB.slice(1), 16);
  const ar = (a >> 16) & 255;
  const ag = (a >> 8) & 255;
  const ab = a & 255;
  const br = (b >> 16) & 255;
  const bg = (b >> 8) & 255;
  const bb = b & 255;
  const r = Math.round(ar + (br - ar) * clamped);
  const g = Math.round(ag + (bg - ag) * clamped);
  const bl = Math.round(ab + (bb - ab) * clamped);
  return `rgb(${r}, ${g}, ${bl})`;
}

function hasRenderableGeo(event: SecurityEvent): boolean {
  const geo = event.geo;
  if (!geo || geo.hasLocation === false) return false;
  if (!geo.countryCode || geo.countryCode === 'XX') return false;
  if (!Number.isFinite(geo.latitude) || !Number.isFinite(geo.longitude)) return false;
  return geo.latitude !== 0 || geo.longitude !== 0;
}

export const GlobalThreatMap: React.FC<GlobalThreatMapProps> = ({
  countryStats,
  heightClass = 'h-[300px] sm:h-[380px] md:h-[520px] lg:h-[600px] xl:h-[640px]',
  expandedMode = false,
}) => {
  const {
    servers,
    selectedServerId,
    liveEvents,
    totalStreamEvents,
    settings,
    updateSettings,
    investigateIp,
  } = useApp();
  const reducedMotion = useReducedMotion();

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const zoomBehaviorRef = useRef<ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const [size, setSize] = useState<{ width: number; height: number }>({ width: 1100, height: 580 });
  const [zoomTransform, setZoomTransform] = useState<ZoomTransform>(zoomIdentity);
  const zoomTransformRef = useRef<ZoomTransform>(zoomIdentity);

  const [showBlocked, setShowBlocked] = useState(true);
  const [showSuspicious, setShowSuspicious] = useState(true);
  const [showAllowed, setShowAllowed] = useState(true);
  const [showHeatmap, setShowHeatmap] = useState(true);
  const [paused, setPaused] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [mobileControlsOpen, setMobileControlsOpen] = useState(false);
  const [inspected, setInspected] = useState<InspectedTarget | null>(null);
  const [hoveredCountryIso, setHoveredCountryIso] = useState<string | null>(null);
  const [hoverInfo, setHoverInfo] = useState<HoverInfo | null>(null);

  const arcsRef = useRef<AnimatedArc[]>([]);
  const lastSeenEventIdRef = useRef<string | null>(null);

  const filtersRef = useRef({
    showBlocked,
    showSuspicious,
    showAllowed,
    paused,
    speed: settings.mapAnimationSpeed,
    reducedMotion,
  });
  filtersRef.current = {
    showBlocked,
    showSuspicious,
    showAllowed,
    paused,
    speed: settings.mapAnimationSpeed,
    reducedMotion,
  };

  // Load locally bundled Natural Earth country polygons & borders once
  const countriesGeo = useMemo(() => getWorldCountriesGeoJson(), []);
  const bordersMesh = useMemo(() => getWorldBordersMesh(), []);
  const graticuleGeo = useMemo(() => geoGraticule10(), []);

  // Measure viewport reliably on resize and fullscreen transitions
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const updateSize = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setSize({ width: Math.round(rect.width), height: Math.round(rect.height) });
      }
    };
    updateSize();
    const ro = new ResizeObserver(updateSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, [isFullscreen]);

  // Fit Natural Earth projection precisely to viewport dimensions
  const projection = useMemo(() => {
    const compact = size.width < 520;
    const padX = compact ? Math.max(4, size.width * 0.01) : Math.max(14, size.width * 0.02);
    const padY = compact ? Math.max(4, size.height * 0.01) : Math.max(18, size.height * 0.035);
    return geoNaturalEarth1().fitExtent(
      [
        [padX, padY],
        [Math.max(padX + 100, size.width - padX), Math.max(padY + 100, size.height - padY)],
      ],
      countriesGeo
    );
  }, [countriesGeo, size.width, size.height]);

  const projectionRef = useRef(projection);
  projectionRef.current = projection;

  const pathGenerator = useMemo(() => geoPath(projection), [projection]);

  // Precompute SVG path strings whenever container size changes
  const countryPaths = useMemo(() => {
    return countriesGeo.features.map((feat) => ({
      featureKey: feat.properties.featureKey,
      isoNumeric: feat.properties.isoNumeric,
      name: feat.properties.name,
      d: pathGenerator(feat) || '',
    }));
  }, [countriesGeo, pathGenerator]);

  const bordersPathD = useMemo(() => pathGenerator(bordersMesh) || '', [bordersMesh, pathGenerator]);
  const graticulePathD = useMemo(() => pathGenerator(graticuleGeo) || '', [graticuleGeo, pathGenerator]);

  // Configure smooth d3-zoom pan & zoom on SVG element
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const behavior = zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 8])
      .translateExtent([
        [-size.width * 0.35, -size.height * 0.35],
        [size.width * 1.35, size.height * 1.35],
      ])
      .on('zoom', (event) => {
        zoomTransformRef.current = event.transform;
        setZoomTransform(event.transform);
      });

    zoomBehaviorRef.current = behavior;
    select(svgEl).call(behavior);

    return () => {
      select(svgEl).on('.zoom', null);
    };
  }, [size.width, size.height]);

  // Lookup map of country metrics by ISO numeric ID
  const countryByIso = useMemo(() => {
    const map = new Map<string, CountryAnalyticsItem>();
    countryStats.forEach((c) => map.set(c.isoNumeric, c));
    return map;
  }, [countryStats]);

  const maxCountryEvents = useMemo(
    () => Math.max(1, ...countryStats.map((c) => c.totalEvents)),
    [countryStats]
  );

  const visibleServers = useMemo(() => {
    if (selectedServerId === 'all') return servers;
    return servers.filter((s) => s.id === selectedServerId);
  }, [servers, selectedServerId]);

  const visibleServersRef = useRef(visibleServers);
  visibleServersRef.current = visibleServers;

  // Deduplicated recent source locations for glowing source markers & click hit targets
  const sourceMarkers = useMemo(() => {
    const dedup = new Map<string, SecurityEvent>();
    for (const ev of liveEvents) {
      if (selectedServerId !== 'all' && ev.vpsId !== selectedServerId) continue;
      if (!hasRenderableGeo(ev)) continue;
      if (!dedup.has(ev.sourceIp)) {
        dedup.set(ev.sourceIp, ev);
      }
      if (dedup.size >= 28) break;
    }
    return [...dedup.values()];
  }, [liveEvents, selectedServerId]);

  const sourceMarkersRef = useRef(sourceMarkers);
  sourceMarkersRef.current = sourceMarkers;

  // Feed newly arrived live events into animated curved arc queue
  useEffect(() => {
    if (liveEvents.length === 0) return;

    const latest = liveEvents[0];
    if (!lastSeenEventIdRef.current) {
      const seedSlice = liveEvents
        .filter((e) => (selectedServerId === 'all' || e.vpsId === selectedServerId) && hasRenderableGeo(e))
        .slice(0, 14);
      const now = performance.now();
      arcsRef.current = seedSlice.map((ev, i) => ({
        id: ev.id,
        from: [ev.geo.longitude, ev.geo.latitude],
        to: [ev.vpsLocation.longitude, ev.vpsLocation.latitude],
        action: ev.action,
        createdAt: now - i * 210,
        durationMs: 2100 + (i % 4) * 320,
        event: ev,
      }));
      lastSeenEventIdRef.current = latest.id;
      return;
    }

    if (latest.id === lastSeenEventIdRef.current) return;

    const newItems: SecurityEvent[] = [];
    for (const ev of liveEvents) {
      if (ev.id === lastSeenEventIdRef.current) break;
      if ((selectedServerId === 'all' || ev.vpsId === selectedServerId) && hasRenderableGeo(ev)) {
        newItems.push(ev);
      }
      if (newItems.length >= 8) break;
    }
    lastSeenEventIdRef.current = latest.id;

    if (newItems.length > 0 && !filtersRef.current.paused) {
      const now = performance.now();
      const added: AnimatedArc[] = newItems.map((ev, idx) => ({
        id: ev.id,
        from: [ev.geo.longitude, ev.geo.latitude],
        to: [ev.vpsLocation.longitude, ev.vpsLocation.latitude],
        action: ev.action,
        createdAt: now + idx * 140,
        durationMs: 2050 + Math.random() * 750,
        event: ev,
      }));
      arcsRef.current = [...arcsRef.current, ...added].slice(-MAX_ACTIVE_ARCS);
    }
  }, [liveEvents, selectedServerId]);

  // 60fps High-DPI Canvas overlay perfectly synchronized with d3-geo projection + d3-zoom transform
  useEffect(() => {
    let rafId = 0;

    const projectScreen = (coords: [number, number]): [number, number] | null => {
      const base = projectionRef.current(coords);
      if (!base) return null;
      const t = zoomTransformRef.current;
      return [base[0] * t.k + t.x, base[1] * t.k + t.y];
    };

    const draw = (now: number) => {
      const canvas = canvasRef.current;
      if (canvas) {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const rect = canvas.getBoundingClientRect();
        const targetW = Math.max(1, Math.floor(rect.width * dpr));
        const targetH = Math.max(1, Math.floor(rect.height * dpr));
        if (canvas.width !== targetW || canvas.height !== targetH) {
          canvas.width = targetW;
          canvas.height = targetH;
        }

        const ctx = canvas.getContext('2d');
        if (ctx) {
          ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
          ctx.clearRect(0, 0, rect.width, rect.height);

          const {
            showBlocked: sb,
            showSuspicious: ss,
            showAllowed: sa,
            paused: isPaused,
            speed,
            reducedMotion: rm,
          } = filtersRef.current;

          // Automatic arc lifecycle cleanup to prevent memory growth
          if (!isPaused && !rm) {
            arcsRef.current = arcsRef.current.filter(
              (arc) => now - arc.createdAt < arc.durationMs / speed + 900
            );
          }

          // 1. Glowing source markers
          for (const src of sourceMarkersRef.current) {
            const visible =
              (src.action === 'blocked' && sb) ||
              (src.action === 'suspicious' && ss) ||
              ((src.action === 'allowed' || src.action === 'info') && sa);
            if (!visible) continue;

            const pt = projectScreen([src.geo.longitude, src.geo.latitude]);
            if (!pt) continue;
            if (pt[0] < -20 || pt[0] > rect.width + 20 || pt[1] < -20 || pt[1] > rect.height + 20) continue;

            const style = ACTION_STYLE[src.action];
            ctx.beginPath();
            ctx.arc(pt[0], pt[1], 7, 0, Math.PI * 2);
            ctx.fillStyle = style.glow;
            ctx.globalAlpha = 0.42;
            ctx.fill();

            ctx.globalAlpha = 0.95;
            ctx.beginPath();
            ctx.arc(pt[0], pt[1], 3.1, 0, Math.PI * 2);
            ctx.fillStyle = style.stroke;
            ctx.fill();
            ctx.strokeStyle = MAP_COLORS.ocean;
            ctx.lineWidth = 1;
            ctx.stroke();
            ctx.globalAlpha = 1;
          }

          // 2. Animated curved connection arcs & traveling particles
          for (const arc of arcsRef.current) {
            const visible =
              (arc.action === 'blocked' && sb) ||
              (arc.action === 'suspicious' && ss) ||
              ((arc.action === 'allowed' || arc.action === 'info') && sa);
            if (!visible) continue;

            const start = projectScreen(arc.from);
            const end = projectScreen(arc.to);
            if (!start || !end) continue;

            const dx = end[0] - start[0];
            const dy = end[1] - start[1];
            const dist = Math.hypot(dx, dy);
            if (dist < 4) continue;

            const midX = (start[0] + end[0]) / 2;
            const midY = (start[1] + end[1]) / 2;
            const lift = Math.min(140, dist * 0.25);
            const ctrlX = midX - (dy / dist) * (lift * 0.12);
            const ctrlY = midY - lift;

            const style = ACTION_STYLE[arc.action];
            const effectiveDuration = arc.durationMs / speed;
            const elapsed = rm ? effectiveDuration * 0.65 : Math.max(0, now - arc.createdAt);
            const rawT = Math.min(1, elapsed / effectiveDuration);
            const fadeOut =
              !rm && elapsed > effectiveDuration
                ? Math.max(0, 1 - (elapsed - effectiveDuration) / 850)
                : 1;
            if (fadeOut <= 0.02) continue;

            // Subtle full trajectory guide
            ctx.beginPath();
            ctx.moveTo(start[0], start[1]);
            ctx.quadraticCurveTo(ctrlX, ctrlY, end[0], end[1]);
            ctx.strokeStyle = style.stroke;
            ctx.globalAlpha = 0.2 * fadeOut;
            ctx.lineWidth = 1.15;
            ctx.stroke();

            // Glowing traveling trail segment
            const tailT = Math.max(0, rawT - 0.34);
            const steps = 18;
            ctx.beginPath();
            for (let s = 0; s <= steps; s++) {
              const t = tailT + ((rawT - tailT) * s) / steps;
              const inv = 1 - t;
              const px = inv * inv * start[0] + 2 * inv * t * ctrlX + t * t * end[0];
              const py = inv * inv * start[1] + 2 * inv * t * ctrlY + t * t * end[1];
              if (s === 0) ctx.moveTo(px, py);
              else ctx.lineTo(px, py);
            }
            ctx.strokeStyle = style.stroke;
            ctx.globalAlpha = 0.92 * fadeOut;
            ctx.lineWidth = 2.2;
            ctx.lineCap = 'round';
            ctx.stroke();

            // Bright traveling particle head
            const invHead = 1 - rawT;
            const hx = invHead * invHead * start[0] + 2 * invHead * rawT * ctrlX + rawT * rawT * end[0];
            const hy = invHead * invHead * start[1] + 2 * invHead * rawT * ctrlY + rawT * rawT * end[1];

            ctx.globalAlpha = 0.96 * fadeOut;
            ctx.beginPath();
            ctx.arc(hx, hy, 6.8, 0, Math.PI * 2);
            ctx.fillStyle = style.glow;
            ctx.fill();

            ctx.beginPath();
            ctx.arc(hx, hy, 2.8, 0, Math.PI * 2);
            ctx.fillStyle = '#FFFFFF';
            ctx.fill();

            // Source origin ripple
            if (rawT < 0.55 && !rm) {
              const rProg = rawT / 0.55;
              ctx.globalAlpha = (1 - rProg) * 0.72;
              ctx.beginPath();
              ctx.arc(start[0], start[1], 3 + rProg * 14, 0, Math.PI * 2);
              ctx.strokeStyle = style.stroke;
              ctx.lineWidth = 1.4;
              ctx.stroke();
            }

            // Target VPS impact ripple
            if (rawT >= 0.9 && !rm) {
              const impactProg = Math.min(1, (elapsed - effectiveDuration * 0.9) / 680);
              ctx.globalAlpha = (1 - impactProg) * 0.75;
              ctx.beginPath();
              ctx.arc(end[0], end[1], 4 + impactProg * 16, 0, Math.PI * 2);
              ctx.strokeStyle = style.stroke;
              ctx.lineWidth = 1.5;
              ctx.stroke();
            }

            ctx.globalAlpha = 1;
          }

          // 3. Pulsing Protected VPS destination markers (#00D4FF)
          const pulsePhase = (now * 0.0011) % 1;
          for (const srv of visibleServersRef.current) {
            const pt = projectScreen([srv.longitude, srv.latitude]);
            if (!pt) continue;
            if (pt[0] < -40 || pt[0] > rect.width + 40 || pt[1] < -40 || pt[1] > rect.height + 40) continue;

            // Outer ambient halo
            ctx.beginPath();
            ctx.arc(pt[0], pt[1], 12, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(0, 212, 255, 0.22)';
            ctx.fill();

            // Animated radar pulse ring
            if (!rm && !isPaused) {
              ctx.beginPath();
              ctx.arc(pt[0], pt[1], 6 + pulsePhase * 18, 0, Math.PI * 2);
              ctx.strokeStyle = `rgba(0, 212, 255, ${(1 - pulsePhase) * 0.65})`;
              ctx.lineWidth = 1.5;
              ctx.stroke();
            }

            // Crisp VPS core pin
            ctx.beginPath();
            ctx.arc(pt[0], pt[1], 4.8, 0, Math.PI * 2);
            ctx.fillStyle = MAP_COLORS.vps;
            ctx.fill();
            ctx.strokeStyle = MAP_COLORS.ocean;
            ctx.lineWidth = 2;
            ctx.stroke();

            // Readable node label with subtle dark halo for legibility over borders
            ctx.font = '600 10.5px "JetBrains Mono", monospace';
            const labelX = pt[0] + 9;
            const labelY = pt[1] + 3.5;
            ctx.strokeStyle = 'rgba(8, 15, 32, 0.88)';
            ctx.lineWidth = 3;
            ctx.strokeText(srv.name, labelX, labelY);
            ctx.fillStyle = '#E2F5FF';
            ctx.fillText(srv.name, labelX, labelY);
          }
        }
      }

      rafId = requestAnimationFrame(draw);
    };

    rafId = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(rafId);
  }, []);

  // Map Zoom & Reset handlers
  const handleZoomIn = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    select(svgRef.current).call(zoomBehaviorRef.current.scaleBy, 1.45);
  };

  const handleZoomOut = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    select(svgRef.current).call(zoomBehaviorRef.current.scaleBy, 0.7);
  };

  const handleResetView = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    select(svgRef.current).call(zoomBehaviorRef.current.transform, zoomIdentity);
  };

  const handleToggleFullscreen = useCallback(async () => {
    const el = wrapperRef.current;
    if (!el) return;
    try {
      if (!document.fullscreenElement && el.requestFullscreen) {
        await el.requestFullscreen();
        setIsFullscreen(true);
        return;
      }
      if (document.fullscreenElement && document.exitFullscreen) {
        await document.exitFullscreen();
        setIsFullscreen(false);
        return;
      }
    } catch {
      // Fallback for sandboxed iframe environments
    }
    setIsFullscreen((prev) => !prev);
  }, []);

  useEffect(() => {
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const speeds: Array<0.5 | 1 | 1.5 | 2> = [0.5, 1, 1.5, 2];
  const cycleSpeed = () => {
    const idx = speeds.indexOf(settings.mapAnimationSpeed);
    const next = speeds[(idx + 1) % speeds.length];
    void updateSettings({ mapAnimationSpeed: next });
  };

  const handleCountryClick = (isoNumeric: string, fallbackName: string) => {
    const stat = countryByIso.get(isoNumeric);
    if (stat) {
      setInspected({
        countryCode: stat.countryCode,
        countryName: stat.countryName,
        isoNumeric,
        city: stat.topCity,
        ip: stat.topIp,
        asn: stat.topAsn,
        isp: stat.topIsp,
        observedEvents: stat.totalEvents,
        targetedPorts: stat.targetedPorts,
        targetedVps: stat.targetedVps,
        lastObserved: stat.lastObserved,
        classification: stat.primaryClassification,
        action:
          stat.blocked >= stat.suspicious && stat.blocked >= stat.allowed
            ? 'blocked'
            : stat.suspicious >= stat.allowed
            ? 'suspicious'
            : 'allowed',
      });
    } else {
      setInspected({
        countryCode: '',
        countryName: fallbackName,
        isoNumeric,
        city: 'No recent events',
        ip: '—',
        asn: '—',
        isp: 'No active telemetry observed',
        observedEvents: 0,
        targetedPorts: [],
        targetedVps: selectedServerId === 'all' ? 'All VPS Nodes' : visibleServers[0]?.name || '—',
        lastObserved: new Date().toISOString(),
        classification: 'No observed events in selected window',
        action: 'info',
      });
    }
  };

  const handleSourceMarkerClick = (ev: SecurityEvent, e: React.MouseEvent) => {
    e.stopPropagation();
    const stat = countryByIso.get(ev.geo.isoNumeric);
    setInspected({
      countryCode: ev.geo.countryCode,
      countryName: ev.geo.countryName,
      isoNumeric: ev.geo.isoNumeric,
      city: ev.geo.city,
      ip: ev.sourceIp,
      asn: ev.asn,
      isp: ev.isp,
      observedEvents: stat?.totalEvents ?? 18,
      targetedPorts: stat?.targetedPorts ?? [ev.destinationPort],
      targetedVps: ev.vpsName,
      lastObserved: ev.timestamp,
      classification: ev.classification,
      action: ev.action,
    });
  };

  const getCountryFill = (featureKey: string, isoNumeric: string): string => {
    if (inspected && (inspected.isoNumeric === featureKey || (isoNumeric && inspected.isoNumeric === isoNumeric))) {
      return MAP_COLORS.activeHighlight;
    }
    const stat = isoNumeric ? countryByIso.get(isoNumeric) : undefined;
    if (showHeatmap && stat && stat.totalEvents > 0) {
      const intensity = Math.pow(stat.totalEvents / maxCountryEvents, 0.52);
      return lerpHex(MAP_COLORS.land, MAP_COLORS.activeHighlight, 0.22 + intensity * 0.78);
    }
    if (hoveredCountryIso === featureKey) {
      return '#264373';
    }
    return MAP_COLORS.land;
  };

  const p = settings.privacyMode;

  return (
    <div
      ref={wrapperRef}
      data-testid="threat-map"
      className={`soc-panel rounded-xl overflow-hidden flex flex-col ${
        isFullscreen
          ? 'fixed inset-0 z-50 rounded-none h-screen w-screen bg-[#080F20]'
          : ''
      }`}
    >
      {/* Map Header & Interactive Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 md:gap-2.5 px-3 md:px-4 py-2 md:py-3 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#090f1e]/95">
        <div className="flex items-center gap-2 md:gap-3 min-w-0 w-full md:w-auto">
          <div className="min-w-0 flex-1 md:flex-none">
            <h2 className="text-[13px] sm:text-sm font-semibold text-slate-900 dark:text-slate-100 leading-tight">
              Real-Time Global Threat Map
            </h2>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
              <span>{formatCompactNumber(totalStreamEvents)} observed events</span>
              <span aria-hidden="true">·</span>
              <span>
                {visibleServers.length} protected VPS node{visibleServers.length === 1 ? '' : 's'}
              </span>
              {reducedMotion && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Reduced motion active</span>
                </>
              )}
            </div>
          </div>
          <div className="md:hidden flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setMobileControlsOpen((value) => !value)}
              className="h-8 px-2 inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 text-[10px] font-medium text-slate-600 dark:text-slate-300"
              aria-label={mobileControlsOpen ? 'Hide map controls' : 'Show map controls'}
              aria-expanded={mobileControlsOpen}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span>Controls</span>
            </button>
            <button
              type="button"
              onClick={() => void handleToggleFullscreen()}
              className="h-8 w-8 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
              aria-label={isFullscreen ? 'Exit fullscreen map' : 'Open fullscreen map'}
            >
              {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>

        {/* Filter, Heatmap, Speed, Playback & Fullscreen Controls */}
        <div
          className={`${mobileControlsOpen ? 'flex' : 'hidden'} md:flex w-full md:w-auto flex-wrap items-center gap-1.5`}
        >
          <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-100 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setShowBlocked((v) => !v)}
              className={`px-2 sm:px-2.5 py-1 rounded-md text-[10px] sm:text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                showBlocked
                  ? 'bg-[#FF355D]/18 text-[#FF355D]'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              Blocked
            </button>
            <button
              type="button"
              onClick={() => setShowSuspicious((v) => !v)}
              className={`px-2 sm:px-2.5 py-1 rounded-md text-[10px] sm:text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                showSuspicious
                  ? 'bg-[#FFB020]/18 text-[#FFB020]'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              Suspicious
            </button>
            <button
              type="button"
              onClick={() => setShowAllowed((v) => !v)}
              className={`px-2 sm:px-2.5 py-1 rounded-md text-[10px] sm:text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                showAllowed
                  ? 'bg-[#10D9A0]/18 text-[#10D9A0]'
                  : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              Allowed
            </button>
          </div>

          <button
            type="button"
            onClick={() => setShowHeatmap((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2 sm:px-2.5 py-1.5 rounded-lg border text-[10px] sm:text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showHeatmap
                ? 'border-[#8B2345] bg-[#8B2345]/25 text-rose-200'
                : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
            title="Toggle country volume heatmap"
          >
            <Flame className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Heatmap</span>
          </button>

          <button
            type="button"
            onClick={cycleSpeed}
            className="inline-flex items-center gap-1 px-2 sm:px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-[10px] sm:text-xs font-mono tabular-nums font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            title="Cycle live arc animation speed"
          >
            <Gauge className="w-3.5 h-3.5 text-[#00D4FF]" />
            <span>{settings.mapAnimationSpeed}x</span>
          </button>

          <button
            type="button"
            onClick={() => setPaused((v) => !v)}
            className="inline-flex items-center gap-1.5 px-2 sm:px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-[10px] sm:text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            aria-label={paused ? 'Resume live map animations' : 'Pause live map animations'}
          >
            {paused ? <Play className="w-3.5 h-3.5 text-[#10D9A0]" /> : <Pause className="w-3.5 h-3.5 text-[#FFB020]" />}
            <span className="hidden sm:inline">{paused ? 'Resume' : 'Pause'}</span>
          </button>

          <button
            type="button"
            onClick={() => void handleToggleFullscreen()}
            className="hidden md:inline-flex p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            aria-label={isFullscreen ? 'Exit fullscreen map' : 'Open fullscreen map'}
            title={isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {/* Interactive Geographic Viewport (Ocean #080F20) */}
      <div
        ref={viewportRef}
        className={`relative w-full ${isFullscreen ? 'flex-1' : heightClass} overflow-hidden select-none`}
        style={{ backgroundColor: MAP_COLORS.ocean }}
        onMouseLeave={() => {
          setHoveredCountryIso(null);
          setHoverInfo(null);
        }}
      >
        {/* Layer 1: Locally Bundled Natural Earth SVG World Map */}
        <svg
          ref={svgRef}
          width={size.width}
          height={size.height}
          viewBox={`0 0 ${size.width} ${size.height}`}
          className="absolute inset-0 w-full h-full cursor-grab active:cursor-grabbing block"
          role="img"
          aria-label="Interactive global cybersecurity threat map"
        >
          <defs>
            <radialGradient id="xlabOceanDepth" cx="50%" cy="45%" r="70%">
              <stop offset="0%" stopColor="#0C1730" />
              <stop offset="100%" stopColor="#080F20" />
            </radialGradient>
          </defs>
          <rect width={size.width} height={size.height} fill="url(#xlabOceanDepth)" />

          <g transform={`translate(${zoomTransform.x}, ${zoomTransform.y}) scale(${zoomTransform.k})`}>
            {/* Subtle Latitude / Longitude Graticule */}
            <path
              d={graticulePathD}
              fill="none"
              stroke="#1E355C"
              strokeOpacity={0.28}
              strokeWidth={0.65}
              vectorEffect="non-scaling-stroke"
              pointerEvents="none"
            />

            {/* Country Polygons (#1B3054 base, #8B2345 active highlight / heatmap) */}
            {countryPaths.map((country) => (
              <path
                key={country.featureKey}
                d={country.d}
                fill={getCountryFill(country.featureKey, country.isoNumeric)}
                stroke={
                  hoveredCountryIso === country.featureKey ||
                  (inspected &&
                    (inspected.isoNumeric === country.featureKey ||
                      (country.isoNumeric !== '' && inspected.isoNumeric === country.isoNumeric)))
                    ? '#6EA8FE'
                    : MAP_COLORS.border
                }
                strokeWidth={
                  hoveredCountryIso === country.featureKey ||
                  (inspected &&
                    (inspected.isoNumeric === country.featureKey ||
                      (country.isoNumeric !== '' && inspected.isoNumeric === country.isoNumeric)))
                    ? 1.35
                    : 0.75
                }
                vectorEffect="non-scaling-stroke"
                className="transition-[fill] duration-150 cursor-pointer"
                onMouseEnter={(e) => {
                  setHoveredCountryIso(country.featureKey);
                  const stat = country.isoNumeric ? countryByIso.get(country.isoNumeric) : undefined;
                  const rect = viewportRef.current?.getBoundingClientRect();
                  if (rect) {
                    setHoverInfo({
                      name: stat?.countryName || country.name,
                      events: stat?.totalEvents ?? 0,
                      blocked: stat?.blocked ?? 0,
                      x: e.clientX - rect.left,
                      y: e.clientY - rect.top,
                    });
                  }
                }}
                onMouseMove={(e) => {
                  const rect = viewportRef.current?.getBoundingClientRect();
                  if (rect) {
                    setHoverInfo((prev) =>
                      prev
                        ? { ...prev, x: e.clientX - rect.left, y: e.clientY - rect.top }
                        : prev
                    );
                  }
                }}
                onClick={() => handleCountryClick(country.isoNumeric || country.featureKey, country.name)}
              />
            ))}

            {/* Crisp Shared Country Boundary Mesh (#36547D) */}
            <path
              d={bordersPathD}
              fill="none"
              stroke={MAP_COLORS.border}
              strokeWidth={0.85}
              strokeLinejoin="round"
              vectorEffect="non-scaling-stroke"
              pointerEvents="none"
            />

            {/* Interactive Click Targets for Source Markers */}
            {sourceMarkers.map((ev) => {
              const visible =
                (ev.action === 'blocked' && showBlocked) ||
                (ev.action === 'suspicious' && showSuspicious) ||
                ((ev.action === 'allowed' || ev.action === 'info') && showAllowed);
              if (!visible) return null;
              const pt = projection([ev.geo.longitude, ev.geo.latitude]);
              if (!pt) return null;
              return (
                <circle
                  key={ev.sourceIp}
                  cx={pt[0]}
                  cy={pt[1]}
                  r={8 / zoomTransform.k}
                  fill="transparent"
                  className="cursor-pointer"
                  onClick={(e) => handleSourceMarkerClick(ev, e)}
                />
              );
            })}
          </g>
        </svg>

        {/* Layer 2: 60fps Synchronized High-DPI Animated Connection Arcs, Particles & Pulsing VPS Markers */}
        <canvas
          ref={canvasRef}
          className="absolute inset-0 w-full h-full pointer-events-none"
          aria-hidden="true"
        />

        {/* Lightweight Hover Country Tooltip */}
        {hoverInfo && !inspected && (
          <div
            className="pointer-events-none absolute z-20 rounded-md bg-[#070E1E]/95 border border-[#36547D]/75 px-2.5 py-1.5 text-[11px] text-slate-100 shadow-xl"
            style={{
              left: Math.min(size.width - 175, Math.max(12, hoverInfo.x + 14)),
              top: Math.max(12, hoverInfo.y - 44),
            }}
          >
            <div className="font-semibold text-slate-100">{hoverInfo.name}</div>
            <div className="font-mono tabular-nums text-[10px] text-slate-300">
              {hoverInfo.events > 0
                ? `${formatCompactNumber(hoverInfo.events)} events · ${formatCompactNumber(hoverInfo.blocked)} blocked`
                : 'No observed events'}
            </div>
          </div>
        )}

        {/* Zoom In / Zoom Out / Reset Position Controls */}
        <div className="absolute top-2 left-2 md:top-3 md:left-3 z-10 flex flex-col gap-1 bg-[#080F20]/90 backdrop-blur-xs border border-[#36547D]/60 rounded-lg p-1 shadow-lg">
          <button
            type="button"
            onClick={handleZoomIn}
            className="p-1.5 rounded text-slate-200 hover:text-white hover:bg-[#1B3054] transition-colors cursor-pointer"
            aria-label="Zoom in"
            title="Zoom in"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={handleZoomOut}
            className="p-1.5 rounded text-slate-200 hover:text-white hover:bg-[#1B3054] transition-colors cursor-pointer"
            aria-label="Zoom out"
            title="Zoom out"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={handleResetView}
            className="p-1.5 rounded text-slate-200 hover:text-white hover:bg-[#1B3054] transition-colors cursor-pointer"
            aria-label="Reset map position"
            title="Reset map position"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Map Legend & Geolocation Note */}
        <div className="absolute bottom-2 left-2 right-2 md:right-auto md:bottom-3 md:left-3 z-10 flex flex-wrap items-center gap-x-2.5 md:gap-x-4 gap-y-1 md:gap-y-1.5 bg-[#080F20]/92 backdrop-blur-xs border border-[#36547D]/60 rounded-lg px-2 md:px-3 py-1.5 md:py-2 text-[10px] md:text-[11px] text-slate-200 shadow-lg">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 rounded-full" style={{ backgroundColor: MAP_COLORS.blocked }} />
            Blocked
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 rounded-full" style={{ backgroundColor: MAP_COLORS.suspicious }} />
            Suspicious
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-0.5 rounded-full" style={{ backgroundColor: MAP_COLORS.allowed }} />
            Allowed
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: MAP_COLORS.vps }} />
            Protected VPS
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2 rounded-xs" style={{ backgroundColor: MAP_COLORS.activeHighlight }} />
            High Volume
          </span>
          {!expandedMode && (
            <span className="hidden xl:inline text-slate-400 border-l border-[#36547D]/60 pl-3">
              Click any country or source marker to inspect · Drag to pan · Scroll to zoom
            </span>
          )}
        </div>

        {/* Country / Source Marker Inspection Popover */}
        {inspected && (
          <div className="absolute top-2 right-2 md:top-3 md:right-3 z-20 w-[calc(100%-1rem)] max-w-[336px] rounded-xl bg-[#091225]/96 backdrop-blur-md border border-[#36547D]/85 p-4 text-slate-100 shadow-2xl">
            <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-slate-800">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  {inspected.countryCode && (
                    <span className="text-lg leading-none" aria-hidden="true">
                      {countryCodeToFlag(inspected.countryCode)}
                    </span>
                  )}
                  <h3 className="text-sm font-semibold truncate">{inspected.countryName}</h3>
                </div>
                <p className="text-xs text-slate-400 mt-0.5 truncate">
                  Approx. city:{' '}
                  {inspected.observedEvents > 0
                    ? maskLocation(inspected.city, inspected.countryName, p).split(',')[0]
                    : '—'}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspected(null)}
                className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
                aria-label="Close marker details"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs mt-3">
              <div>
                <dt className="text-slate-400">Source IP</dt>
                <dd className="font-mono tabular-nums text-slate-100 font-medium mt-0.5">
                  {inspected.ip !== '—' ? maskIp(inspected.ip, p) : '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Observed Events</dt>
                <dd className="font-mono tabular-nums text-slate-100 font-medium mt-0.5">
                  {inspected.observedEvents.toLocaleString()}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">ASN</dt>
                <dd className="font-mono text-slate-200 mt-0.5">{inspected.asn}</dd>
              </div>
              <div>
                <dt className="text-slate-400">ISP</dt>
                <dd className="text-slate-200 mt-0.5 truncate" title={inspected.isp}>
                  {inspected.isp}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Targeted Ports</dt>
                <dd className="font-mono tabular-nums text-slate-200 mt-0.5">
                  {inspected.targetedPorts.length > 0 ? inspected.targetedPorts.join(', ') : '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-400">Targeted VPS</dt>
                <dd className="font-mono text-[#00D4FF] mt-0.5 truncate">{inspected.targetedVps}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-slate-400">Classification & Last Activity</dt>
                <dd className="mt-0.5 flex items-center justify-between gap-2">
                  <span className={`font-medium truncate ${actionColorClass(inspected.action)}`}>
                    {inspected.classification}
                    {inspected.observedEvents > 0 ? ` (${actionLabel(inspected.action)})` : ''}
                  </span>
                  {inspected.observedEvents > 0 && (
                    <span className="font-mono tabular-nums text-slate-400 shrink-0">
                      {formatRelativeTime(inspected.lastObserved)}
                    </span>
                  )}
                </dd>
              </div>
            </dl>

            <div className="mt-3.5 pt-2.5 border-t border-slate-800 flex items-center justify-between">
              <span className="text-[11px] text-slate-400">GeoIP accuracy: approximate</span>
              {inspected.ip !== '—' && (
                <button
                  type="button"
                  onClick={() => investigateIp(inspected.ip)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[#00D4FF] hover:underline cursor-pointer"
                >
                  <Search className="w-3.5 h-3.5" />
                  <span>IP Intelligence</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
