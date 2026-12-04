import React, { useEffect, useMemo, useRef, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { getWorldBordersMesh, getWorldCountriesGeoJson } from '../utils/worldGeo';

interface IpLocationMapProps {
  latitude: number;
  longitude: number;
  label: string;
  privacyMode: boolean;
  available?: boolean;
}

export const IpLocationMap: React.FC<IpLocationMapProps> = ({
  latitude,
  longitude,
  label,
  privacyMode,
  available = true,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [size, setSize] = useState({ width: 480, height: 256 });

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setSize({ width: Math.round(rect.width), height: Math.round(rect.height) });
      }
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const countriesGeo = useMemo(() => getWorldCountriesGeoJson(), []);
  const bordersMesh = useMemo(() => getWorldBordersMesh(), []);
  const graticule = useMemo(() => geoGraticule10(), []);

  // Mask precise city visually when Privacy Mode is active
  const displayLng = privacyMode ? Math.round(longitude / 10) * 10 : longitude;
  const displayLat = privacyMode ? Math.round(latitude / 10) * 10 : latitude;

  const projection = useMemo(() => {
    return geoNaturalEarth1().fitExtent(
      [
        [10, 10],
        [Math.max(120, size.width - 10), Math.max(120, size.height - 10)],
      ],
      countriesGeo
    );
  }, [countriesGeo, size.width, size.height]);

  const pathGen = useMemo(() => geoPath(projection), [projection]);
  const landD = useMemo(() => pathGen(countriesGeo) || '', [countriesGeo, pathGen]);
  const bordersD = useMemo(() => pathGen(bordersMesh) || '', [bordersMesh, pathGen]);
  const graticuleD = useMemo(() => pathGen(graticule) || '', [graticule, pathGen]);
  const targetPoint = useMemo(() => projection([displayLng, displayLat]), [projection, displayLng, displayLat]);

  return (
    <div
      ref={containerRef}
      className="relative h-64 w-full rounded-lg overflow-hidden border border-[#36547D]/60 bg-[#080F20]"
    >
      <svg
        width={size.width}
        height={size.height}
        viewBox={`0 0 ${size.width} ${size.height}`}
        className="w-full h-full block"
        role="img"
        aria-label={`Approximate location map for ${label}`}
      >
        <rect width={size.width} height={size.height} fill="#080F20" />
        <path d={graticuleD} fill="none" stroke="#1E355C" strokeOpacity={0.28} strokeWidth={0.6} />
        <path d={landD} fill="#1B3054" stroke="#36547D" strokeWidth={0.7} />
        <path d={bordersD} fill="none" stroke="#36547D" strokeWidth={0.75} />

        {available && targetPoint && (
          <g transform={`translate(${targetPoint[0]}, ${targetPoint[1]})`}>
            <circle
              r={privacyMode ? 24 : 15}
              fill="rgba(255, 176, 32, 0.22)"
              stroke="#FFB020"
              strokeOpacity={0.75}
              strokeWidth={1.4}
            />
            <circle r={4.5} fill="#FFB020" stroke="#080F20" strokeWidth={1.8} />
          </g>
        )}
      </svg>

      <div className="absolute bottom-2.5 left-2.5 bg-[#080F20]/92 border border-[#36547D]/70 rounded-md px-2.5 py-1 text-[11px] text-slate-200">
        {!available
          ? 'Location unavailable (GeoIP database absent or private/reserved IP)'
          : privacyMode
          ? 'Approximate region (Privacy Mode active)'
          : `${label} · Approximate GeoIP estimate`}
      </div>
    </div>
  );
};
