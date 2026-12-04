import { feature, mesh } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { Feature, FeatureCollection, Geometry, MultiLineString } from 'geojson';
import countriesAtlas from 'world-atlas/countries-110m.json';

export interface WorldCountryProperties {
  name: string;
  isoNumeric: string;
  featureKey: string;
}

export type WorldCountryFeature = Feature<Geometry, WorldCountryProperties>;

let cachedCountries: FeatureCollection<Geometry, WorldCountryProperties> | null = null;
let cachedBorders: MultiLineString | null = null;

/**
 * Loads locally bundled Natural Earth 110m world countries GeoJSON from world-atlas.
 * 100% offline/self-hosted — requires zero external map tile servers or API keys.
 */
export function getWorldCountriesGeoJson(): FeatureCollection<Geometry, WorldCountryProperties> {
  if (cachedCountries) return cachedCountries;

  const topology = countriesAtlas as unknown as Topology<{
    countries: GeometryCollection<{ name?: string }>;
  }>;

  const fc = feature(topology, topology.objects.countries) as unknown as FeatureCollection<
    Geometry,
    { name?: string }
  >;

  // Exclude Antarctica (ISO numeric 010) for balanced SOC command-center framing
  const seenKeys = new Set<string>();
  cachedCountries = {
    type: 'FeatureCollection',
    features: fc.features
      .filter((f) => (f.id != null ? String(f.id).padStart(3, '0') !== '010' : true))
      .map((f, idx) => {
        const isoNumeric = f.id != null && String(f.id).trim() !== '' ? String(f.id).padStart(3, '0') : '';
        const name = f.properties?.name || 'Unknown Territory';
        let featureKey = isoNumeric || `territory-${idx}-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
        if (seenKeys.has(featureKey)) {
          featureKey = `${featureKey}-${idx}`;
        }
        seenKeys.add(featureKey);
        return {
          type: 'Feature',
          id: featureKey,
          geometry: f.geometry,
          properties: {
            name,
            isoNumeric,
            featureKey,
          },
        };
      }),
  };

  return cachedCountries;
}

/**
 * Returns crisp country boundary linework extracted from the local Natural Earth TopoJSON mesh.
 */
export function getWorldBordersMesh(): MultiLineString {
  if (cachedBorders) return cachedBorders;

  const topology = countriesAtlas as unknown as Topology<{
    countries: GeometryCollection<{ name?: string }>;
  }>;

  cachedBorders = mesh(
    topology,
    topology.objects.countries,
    (a, b) =>
      String(a.id ?? '').padStart(3, '0') !== '010' &&
      String(b.id ?? '').padStart(3, '0') !== '010'
  );

  return cachedBorders;
}
