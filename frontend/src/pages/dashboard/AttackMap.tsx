import 'leaflet/dist/leaflet.css';
import './AttackMap.css';

import * as L from 'leaflet';
import { useEffect, useRef, useState } from 'react';
import { useNavigate, type NavigateFunction } from 'react-router';

import { apiUrl } from '../../core/base-path';
import { joinPresent } from '../../core/format';
import type { MapPoint } from '../../core/models';

const WORLD_CENTER: L.LatLngTuple = [20, 0];
const MAX_ACCURACY_RING_KM = 250;

function severityColor(severity: string): string {
  if (severity === 'high') return '#ef4444';
  if (severity === 'medium') return '#f59e0b';
  return '#22c55e';
}

function formatAccuracy(radiusKm: number | null): string {
  const radius = Number(radiusKm);
  if (!Number.isFinite(radius) || radius <= 0) return 'Unknown';
  if (radius < 1) return '< 1 km';
  return radius >= 10 ? `${radius.toFixed(0)} km` : `${radius.toFixed(1)} km`;
}

/** Popup built from DOM nodes (textContent only) so IP/ASN strings can't inject markup. */
function buildPopup(point: MapPoint, navigate: NavigateFunction): HTMLElement {
  const popup = document.createElement('div');
  popup.className = 'map-popup';

  const line = (text: string, className?: string) => {
    const el = document.createElement('div');
    el.textContent = text;
    if (className) el.className = className;
    popup.append(el);
  };

  line(point.ip, 'map-popup__ip');
  line(`Location: ${joinPresent([point.city, point.subdivision, point.country]) || 'Unavailable'}`);
  line(`Accuracy: ${formatAccuracy(point.accuracy_radius_km)}`);
  line(`Type: ${point.type}`);
  if (point.organization) {
    line(`Network: ${point.organization}`);
  }
  if (point.is_hosting_provider) {
    line('Hosted network (VPN/proxy/datacenter)', 'map-popup__hosted');
  }

  const link = document.createElement('a');
  link.href = apiUrl('alerts');
  link.className = 'map-popup__link';
  link.textContent = 'Open alerts';
  link.addEventListener('click', (event) => {
    event.preventDefault();
    void navigate('/alerts');
  });
  popup.append(link);
  return popup;
}

export function AttackMap({
  points,
  failed,
}: {
  /** null while the first request is in flight. */
  points: MapPoint[] | null;
  failed: boolean;
}) {
  const host = useRef<HTMLDivElement>(null);
  const [leaflet, setLeaflet] = useState<{ map: L.Map; markers: L.LayerGroup } | null>(null);
  const [status, setStatus] = useState('Loading map data and IP geolocation details...');
  const navigate = useNavigate();

  useEffect(() => {
    const map = L.map(host.current as HTMLDivElement, {
      zoomControl: true,
      attributionControl: true,
    }).setView(WORLD_CENTER, 2);

    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
      maxZoom: 19,
      attribution: '&copy; OpenStreetMap contributors &copy; CARTO',
    }).addTo(map);
    const markers = L.layerGroup();
    markers.addTo(map);

    // The container can still be settling its size on first paint.
    const timer = setTimeout(() => map.invalidateSize(), 100);
    setLeaflet({ map, markers });
    // StrictMode mounts twice: a map left behind would make L.map() throw on remount.
    return () => {
      clearTimeout(timer);
      map.remove();
    };
  }, []);

  useEffect(() => {
    if (!leaflet || points === null) return;
    const { map, markers } = leaflet;
    markers.clearLayers();

    if (failed) {
      map.setView(WORLD_CENTER, 2);
      setStatus('Map data is unavailable.');
      return;
    }
    if (!points.length) {
      map.setView(WORLD_CENTER, 2);
      setStatus('No public IP geolocation data is available yet.');
      return;
    }

    const bounds: L.LatLngTuple[] = [];
    for (const point of points) {
      const lat = Number(point.lat);
      const lon = Number(point.lon);
      if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
        continue;
      }

      const color = severityColor(point.severity);
      const radiusKm = Number(point.accuracy_radius_km);
      if (Number.isFinite(radiusKm) && radiusKm > 0) {
        L.circle([lat, lon], {
          radius: Math.min(radiusKm, MAX_ACCURACY_RING_KM) * 1000,
          color,
          fillColor: color,
          fillOpacity: 0.08,
          opacity: 0.3,
          weight: 1,
        }).addTo(markers);
      }

      L.circleMarker([lat, lon], {
        radius: 6,
        color,
        fillColor: color,
        fillOpacity: 0.85,
        weight: 1,
      })
        .bindPopup(() => buildPopup(point, navigate))
        .addTo(markers);
      bounds.push([lat, lon]);
    }

    const [first] = bounds;
    if (!first) {
      map.setView(WORLD_CENTER, 2);
      setStatus('Map data loaded but no valid coordinates available.');
      return;
    }
    if (bounds.length === 1) {
      map.setView(first, 4);
    } else {
      map.fitBounds(bounds, { padding: [30, 30] });
    }
    setStatus(`Showing ${bounds.length} geolocated alert marker(s).`);
  }, [leaflet, points, failed, navigate]);

  return (
    <div className="app-attack-map">
      <div ref={host} className="attack-map__canvas" role="region" aria-label="Attack map"></div>
      <p className="attack-map__status" role="status">
        {status}
      </p>
    </div>
  );
}
