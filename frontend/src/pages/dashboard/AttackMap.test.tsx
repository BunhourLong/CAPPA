import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { StrictMode } from 'react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { apiUrl, resolveRouterBasename } from '../../core/base-path';
import type { MapPoint } from '../../core/models';
import { AttackMap } from './AttackMap';

// Leaflet needs real layout, so a recording fake stands in for it.
const fake = vi.hoisted(() => {
  type Layer = {
    addTo: () => Layer;
    bindPopup: (content: unknown) => Layer;
  };
  const state = {
    maps: [] as {
      container: HTMLElement;
      options: { maxZoom?: number };
      remove: ReturnType<typeof vi.fn>;
      invalidateSize: ReturnType<typeof vi.fn>;
      setView: ReturnType<typeof vi.fn>;
      fitBounds: ReturnType<typeof vi.fn>;
    }[],
    popups: [] as unknown[],
    overlays: [] as {
      url: string;
      bounds: unknown;
      options: { attribution?: string };
      map?: unknown;
    }[],
    markers: 0,
    rings: [] as number[],
  };
  const layer = (): Layer => {
    const self: Layer = {
      addTo: () => self,
      bindPopup: (content) => {
        state.popups.push(content);
        return self;
      },
    };
    return self;
  };
  const leaflet = {
    map: (container: HTMLElement, options: { maxZoom?: number }) => {
      const map = {
        container,
        options,
        remove: vi.fn(),
        invalidateSize: vi.fn(),
        setView: vi.fn(() => map),
        fitBounds: vi.fn(() => map),
      };
      state.maps.push(map);
      return map;
    },
    imageOverlay: (url: string, bounds: unknown, options: { attribution?: string }) => {
      const overlay: (typeof state.overlays)[number] = { url, bounds, options };
      state.overlays.push(overlay);
      return {
        addTo: (map: unknown) => {
          overlay.map = map;
        },
      };
    },
    layerGroup: () => ({ addTo: () => undefined, clearLayers: () => undefined }),
    circle: (_at: unknown, options: { radius: number }) => {
      state.rings.push(options.radius);
      return layer();
    },
    circleMarker: () => {
      state.markers += 1;
      return layer();
    },
  };
  return { state, leaflet };
});

vi.mock('leaflet', () => fake.leaflet);

const XSS = '<img src=x onerror=alert(1)>';

function point(overrides: Partial<MapPoint> = {}): MapPoint {
  return {
    ip: '203.0.113.7',
    lat: 48.85,
    lon: 2.35,
    severity: 'high',
    type: 'payload_sqli',
    country: 'France',
    city: 'Paris',
    subdivision: null,
    accuracy_radius_km: 20,
    organization: 'Example Hosting',
    is_hosting_provider: false,
    ...overrides,
  };
}

function AlertsLocation() {
  return <p>Alerts screen{useLocation().search}</p>;
}

function renderMap(points: MapPoint[] | null, failed = false) {
  return render(
    <StrictMode>
      <MemoryRouter basename={resolveRouterBasename()} initialEntries={[apiUrl('dashboard')]}>
        <Routes>
          <Route path="/dashboard" element={<AttackMap points={points} failed={failed} />} />
          <Route path="/alerts" element={<AlertsLocation />} />
        </Routes>
      </MemoryRouter>
    </StrictMode>,
  );
}

function popup(index = 0): HTMLElement {
  const factory = fake.state.popups[index];
  if (typeof factory !== 'function') throw new Error('popup must be a lazy DOM factory');
  return factory() as HTMLElement;
}

describe('AttackMap', () => {
  beforeEach(() => {
    fake.state.maps.length = 0;
    fake.state.popups.length = 0;
    fake.state.overlays.length = 0;
    fake.state.markers = 0;
    fake.state.rings.length = 0;
  });

  afterEach(() => {
    vi.useRealTimers();
    document.querySelectorAll('base').forEach((base) => base.remove());
  });

  it('removes every map and pending resize timer under StrictMode remounts', () => {
    vi.useFakeTimers();
    const { unmount } = renderMap(null);

    // StrictMode mounts, unmounts and remounts: only the live map may stay.
    const live = fake.state.maps.filter((map) => map.remove.mock.calls.length === 0);
    expect(live).toHaveLength(1);
    unmount();
    for (const map of fake.state.maps) {
      expect(map.remove).toHaveBeenCalledTimes(1);
    }
    vi.advanceTimersByTime(1000);
    for (const map of fake.state.maps) {
      expect(map.invalidateSize).not.toHaveBeenCalled();
    }
  });

  it('builds popups from text nodes so attacker strings never become markup', () => {
    renderMap([
      point({
        ip: XSS,
        type: XSS,
        city: XSS,
        country: XSS,
        organization: XSS,
        is_hosting_provider: true,
      }),
    ]);

    const element = popup();
    expect(element.querySelector('img')).toBeNull();
    expect(element.querySelector('[onerror]')).toBeNull();
    expect([...element.querySelectorAll('*')].map((node) => node.tagName)).toEqual([
      'DIV',
      'DIV',
      'DIV',
      'DIV',
      'DIV',
      'DIV',
      'A',
    ]);
    expect(element.textContent).toContain(XSS);
    expect(element.querySelector('a')).toHaveAttribute(
      'href',
      '/alerts?ip=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E',
    );
    expect(element.textContent).toContain(`Network: ${XSS}`);
    expect(element.textContent).toContain('Hosted network (VPN/proxy/datacenter)');
  });

  it('shows location, accuracy and type in the popup', () => {
    renderMap([point({ accuracy_radius_km: 0.5, organization: null })]);
    const lines = [...popup().children].map((node) => node.textContent);
    expect(lines).toEqual([
      '203.0.113.7',
      'Location: Paris, France',
      'Accuracy: < 1 km',
      'Type: payload_sqli',
      'Open alerts',
    ]);
  });

  it('links the popup to the alerts screen under the <base href> mount', async () => {
    const base = document.createElement('base');
    base.setAttribute('href', '/siem/');
    document.head.append(base);
    renderMap([point()]);

    const link = popup().querySelector('a');
    expect(link?.getAttribute('href')).toBe('/siem/alerts?ip=203.0.113.7');
    const origins = screen.getByRole('group', { name: 'Origins, open alerts by IP' });
    expect(origins.querySelector('a')).toHaveAttribute('href', '/siem/alerts?ip=203.0.113.7');
    document.body.append(link as HTMLAnchorElement);
    await userEvent.click(link as HTMLAnchorElement);
    expect(await screen.findByText('Alerts screen?ip=203.0.113.7')).toBeInTheDocument();
    link?.remove();
  });

  it('draws the bundled world map and lists each geolocated origin once', () => {
    renderMap([point(), point(), point({ ip: '198.51.100.1', lat: Number.NaN })]);
    // One overlay for each map StrictMode made, and the live one is on the live map.
    expect(fake.state.overlays).toHaveLength(fake.state.maps.length);
    const overlay = fake.state.overlays.at(-1);
    expect(overlay?.map).toBe(fake.state.maps.at(-1));
    expect(overlay?.url).toMatch(/world\.svg$/);
    expect(overlay?.url).not.toContain('//');
    expect(overlay?.bounds).toEqual([
      [-90, -180],
      [90, 180],
    ]);
    expect(overlay?.options.attribution).toBe('Natural Earth');
    expect(fake.state.maps.at(-1)?.options.maxZoom).toBe(6);
    const origins = screen.getByRole('group', { name: 'Origins, open alerts by IP' });
    expect(origins.querySelectorAll('a')).toHaveLength(1);
    expect(origins).toHaveTextContent('Paris, France');
    expect(origins).toHaveTextContent('203.0.113.7');
  });

  it('uses the highest severity for duplicate IPs in either order', () => {
    const high = point();
    const low = point({ severity: 'low' });

    for (const points of [
      [high, low],
      [low, high],
    ]) {
      const { unmount } = renderMap(points);
      const origin = screen.getByRole('link', { name: /203\.0\.113\.7/ });
      const dot = origin.querySelector<HTMLElement>('.attack-map__origin-dot');
      expect(dot?.style.background).toBe('var(--crit)');
      unmount();
    }
  });

  it('caps accuracy rings, skips bad coordinates and reports the marker count', () => {
    renderMap([
      point({ accuracy_radius_km: 900 }),
      point({ ip: '198.51.100.1', lat: Number.NaN }),
      point({ ip: '198.51.100.2', lat: 40, lon: -74, accuracy_radius_km: null }),
    ]);
    expect(fake.state.rings.at(-1)).toBe(250_000);
    expect(screen.getByRole('status')).toHaveTextContent('Showing 2 geolocated alert marker(s).');
    expect(screen.getByRole('region', { name: 'Attack map' })).toBeInTheDocument();
  });

  it('reports loading, empty and failed states', () => {
    const { rerender } = renderMap(null);
    expect(screen.getByRole('status')).toHaveTextContent(
      'Loading map data and IP geolocation details...',
    );

    const wrap = (points: MapPoint[] | null, failed: boolean) => (
      <StrictMode>
        <MemoryRouter>
          <AttackMap points={points} failed={failed} />
        </MemoryRouter>
      </StrictMode>
    );
    act(() => rerender(wrap([], false)));
    expect(screen.getByRole('status')).toHaveTextContent(
      'No public IP geolocation data is available yet.',
    );
    act(() => rerender(wrap([point({ lat: Number.NaN })], false)));
    expect(screen.getByRole('status')).toHaveTextContent(
      'Map data loaded but no valid coordinates available.',
    );
    act(() => rerender(wrap([], true)));
    expect(screen.getByRole('status')).toHaveTextContent('Map data is unavailable.');
  });
});
