import { screen, within } from '@testing-library/react';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import type { MapPoint } from '../core/models';
import { ApiError, siemApi } from '../core/siem-api';
import { dashboardView, flush, renderApp, signIn, tick, user } from '../test/fixtures';

vi.mock('./dashboard/AttackMap', () => ({
  AttackMap: ({ points, failed }: { points: MapPoint[] | null; failed: boolean }) => (
    <div data-testid="map">{failed ? 'map failed' : `map ${points?.length ?? 'loading'}`}</div>
  ),
}));

const FULL = dashboardView({
  analytics: {
    alert_type_counts: Array.from({ length: 8 }, (_, i) => ({ type: `type_${i}`, count: 8 - i })),
    severity_counts: [
      { severity: 'high', count: 3 },
      { severity: 'low', count: 1 },
    ],
    top_ips: Array.from({ length: 10 }, (_, i) => ({
      ip: `198.51.100.${i}`,
      alert_count: 10 - i,
      current_state: i ? 'suspicious' : 'blocked',
      current_score: 1,
    })),
    alerts_per_hour: [
      { hour: '2026-03-04T05:00:00Z', count: 0 },
      { hour: '2026-03-04T06:00:00+02:00', count: 10 },
    ],
    hours_window: 24,
  },
  alert_summary: { loaded: 12, unresolved: 5, safe: 4, malicious: 3 },
  state_counts: { blocked: 2, suspicious: 7 },
  blocked_ips: [
    {
      ip: '203.0.113.9',
      reputation_status: 'blocked',
      current_state: 'blocked',
      current_score: 9,
      blocked_reason: null,
      manual_blocked: true,
      whitelist: false,
      analyst_override: null,
      alert_hold_active: true,
      reputation_reasons: [],
      block_countdown_seconds: null,
      cooldown_countdown_seconds: null,
    },
  ],
  top_offenders: [
    {
      ip: '203.0.113.9',
      reputation_status: 'blocked',
      current_state: 'blocked',
      current_score: 9.5,
      blocked_reason: 'auto',
      manual_blocked: false,
      whitelist: false,
      analyst_override: null,
      alert_hold_active: false,
      reputation_reasons: [],
      block_countdown_seconds: 30,
      cooldown_countdown_seconds: null,
    },
  ],
  recent_transitions: [
    {
      id: 1,
      ip: '203.0.113.9',
      old_state: 'suspicious',
      new_state: 'blocked',
      score_before: 3,
      score_after: 9.5,
      trigger_reason: 'score_threshold',
      manual_or_auto: 'auto',
      created_at: '2026-03-04T01:02:03+02:00',
    },
  ],
});

describe('DashboardPage', () => {
  beforeAll(async () => {
    await import('./DashboardPage');
  });

  beforeEach(() => {
    vi.useFakeTimers();
    signIn(user('analyst'));
  });

  it('renders analytics and overview from the dashboard view', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue(FULL);
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    expect(document.title).toBe('Cappa Dashboard');
    expect(screen.getByTestId('map')).toHaveTextContent('map 0');
    const categories = screen.getByRole('heading', {
      name: 'Top attack categories',
    }).parentElement!;
    expect(within(categories).getAllByRole('listitem')).toHaveLength(6);
    expect(within(categories).getByText('type 0')).toHaveAttribute('title', 'type_0');

    const severity = screen.getByRole('heading', { name: 'Severity distribution' }).parentElement!;
    expect(severity).toHaveTextContent('3 (75%)');
    expect(severity).toHaveTextContent('4 total alerts');

    const ips = screen.getByRole('heading', { name: 'Top IPs by alerts' }).parentElement!;
    expect(within(ips).getAllByRole('listitem')).toHaveLength(8);

    const histogram = screen.getByRole('heading', { name: 'Alerts over time' }).parentElement!;
    const bars = [...histogram.querySelectorAll<HTMLElement>('[title]')];
    expect(bars.map((bar) => [bar.title, bar.style.height])).toEqual([
      ['05:00 — 0 alert(s)', '4%'],
      ['04:00 — 10 alert(s)', '100%'],
    ]);
    expect(histogram).toHaveTextContent('05:0004:00');
    expect(histogram).toHaveTextContent('10 alerts across 2 hour(s) · UTC');

    const snapshot = screen.getByRole('heading', { name: 'Recent alert snapshot' }).parentElement!;
    expect(within(snapshot).getByText('Blocked IPs').nextSibling).toHaveTextContent('1');
    const states = screen.getByRole('heading', { name: 'Reputation states' }).parentElement!;
    expect(within(states).getByText('Suspicious').nextSibling).toHaveTextContent('7');
    expect(within(states).getByText('Trusted').nextSibling).toHaveTextContent('0');

    const offenders = screen.getByRole('heading', { name: 'Top offenders' }).closest('.card')!;
    expect(offenders).toHaveTextContent('9.50');
    expect(offenders).toHaveTextContent('30s');
    expect(offenders).toHaveTextContent('No active reasons');

    const transitions = screen
      .getByRole('heading', { name: 'Recent reputation transitions' })
      .closest('.card')!;
    expect(transitions).toHaveTextContent('2026-03-03 23:02:03');
    expect(transitions).toHaveTextContent('suspicious -> blocked');
    expect(transitions).toHaveTextContent('3.00 -> 9.50');
    expect(transitions).toHaveTextContent('score threshold');

    const countdowns = screen.getByRole('heading', {
      name: 'Current block countdowns',
    }).parentElement!;
    expect(countdowns).toHaveTextContent('manual');
    expect(countdowns).toHaveTextContent('until analyst review');
  });

  it('shows empty states for an empty view', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue(dashboardView());
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    expect(screen.getAllByText('No alerts in last 24h.')).toHaveLength(3);
    expect(screen.getByText('No data.')).toBeInTheDocument();
    expect(screen.getByText('No IP reputation data yet.')).toBeInTheDocument();
    expect(screen.getByText('No reputation transitions recorded yet.')).toBeInTheDocument();
    expect(screen.getByText('No IPs are currently blocked.')).toBeInTheDocument();
  });

  it('polls every 15 seconds and keeps the last good data when a refresh fails', async () => {
    let up = true;
    const answer = <T,>(value: T) =>
      up ? Promise.resolve(value) : Promise.reject(new ApiError(500, null));
    const dashboard = vi.spyOn(siemApi, 'dashboard').mockImplementation(() => answer(FULL));
    vi.spyOn(siemApi, 'mapPoints').mockImplementation(() => answer([]));
    renderApp('/dashboard');
    await flush();
    expect(screen.queryByText(/Refresh failed/)).toBeNull();
    const calls = dashboard.mock.calls.length;

    up = false;
    await tick(14_999);
    expect(dashboard).toHaveBeenCalledTimes(calls);
    await tick(1);
    expect(dashboard).toHaveBeenCalledTimes(calls + 1);
    expect(screen.getByText('Refresh failed — showing last loaded data')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Top offenders' })).toBeInTheDocument();
    expect(screen.getByTestId('map')).toHaveTextContent('map failed');

    up = true;
    await tick(15_000);
    expect(screen.queryByText(/Refresh failed/)).toBeNull();
    expect(screen.getByTestId('map')).toHaveTextContent('map 0');
  });

  it('reports unavailable data while nothing has loaded', async () => {
    vi.spyOn(siemApi, 'dashboard').mockRejectedValue(new ApiError(0, null));
    vi.spyOn(siemApi, 'mapPoints').mockReturnValue(new Promise(() => undefined));
    renderApp('/dashboard');
    expect(screen.queryByRole('alert')).toBeNull();
    await flush();
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Dashboard data is unavailable. Retrying every 15 seconds…',
    );
  });

  it('aborts in-flight polls and stops polling on unmount', async () => {
    const signals: AbortSignal[] = [];
    const dashboard = vi.spyOn(siemApi, 'dashboard').mockImplementation((signal) => {
      if (signal) signals.push(signal);
      return new Promise(() => undefined);
    });
    vi.spyOn(siemApi, 'mapPoints').mockImplementation((signal) => {
      if (signal) signals.push(signal);
      return new Promise(() => undefined);
    });
    const { unmount } = renderApp('/dashboard');
    await flush();
    expect(screen.getByText('Loading dashboard…')).toBeInTheDocument();
    const calls = dashboard.mock.calls.length;

    unmount();
    expect(signals.length).toBeGreaterThan(0);
    expect(signals.every((signal) => signal.aborted)).toBe(true);
    await tick(60_000);
    expect(dashboard).toHaveBeenCalledTimes(calls);
  });
});
