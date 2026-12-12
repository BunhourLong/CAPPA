import { fireEvent, screen, within } from '@testing-library/react';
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
      { hour: '2026-03-04T01:00:00Z', count: 0 },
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

    const histogram = screen.getByRole('heading', { name: 'Threat Pulse' }).closest('section')!;
    const bars = [...histogram.querySelectorAll('svg rect')];
    expect(
      bars.map((bar) => [bar.querySelector('title')?.textContent, bar.getAttribute('height')]),
    ).toEqual([
      ['01:00 — 0 alert(s)', '0'],
      ['04:00 — 10 alert(s)', '100'],
    ]);
    expect(Number(bars[1]?.getAttribute('x')) - Number(bars[0]?.getAttribute('x'))).toBe(30);
    expect(histogram).toHaveTextContent('01:0002:0004:00');
    expect(histogram).toHaveTextContent('10 alerts across 2 hour(s) · UTC');

    const snapshot = screen.getByRole('heading', { name: 'Verdict' }).closest('section')!;
    expect(within(snapshot).getByText('Blocked IPs').nextSibling).toHaveTextContent('1');
    const states = screen.getByRole('heading', { name: 'Reputation Pipeline' }).closest('section')!;
    expect(within(states).getByText('Suspicious').nextSibling).toHaveTextContent('7');
    expect(within(states).getByText('Trusted').nextSibling).toHaveTextContent('0');

    const offenders = screen.getByRole('heading', { name: 'Top offenders' }).closest('section')!;
    expect(offenders).toHaveTextContent('9.50');
    expect(offenders).toHaveTextContent('30s');
    expect(offenders).toHaveTextContent('No active reasons');

    const transitions = screen
      .getByRole('heading', { name: 'Latest reputation transitions' })
      .closest('section')!;
    expect(transitions).toHaveTextContent('2026-03-03 23:02:03');
    expect(transitions).toHaveTextContent('suspicious -> blocked');
    expect(transitions).toHaveTextContent('3.00 -> 9.50');
    expect(transitions).toHaveTextContent('score threshold');
    expect(within(transitions).getByText('auto').className).toMatch(/tag/);
    expect(
      within(transitions).getByText('blocked').querySelector('[aria-hidden="true"]'),
    ).not.toBeNull();

    const countdowns = screen
      .getByRole('heading', {
        name: 'Active Blocks',
      })
      .closest('section')!;
    expect(countdowns).toHaveTextContent('manual');
    expect(countdowns).toHaveTextContent('until analyst review');
    expect(within(countdowns).getByText('Hold').className).toMatch(/tag/);
  });

  it('labels automatic blocks "Would block" in observe mode and shows the mode', async () => {
    const [manual] = FULL.blocked_ips;
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue({
      ...FULL,
      enforcement_mode: 'observe',
      blocked_ips: [manual!, { ...manual!, ip: '198.51.100.0', manual_blocked: false }],
    });
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    const blocks = screen.getByRole('heading', { name: 'Block decisions' }).closest('section')!;
    expect(blocks).toHaveTextContent('Observe mode');
    const [manualRow, autoRow] = within(blocks).getAllByRole('listitem');
    expect(manualRow).toHaveTextContent('Blocked');
    expect(manualRow).not.toHaveTextContent('Would block');
    expect(autoRow).toHaveTextContent('Would block');
    expect(screen.getByText('Blocked IPs').nextSibling).toHaveTextContent('1');
    const top = screen.getByRole('heading', { name: 'Top IPs by alerts' }).closest('section')!;
    expect(within(top).getAllByRole('listitem')[0]).toHaveTextContent('Would block');
  });

  it('announces the UTC peak and exposes every hourly value to keyboard and screen-reader users', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue(FULL);
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    expect(screen.getByText('Peak: 10 at 04:00 UTC')).toBeInTheDocument();
    const chart = screen.getByRole('group', { name: /Threat Pulse/ });
    chart.focus();
    expect(chart).toHaveFocus();
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(chart).toHaveAttribute('aria-label', expect.stringContaining('01:00 UTC: 0 alerts'));
    expect(screen.getByText('01:00 UTC: 0 alerts')).toBeInTheDocument();
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(chart).toHaveAttribute('aria-label', expect.stringContaining('04:00 UTC: 10 alerts'));
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(chart).toHaveAttribute('aria-label', expect.stringContaining('01:00 UTC: 0 alerts'));
    fireEvent.pointerOver(chart.querySelectorAll('svg rect')[1]!);
    expect(screen.getByText('04:00 UTC: 10 alerts')).toBeInTheDocument();
    const table = screen.getByRole('table', { name: 'Hourly alert counts (UTC)' });
    expect(table).toHaveClass('visually-hidden');
    expect(within(table).getAllByRole('row')).toHaveLength(3);
    expect(within(table).getByRole('row', { name: '04:00 10' })).toBeInTheDocument();
  });

  it('shows distinct UTC dates for the same hour across midnight', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue({
      ...FULL,
      analytics: {
        ...FULL.analytics,
        alerts_per_hour: [
          { hour: '2026-03-04T10:00:00Z', count: 40 },
          { hour: '2026-03-03T10:00:00Z', count: 2 },
        ],
      },
    });
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    expect(screen.getByText('Peak: 40 at 03-04 10:00 UTC')).toBeInTheDocument();
    const table = within(screen.getByRole('table', { name: 'Hourly alert counts (UTC)' }));
    expect(table.getByRole('row', { name: '03-03 10:00 2' })).toBeInTheDocument();
    expect(table.getByRole('row', { name: '03-04 10:00 40' })).toBeInTheDocument();

    const chart = screen.getByRole('group', { name: /Threat Pulse/ });
    expect(within(chart).getByText('03-03 10:00')).toBeInTheDocument();
    expect(within(chart).getByText('03-03 22:00')).toBeInTheDocument();
    expect(within(chart).getByText('03-04 10:00')).toBeInTheDocument();
    const [first, last] = chart.querySelectorAll('svg rect');
    expect(first?.querySelector('title')).toHaveTextContent('03-03 10:00 — 2 alert(s)');
    expect(last?.querySelector('title')).toHaveTextContent('03-04 10:00 — 40 alert(s)');

    chart.focus();
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(screen.getByText('03-03 10:00 UTC: 2 alerts')).toBeInTheDocument();
    fireEvent.keyDown(chart, { key: 'ArrowRight' });
    expect(screen.getByText('03-04 10:00 UTC: 40 alerts')).toBeInTheDocument();
    fireEvent.pointerOver(first!);
    expect(screen.getByText('03-03 10:00 UTC: 2 alerts')).toBeInTheDocument();
  });

  it('links IPs and verdict shortcuts and uses neutral state labels with dots', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue(FULL);
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    for (const link of screen.getAllByRole('link', { name: '203.0.113.9' })) {
      expect(link).toHaveAttribute('href', '/alerts?ip=203.0.113.9');
    }
    const verdict = screen.getByRole('region', { name: 'Verdict' });
    expect(within(verdict).getByText('Malicious').nextSibling).toHaveTextContent('3');
    expect(within(verdict).getByRole('link', { name: 'Open unresolved alerts' })).toHaveAttribute(
      'href',
      '/alerts?status=unresolved',
    );
    expect(within(verdict).getByRole('link', { name: 'Open blocked IP alerts' })).toHaveAttribute(
      'href',
      '/alerts?blocked_only=true',
    );
    const proportions = (section: HTMLElement) =>
      [...section.querySelectorAll<HTMLElement>('[class*="segmented-bar"] > span')].map(
        (segment) => segment.style.flexGrow,
      );
    expect(proportions(verdict)).toEqual(['3', '5', '4']);
    const pipeline = screen.getByRole('region', { name: 'Reputation Pipeline' });
    expect(proportions(pipeline)).toEqual(['7', '2']);
    const state = within(pipeline).getByText('Blocked');
    expect(state.nextSibling).toHaveTextContent('2');
    expect(state.className).toMatch(/state-label/);
    expect(state.querySelector('[aria-hidden="true"]')?.className).toMatch(/dot/);
  });

  it('renders a zero-only pulse without a false peak', async () => {
    vi.spyOn(siemApi, 'dashboard').mockResolvedValue(
      dashboardView({
        analytics: {
          ...dashboardView().analytics,
          alerts_per_hour: [{ hour: '2026-03-04T01:00:00Z', count: 0 }],
        },
      }),
    );
    vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
    renderApp('/dashboard');
    await flush();

    expect(screen.queryByText('Peak:', { exact: false })).toBeNull();
    const chart = screen.getByRole('group', { name: /Threat Pulse/ });
    expect(chart.querySelector('rect')).toHaveAttribute('height', '0');
    expect(screen.getByRole('row', { name: '01:00 0' })).toBeInTheDocument();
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
