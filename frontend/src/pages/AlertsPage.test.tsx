import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import type { AlertFilters, AlertsView } from '../core/models';
import { ApiError, siemApi } from '../core/siem-api';
import {
  alert,
  alertsView,
  flush,
  navigate,
  renderApp,
  signIn,
  tick,
  user,
} from '../test/fixtures';

const XSS = '<img src=x onerror=alert(1)>';
const NO_FILTERS: AlertFilters = { type: '', severity: '', status: '', ip: '', blockedOnly: false };

function mockAlerts(view: AlertsView = alertsView()) {
  return vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
}

const lastFilters = (spy: ReturnType<typeof mockAlerts>) => spy.mock.calls.at(-1)?.[0];
const location = () => screen.getByTestId('location').textContent;
const setup = () => userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
const row = (text: string) => screen.getByText(text).closest('tr') as HTMLElement;

async function open(path = '/alerts', role: 'analyst' | 'admin' = 'analyst') {
  signIn(user(role));
  const result = renderApp(path);
  await flush();
  return result;
}

describe('AlertsPage', () => {
  beforeAll(async () => {
    await import('./AlertsPage');
  });

  beforeEach(() => {
    vi.useFakeTimers();
  });

  it('hydrates filters from the URL and keeps an unknown URL type selectable', async () => {
    const alerts = mockAlerts(alertsView([], { alert_types: ['brute_force'] }));
    await open(
      '/alerts?type=payload_sqli&severity=high&status=safe&ip=203.0.113.7&blocked_only=true',
    );

    expect(document.title).toBe('Cappa Alerts');
    expect(lastFilters(alerts)).toEqual({
      type: 'payload_sqli',
      severity: 'high',
      status: 'safe',
      ip: '203.0.113.7',
      blockedOnly: true,
    });
    expect(screen.getByLabelText('Type')).toHaveValue('payload_sqli');
    expect(screen.getByRole('option', { name: 'payload sqli' })).toBeInTheDocument();
    expect(screen.getByLabelText('Severity')).toHaveValue('high');
    expect(screen.getByLabelText('Status')).toHaveValue('safe');
    expect(screen.getByLabelText('IP')).toHaveValue('203.0.113.7');
    expect(screen.getByRole('checkbox', { name: 'Blocked' })).toBeChecked();
    expect(screen.getByText('— filtered')).toBeInTheDocument();
    expect(screen.getByText('No alerts found.')).toBeInTheDocument();
  });

  it('applies dropdowns and the checkbox at once and syncs them to the URL', async () => {
    const alerts = mockAlerts();
    await open();
    const ui = setup();

    await ui.selectOptions(screen.getByLabelText('Severity'), 'medium');
    await flush();
    expect(lastFilters(alerts)).toEqual({ ...NO_FILTERS, severity: 'medium' });
    expect(location()).toBe('/alerts?severity=medium');

    await ui.click(screen.getByRole('checkbox', { name: 'Blocked' }));
    await flush();
    expect(lastFilters(alerts)).toEqual({ ...NO_FILTERS, severity: 'medium', blockedOnly: true });
    expect(location()).toBe('/alerts?severity=medium&blocked_only=true');

    await ui.click(screen.getByRole('button', { name: 'Clear filters' }));
    await flush();
    expect(lastFilters(alerts)).toEqual(NO_FILTERS);
    expect(location()).toBe('/alerts');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();
  });

  it('waits 600ms after typing before filtering by IP', async () => {
    const alerts = mockAlerts();
    await open();
    const ui = setup();

    await ui.type(screen.getByLabelText('IP'), ' 198.51.100.1 ');
    await tick(599);
    expect(lastFilters(alerts)?.ip).toBe('');
    await tick(1);
    await flush();
    expect(lastFilters(alerts)?.ip).toBe('198.51.100.1');
    expect(location()).toBe('/alerts?ip=198.51.100.1');
  });

  it('follows the URL IP on history navigation and keeps it when another filter changes', async () => {
    const alerts = mockAlerts();
    await open('/alerts?ip=192.0.2.1');
    const ui = setup();

    await act(() => navigate('/alerts?ip=192.0.2.2'));
    await flush();
    expect(screen.getByLabelText('IP')).toHaveValue('192.0.2.2');

    await ui.selectOptions(screen.getByLabelText('Severity'), 'high');
    await tick(600);
    await flush();
    expect(location()).toBe('/alerts?severity=high&ip=192.0.2.2');
    expect(lastFilters(alerts)?.ip).toBe('192.0.2.2');
  });

  it('drops a pending IP draft when history moves to another entry with the same IP', async () => {
    const alerts = mockAlerts();
    await open('/alerts?severity=high');
    const ui = setup();

    await ui.type(screen.getByLabelText('IP'), '198.51.100.9');
    await act(() => navigate('/alerts?severity=medium'));
    await flush();
    expect(screen.getByLabelText('IP')).toHaveValue('');
    await tick(600);
    await flush();
    expect(location()).toBe('/alerts?severity=medium');
    expect(lastFilters(alerts)).toEqual({ ...NO_FILTERS, severity: 'medium' });
  });

  it('polls every 5 seconds', async () => {
    const alerts = mockAlerts();
    await open();
    const calls = alerts.mock.calls.length;
    await tick(4_999);
    expect(alerts).toHaveBeenCalledTimes(calls);
    await tick(1);
    expect(alerts).toHaveBeenCalledTimes(calls + 1);
  });

  it('keeps the last alerts with a stale notice when a refresh fails', async () => {
    let up = true;
    vi.spyOn(siemApi, 'alerts').mockImplementation(() =>
      up ? Promise.resolve(alertsView()) : Promise.reject(new ApiError(500, null)),
    );
    await open();
    up = false;
    await tick(5_000);
    expect(screen.getByText('Many failed logins')).toBeInTheDocument();
    expect(screen.getByText('Refresh failed — showing last loaded alerts.')).toBeInTheDocument();
  });

  it('reports unavailable alerts before any load succeeds', async () => {
    vi.spyOn(siemApi, 'alerts').mockRejectedValue(new ApiError(0, null));
    await open();
    expect(
      screen.getByText('Alerts are unavailable. Retrying every 5 seconds…'),
    ).toBeInTheDocument();
  });

  it('renders the row, expands details and remembers the expansion', async () => {
    mockAlerts(
      alertsView([
        alert({
          metadata: { payload: XSS, window_seconds: 60 },
          reputation_reasons: ['score_threshold'],
        }),
      ]),
    );
    await open();
    const ui = setup();
    const line = row('Many failed logins');
    expect(line).toHaveTextContent('2026-03-04 05:06:07');
    expect(line).toHaveTextContent('85%');
    expect(line).toHaveTextContent('4.50');

    await ui.click(screen.getByRole('button', { name: 'Show details for alert 1' }));
    expect(screen.getByRole('button', { name: 'Hide details for alert 1' })).toHaveAttribute(
      'aria-expanded',
      'true',
    );
    const evidence = screen.getByText(XSS);
    expect(evidence.tagName).toBe('PRE');
    expect(document.querySelector('main img')).toBeNull();
    expect(screen.getByText('window seconds')).toBeInTheDocument();
    expect(screen.getByText('score_threshold')).toBeInTheDocument();
    expect(screen.getByText('Paris, France')).toBeInTheDocument();
    expect(
      screen.getByText('Multiple failed login attempts indicating a credential attack.'),
    ).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('cybersiem-expanded-alerts') ?? '')).toEqual([1]);

    // Clicking the row itself toggles too.
    await ui.click(line);
    expect(screen.queryByText(XSS)).toBeNull();
    expect(JSON.parse(localStorage.getItem('cybersiem-expanded-alerts') ?? '')).toEqual([]);
  });

  it('restores valid stored expansions and forgets rows no longer listed', async () => {
    localStorage.setItem('cybersiem-expanded-alerts', JSON.stringify([1, 999, 'x', null]));
    mockAlerts(alertsView([alert({ metadata: { payload: 'stored' } })]));
    await open();
    expect(screen.getByText('stored')).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('cybersiem-expanded-alerts') ?? '')).toEqual([1]);
  });

  it('survives corrupt stored expansions', async () => {
    localStorage.setItem('cybersiem-expanded-alerts', '{not json');
    mockAlerts();
    await open();
    expect(screen.getByRole('button', { name: 'Show details for alert 1' })).toBeInTheDocument();
  });

  it('marks the current status pressed and changes status', async () => {
    const alerts = mockAlerts();
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());
    await open();
    const ui = setup();
    const group = screen.getByRole('group', { name: 'Alert status' });

    const current = within(group).getByRole('button', { name: 'Unresolved' });
    expect(current).toHaveAttribute('aria-pressed', 'true');
    expect(current).toBeDisabled();
    const calls = alerts.mock.calls.length;

    await ui.click(within(group).getByRole('button', { name: 'Safe' }));
    await flush();
    expect(setStatus).toHaveBeenCalledWith(1, 'safe');
    expect(alerts.mock.calls.length).toBeGreaterThan(calls);
  });

  it('disables every control for an IP while one of its actions runs', async () => {
    mockAlerts(alertsView([alert(), alert({ id: 2, message: 'Second alert' })]));
    let finish!: () => void;
    const block = vi
      .spyOn(siemApi, 'blockIp')
      .mockReturnValue(new Promise((resolve) => (finish = () => resolve(alert() as never))));
    await open();
    const ui = setup();

    const [first, second] = screen.getAllByRole('button', { name: 'Manual block IP' });
    await ui.click(first!);
    expect(first).toBeDisabled();
    expect(second).toBeDisabled();
    await ui.click(second!);
    expect(block).toHaveBeenCalledTimes(1);
    expect(block).toHaveBeenCalledWith('203.0.113.7', '/login');

    finish();
    await flush();
    expect(first).toBeEnabled();
  });

  it('starts one write when two same-IP buttons are clicked before a re-render', async () => {
    mockAlerts(alertsView([alert(), alert({ id: 2, message: 'Second alert' })]));
    const block = vi.spyOn(siemApi, 'blockIp').mockResolvedValue(alert() as never);
    await open();

    const [first, second] = screen.getAllByRole('button', { name: 'Manual block IP' });
    act(() => {
      first!.click();
      second!.click();
    });
    await flush();
    expect(block).toHaveBeenCalledTimes(1);
  });

  it('offers release, hold and admin controls by IP state and role', async () => {
    mockAlerts(
      alertsView([
        alert({ id: 1, ip: '198.51.100.1', manual_blocked: true }),
        alert({
          id: 2,
          ip: '198.51.100.2',
          current_state: 'blocked',
          alert_hold_active: true,
          unresolved_alert_count: 2,
          malicious_alert_count: 1,
        }),
        alert({
          id: 3,
          ip: '198.51.100.3',
          whitelist: true,
          analyst_override: 'suppress_auto_block',
          cooldown_countdown_seconds: 60,
        }),
      ]),
    );
    const release = vi.spyOn(siemApi, 'releaseIp').mockResolvedValue({} as never);
    const control = vi.spyOn(siemApi, 'ipControl').mockResolvedValue({} as never);
    await open('/alerts', 'admin');
    const ui = setup();

    await ui.click(within(row('198.51.100.1')).getByRole('button', { name: 'Release block' }));
    await flush();
    expect(release).toHaveBeenCalledWith('198.51.100.1');

    const held = row('198.51.100.2');
    expect(within(held).getByRole('button', { name: 'Hold active (3 pending)' })).toBeDisabled();
    await ui.click(within(held).getByRole('button', { name: 'Force release (admin)' }));
    await flush();
    expect(control).toHaveBeenLastCalledWith('198.51.100.2', 'force_unblock');
    await ui.click(within(held).getByRole('button', { name: 'Trust IP' }));
    await flush();
    expect(control).toHaveBeenLastCalledWith('198.51.100.2', 'trust');
    await ui.click(within(held).getByRole('button', { name: 'Suppress 1h' }));
    await flush();
    expect(control).toHaveBeenLastCalledWith('198.51.100.2', 'suppress_auto_block');

    const trusted = row('198.51.100.3');
    await ui.click(within(trusted).getByRole('button', { name: 'Remove trust' }));
    await flush();
    expect(control).toHaveBeenLastCalledWith('198.51.100.3', 'clear_trust');
    await ui.click(within(trusted).getByRole('button', { name: 'End suppression' }));
    await flush();
    expect(control).toHaveBeenLastCalledWith('198.51.100.3', 'clear_override');
  });

  it('hides admin-only controls from analysts', async () => {
    mockAlerts(alertsView([alert({ current_state: 'blocked', alert_hold_active: true })]));
    await open('/alerts', 'analyst');
    expect(screen.getByRole('button', { name: 'Hold active (3 pending)' })).toBeInTheDocument();
    for (const name of ['Force release (admin)', 'Trust IP', 'Suppress 1h', 'Clear all alerts']) {
      expect(screen.queryByRole('button', { name })).toBeNull();
    }
  });

  it('asks before clearing all alerts', async () => {
    mockAlerts();
    const clear = vi.spyOn(siemApi, 'clearAlerts').mockResolvedValue({ deleted: 1 });
    const confirm = vi
      .spyOn(window, 'confirm')
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    await open('/alerts', 'admin');
    const ui = setup();

    await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
    expect(confirm).toHaveBeenCalledWith('Delete ALL alerts permanently? This cannot be undone.');
    expect(clear).not.toHaveBeenCalled();

    await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
    expect(clear).toHaveBeenCalledTimes(1);
  });

  it('shows a dismissible error for failed actions but leaves 401/403 to the redirects', async () => {
    mockAlerts();
    const setStatus = vi
      .spyOn(siemApi, 'setAlertStatus')
      .mockRejectedValueOnce(new ApiError(409, 'Alert changed meanwhile'))
      .mockRejectedValueOnce(new ApiError(403, 'Analyst role required'));
    await open();
    const ui = setup();

    await ui.click(screen.getByRole('button', { name: 'Safe' }));
    await flush();
    expect(screen.getByRole('alert')).toHaveTextContent('Alert changed meanwhile');
    await ui.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByRole('alert')).toBeNull();

    await ui.click(screen.getByRole('button', { name: 'Safe' }));
    await flush();
    expect(setStatus).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('alert')).toBeNull();
  });
});
