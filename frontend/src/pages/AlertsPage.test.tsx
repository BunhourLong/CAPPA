// shortcut: no @types/node, so tsc cannot type this; drop both ts-expect-error lines once it is added.
// @ts-expect-error untyped Node built-in
import { readFileSync } from 'node:fs';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import type { AlertFilters, AlertsView } from '../core/models';
import * as sessionModule from '../core/session';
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
import AlertsPage from './AlertsPage';

const XSS_IMG = '<img src=x onerror=alert(1)>';
const XSS_SCRIPT = '<script>alert(1)</script>';
const NO_FILTERS: AlertFilters = { type: '', severity: '', status: '', ip: '', blockedOnly: false };

function mockAlerts(view: AlertsView = alertsView()) {
  return vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
}

const lastFilters = (spy: ReturnType<typeof mockAlerts>) => spy.mock.calls.at(-1)?.[0];
const location = () => screen.getByTestId('location').textContent;
const setup = () => userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
const getSheet = () => screen.getByRole('region', { name: 'Alert details' });
const getQueue = () => screen.getByRole('list', { name: 'Alert queue' });

function mockViewportWidth(initialWidth: number) {
  const originalMatchMedia = window.matchMedia;
  let width = initialWidth;
  const wideListeners = new Set<(event: MediaQueryListEvent) => void>();
  const matchesQuery = (q: string) => {
    if (q === '(min-width: 960px)') return width >= 960;
    if (q === '(max-width: 959px)') return width <= 959;
    return false;
  };
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: vi.fn((q: string) => ({
      get matches() {
        return matchesQuery(q);
      },
      media: q,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn((type: string, cb: (event: MediaQueryListEvent) => void) => {
        if (type === 'change' && q === '(min-width: 960px)') wideListeners.add(cb);
      }),
      removeEventListener: vi.fn((type: string, cb: (event: MediaQueryListEvent) => void) => {
        if (type === 'change') wideListeners.delete(cb);
      }),
      dispatchEvent: vi.fn(),
    })),
  });
  return {
    setWidth(next: number) {
      width = next;
      act(() => {
        for (const cb of wideListeners) {
          cb({ matches: width >= 960, media: '(min-width: 960px)' } as MediaQueryListEvent);
        }
        window.dispatchEvent(new Event('resize'));
      });
    },
    restore() {
      Object.defineProperty(window, 'matchMedia', {
        configurable: true,
        writable: true,
        value: originalMatchMedia,
      });
    },
  };
}

async function open(path = '/alerts', role: 'analyst' | 'admin' = 'analyst') {
  signIn(user(role));
  const result = renderApp(path);
  await flush();
  return result;
}

describe('AlertsPage', () => {
  beforeAll(async () => {
    Object.defineProperties(HTMLDialogElement.prototype, {
      showModal: {
        value(this: HTMLDialogElement) {
          this.open = true;
        },
        configurable: true,
      },
      close: {
        value(this: HTMLDialogElement) {
          this.open = false;
        },
        configurable: true,
      },
    });
    await import('./AlertsPage');
  });

  beforeEach(() => {
    vi.useFakeTimers();
  });

  it('hydrates valid filters from URL, keeps unknown URL type, and drops invalid enums', async () => {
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
    expect(screen.getByLabelText('IP')).toHaveValue('203.0.113.7');
    expect(screen.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'false');
    expect(screen.getByRole('button', { name: 'High severity' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(screen.getByRole('button', { name: 'Blocked only' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(screen.getByText('— filtered')).toBeInTheDocument();
    expect(screen.getByText('No alerts found.')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Clear filters' })).toHaveLength(1);

    await act(() => navigate('/alerts?status=bogus&severity=HIGH'));
    await flush();
    expect(lastFilters(alerts)).toEqual(NO_FILTERS);
    expect(screen.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('toggles preset chips, syncs URL, flushes pending IP draft, and clears filters', async () => {
    const alerts = mockAlerts();
    await open();
    const ui = setup();

    expect(screen.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'true');

    await ui.click(screen.getByRole('button', { name: 'Needs review' }));
    await flush();
    expect(screen.getByRole('button', { name: 'Needs review' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(screen.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'false');
    expect(location()).toBe('/alerts?status=unresolved');
    expect(lastFilters(alerts)).toEqual({ ...NO_FILTERS, status: 'unresolved' });

    await ui.click(screen.getByRole('button', { name: 'High severity' }));
    await flush();
    expect(location()).toBe('/alerts?severity=high&status=unresolved');
    expect(lastFilters(alerts)).toEqual({ ...NO_FILTERS, severity: 'high', status: 'unresolved' });

    const quickFilters = within(screen.getByRole('group', { name: 'Quick filters' }));
    await ui.click(quickFilters.getByRole('button', { name: 'Malicious' }));
    await flush();
    expect(location()).toBe('/alerts?severity=high&status=malicious');
    expect(quickFilters.getByRole('button', { name: 'Malicious' })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(quickFilters.getByRole('button', { name: 'Needs review' })).toHaveAttribute(
      'aria-pressed',
      'false',
    );

    // Typing an IP draft and clicking a chip flushes the draft immediately.
    await ui.type(screen.getByLabelText('IP'), ' 198.51.100.7 ');
    await ui.click(screen.getByRole('button', { name: 'Blocked only' }));
    await flush();
    expect(location()).toBe(
      '/alerts?severity=high&status=malicious&ip=198.51.100.7&blocked_only=true',
    );
    expect(lastFilters(alerts)).toEqual({
      type: '',
      severity: 'high',
      status: 'malicious',
      ip: '198.51.100.7',
      blockedOnly: true,
    });

    // Toggling a chip off removes its param.
    await ui.click(screen.getByRole('button', { name: 'Blocked only' }));
    await flush();
    expect(location()).toBe('/alerts?severity=high&status=malicious&ip=198.51.100.7');

    // Clicking All resets all filters and IP draft.
    await ui.click(screen.getByRole('button', { name: 'All' }));
    await flush();
    expect(location()).toBe('/alerts');
    expect(lastFilters(alerts)).toEqual(NO_FILTERS);
    expect(screen.getByLabelText('IP')).toHaveValue('');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();

    // Selecting a Type also flushes IP draft and Clear filters resets it.
    await ui.type(screen.getByLabelText('IP'), '203.0.113.4');
    await ui.selectOptions(screen.getByLabelText('Type'), 'payload_sqli');
    await flush();
    expect(location()).toBe('/alerts?type=payload_sqli&ip=203.0.113.4');

    await ui.click(screen.getByRole('button', { name: 'Clear filters' }));
    await flush();
    expect(location()).toBe('/alerts');
    expect(lastFilters(alerts)).toEqual(NO_FILTERS);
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

    await ui.click(screen.getByRole('button', { name: 'High severity' }));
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

  it('polls every 5 seconds and preserves selectedId when new alerts prepend', async () => {
    let current = alertsView([
      alert({ id: 1, message: 'First alert' }),
      alert({ id: 2, ip: '198.51.100.2', message: 'Second alert' }),
    ]);
    const alerts = vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
    await open();
    const ui = setup();

    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    expect(within(getSheet()).getByText('Second alert')).toBeInTheDocument();

    const calls = alerts.mock.calls.length;
    await tick(4_999);
    expect(alerts).toHaveBeenCalledTimes(calls);

    current = alertsView([
      alert({ id: 3, ip: '198.51.100.3', message: 'Prepended alert' }),
      alert({ id: 1, message: 'First alert' }),
      alert({ id: 2, ip: '198.51.100.2', message: 'Second alert' }),
    ]);
    await tick(1);
    await flush();
    expect(alerts).toHaveBeenCalledTimes(calls + 1);
    expect(within(getSheet()).getByText('Second alert')).toBeInTheDocument();
  });

  it('keeps the last alerts with a stale notice when a refresh fails', async () => {
    let up = true;
    vi.spyOn(siemApi, 'alerts').mockImplementation(() =>
      up ? Promise.resolve(alertsView()) : Promise.reject(new ApiError(500, null)),
    );
    await open();
    up = false;
    await tick(5_000);
    expect(within(getQueue()).getByText('Many failed logins')).toBeInTheDocument();
    expect(screen.getByText('Refresh failed — showing last loaded alerts.')).toBeInTheDocument();
  });

  it('reports unavailable alerts before any load succeeds', async () => {
    vi.spyOn(siemApi, 'alerts').mockRejectedValue(new ApiError(0, null));
    await open();
    expect(
      screen.getByText('Alerts are unavailable. Retrying every 5 seconds…'),
    ).toBeInTheDocument();
  });

  it('renders master-detail without table/localStorage, shows 5-step stepper, and escapes XSS in queue and pre', async () => {
    const getItem = vi.spyOn(Storage.prototype, 'getItem');
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    mockAlerts(
      alertsView([
        alert({
          id: 1,
          message: XSS_SCRIPT,
          current_state: 'throttled',
          metadata: { payload: XSS_IMG, window_seconds: 60 },
          reputation_reasons: ['score_threshold'],
        }),
        alert({
          id: 2,
          ip: '198.51.100.22',
          type: 'payload_sqli',
          current_state: 'blocked',
          message: 'SQLi probe',
        }),
      ]),
    );
    await open();
    const ui = setup();

    expect(document.querySelector('table')).toBeNull();
    expect(getItem).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();

    const queue = getQueue();
    const sheet = getSheet();
    expect(within(queue).getByText(XSS_SCRIPT)).toBeInTheDocument();
    expect(within(sheet).getByText('2026-03-04 05:06:07')).toBeInTheDocument();
    expect(within(sheet).getByText(/85%/)).toBeInTheDocument();
    expect(within(sheet).getByText('4.50')).toBeInTheDocument();

    const evidence = within(sheet).getByText(XSS_IMG);
    expect(evidence.tagName).toBe('PRE');
    expect(document.querySelector('main img')).toBeNull();
    expect(document.querySelector('main script')).toBeNull();
    expect(within(sheet).getByText('window seconds')).toBeInTheDocument();
    expect(within(sheet).getByText('score_threshold')).toBeInTheDocument();
    expect(within(sheet).getByText('Paris, France')).toBeInTheDocument();
    expect(
      within(sheet).getByText('Multiple failed login attempts indicating a credential attack.'),
    ).toBeInTheDocument();

    const stepper = within(sheet).getByRole('list', { name: 'Reputation state' });
    const steps = within(stepper).getAllByRole('listitem');
    expect(steps.map((el) => el.textContent?.trim())).toEqual([
      'Trusted',
      'Unknown',
      'Suspicious',
      'Throttled',
      'Blocked',
    ]);
    expect(steps[3]).toHaveAttribute('aria-current', 'step');
    expect(steps[0]).not.toHaveAttribute('aria-current');

    // Clicking second queue row switches the right sheet to a freshly mounted alert region.
    await ui.click(within(queue).getByRole('button', { name: /#2/ }));
    const nextSheet = getSheet();
    expect(within(nextSheet).getByText('SQLi probe')).toBeInTheDocument();
    expect(
      within(within(nextSheet).getByRole('list', { name: 'Reputation state' })).getAllByRole(
        'listitem',
      )[4],
    ).toHaveAttribute('aria-current', 'step');
  });

  it.each([
    [
      'null reputation fields',
      { current_state: null, reputation_status: null, manual_blocked: false },
      'Unknown',
      'unknown',
    ],
    [
      'manual block over a suspicious state',
      { current_state: 'suspicious', manual_blocked: true, blocked_reason: 'manual_block' },
      'Blocked',
      'blocked (manual block)',
    ],
  ])(
    'shows one state in queue, stepper and IP enforcement for %s',
    async (_name, fields, label, enforcement) => {
      mockAlerts(alertsView([alert({ id: 1, ...fields })]));
      await open();

      expect(within(getQueue()).getByText(label)).toBeInTheDocument();
      const stepper = within(getSheet()).getByRole('list', { name: 'Reputation state' });
      expect(stepper.querySelector('[aria-current="step"]')).toHaveTextContent(label);
      expect(within(getSheet()).getByText('IP enforcement').nextElementSibling?.textContent).toBe(
        enforcement,
      );
    },
  );

  it('supports J/K, focused ArrowDown/ArrowUp, U/S/M verdicts, / and Esc in IP filter, and suppresses shortcuts in inputs/palette/confirm/modifiers', async () => {
    mockAlerts(
      alertsView([
        alert({ id: 1, status: 'unresolved', message: 'Alert one' }),
        alert({ id: 2, status: 'unresolved', message: 'Alert two' }),
        alert({ id: 3, status: 'safe', message: 'Alert three' }),
      ]),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());
    const { container } = await open('/alerts', 'admin');
    const ui = setup();

    expect(screen.getByText(/J\/K move · U\/S\/M verdict · \/ filter ·/)).toBeInTheDocument();
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();

    // J / K move selection.
    await ui.keyboard('j');
    expect(within(getSheet()).getByText('Alert two')).toBeInTheDocument();
    await ui.keyboard('k');
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();

    // Focused-queue ArrowDown / ArrowUp move selection and focus.
    const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    row1.focus();
    await ui.keyboard('{ArrowDown}');
    expect(row2).toHaveFocus();
    expect(within(getSheet()).getByText('Alert two')).toBeInTheDocument();
    await ui.keyboard('{ArrowUp}');
    expect(row1).toHaveFocus();
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();

    // U/S/M verdicts (and ignore already-active status + repeat).
    await ui.keyboard('u');
    expect(setStatus).not.toHaveBeenCalled();
    fireEvent.keyDown(document.body, { key: 's', repeat: true });
    expect(setStatus).not.toHaveBeenCalled();

    await ui.keyboard('s');
    await flush();
    expect(setStatus).toHaveBeenLastCalledWith(1, 'safe');

    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenLastCalledWith(1, 'malicious');

    await ui.keyboard('j');
    await ui.keyboard('j');
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();
    await ui.keyboard('u');
    await flush();
    expect(setStatus).toHaveBeenLastCalledWith(3, 'unresolved');
    setStatus.mockClear();

    // Modifier combos never fire shortcuts.
    for (const modifier of [{ metaKey: true }, { ctrlKey: true }, { altKey: true }]) {
      fireEvent.keyDown(document.body, { key: 's', ...modifier });
      fireEvent.keyDown(document.body, { key: 'k', ...modifier });
    }
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();

    // / focuses IP input; Esc clears non-empty draft immediately, second Esc blurs.
    const ipInput = screen.getByLabelText('IP');
    await ui.keyboard('/');
    expect(ipInput).toHaveFocus();

    await ui.type(ipInput, 'jkmus');
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();
    expect(ipInput).toHaveValue('jkmus');

    await ui.keyboard('{Escape}');
    await flush();
    expect(ipInput).toHaveValue('');
    expect(ipInput).toHaveFocus();
    expect(location()).toBe('/alerts');

    await ui.keyboard('{Escape}');
    expect(ipInput).not.toHaveFocus();

    // Suppressed inside select, textarea, and contenteditable.
    const typeSelect = screen.getByLabelText('Type');
    fireEvent.keyDown(typeSelect, { key: 's' });
    fireEvent.keyDown(typeSelect, { key: 'k' });

    const textarea = document.createElement('textarea');
    const editable = document.createElement('div');
    editable.setAttribute('contenteditable', 'true');
    const innerSpan = document.createElement('span');
    editable.append(innerSpan);
    container.append(textarea, editable);

    for (const target of [textarea, innerSpan]) {
      fireEvent.keyDown(target, { key: 's' });
      fireEvent.keyDown(target, { key: 'k' });
    }
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();

    // Suppressed when CommandPalette is open.
    await ui.click(screen.getByRole('button', { name: /Jump to/ }));
    expect(screen.getByRole('dialog', { name: 'Jump to…' })).toBeVisible();
    fireEvent.keyDown(document.body, { key: 's' });
    fireEvent.keyDown(document.body, { key: 'k' });
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();
    await ui.keyboard('{Escape}');

    // Suppressed when an inline confirmation is open.
    await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    fireEvent.keyDown(document.body, { key: 's' });
    fireEvent.keyDown(document.body, { key: 'k' });
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert three')).toBeInTheDocument();
  });

  it('marks the current status pressed and changes status via click', async () => {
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

  const expectDescribed = (prompt: string) => {
    for (const el of [
      screen.getByRole('group', { name: 'Confirm action' }),
      screen.getByRole('button', { name: 'Cancel' }),
      screen.getByRole('button', { name: 'Confirm' }),
    ]) {
      expect(el).toHaveAccessibleDescription(prompt);
    }
  };

  it('uses inline two-step confirmations (never window.confirm) for all high-impact actions and cancels on Esc, selection change, or role change', async () => {
    mockAlerts(
      alertsView([
        alert({ id: 1, ip: '198.51.100.1', manual_blocked: false }),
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
    const windowConfirm = vi.spyOn(window, 'confirm');
    const clear = vi.spyOn(siemApi, 'clearAlerts').mockResolvedValue({ deleted: 3 });
    const block = vi.spyOn(siemApi, 'blockIp').mockResolvedValue({} as never);
    const control = vi.spyOn(siemApi, 'ipControl').mockResolvedValue({} as never);

    await open('/alerts', 'admin');
    const ui = setup();

    // 1. Clear all alerts: Cancel auto-focused, Esc cancels + restores focus with zero API calls, Confirm calls API.
    const clearTrigger = screen.getByRole('button', { name: 'Clear all alerts' });
    await ui.click(clearTrigger);
    expect(windowConfirm).not.toHaveBeenCalled();
    expect(clear).not.toHaveBeenCalled();
    expectDescribed('Archive all alerts? They leave every list and stop counting toward blocks.');
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await ui.keyboard('{Escape}');
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(clearTrigger).toHaveFocus();
    expect(clear).not.toHaveBeenCalled();

    await ui.click(clearTrigger);
    await ui.click(screen.getByRole('button', { name: 'Confirm' }));
    await flush();
    expect(clear).toHaveBeenCalledTimes(1);

    // 2. Manual block IP: first click opens confirm, selecting another alert auto-cancels.
    const blockTrigger = within(getSheet()).getByRole('button', { name: 'Manual block IP' });
    await ui.click(blockTrigger);
    expect(block).not.toHaveBeenCalled();
    expectDescribed('Manually block 198.51.100.1?');
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(block).not.toHaveBeenCalled();

    // Back to alert #1 and confirm Manual block IP.
    await ui.click(within(getQueue()).getByRole('button', { name: /#1/ }));
    await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
    await ui.click(screen.getByRole('button', { name: 'Confirm' }));
    await flush();
    expect(block).toHaveBeenCalledWith('198.51.100.1', '/login');

    // 3. Alert #2: Force release, Trust IP, Suppress 1h all require inline confirm.
    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    for (const [label, action] of [
      ['Force release', 'force_unblock'],
      ['Trust IP', 'trust'],
      ['Suppress 1h', 'suppress_auto_block'],
    ] as const) {
      const btn = within(getSheet()).getByRole('button', { name: label });
      await ui.click(btn);
      expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
      await ui.click(screen.getByRole('button', { name: 'Cancel' }));
      expect(btn).toHaveFocus();
      expect(control).not.toHaveBeenCalledWith('198.51.100.2', action);

      await ui.click(btn);
      await ui.click(screen.getByRole('button', { name: 'Confirm' }));
      await flush();
      expect(control).toHaveBeenLastCalledWith('198.51.100.2', action);
    }

    // 4. Alert #3: Remove trust, End suppression require inline confirm.
    await ui.click(within(getQueue()).getByRole('button', { name: /#3/ }));
    for (const [label, action] of [
      ['Remove trust', 'clear_trust'],
      ['End suppression', 'clear_override'],
    ] as const) {
      await ui.click(within(getSheet()).getByRole('button', { name: label }));
      expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
      await ui.click(screen.getByRole('button', { name: 'Confirm' }));
      await flush();
      expect(control).toHaveBeenLastCalledWith('198.51.100.3', action);
    }

    expect(windowConfirm).not.toHaveBeenCalled();
  });

  it('auto-cancels an open confirmation when session role drops from admin to analyst', async () => {
    mockAlerts(alertsView([alert()]));
    let isAdmin = true;
    const baseSession: sessionModule.Session = {
      user: user('admin'),
      isAnalyst: true,
      isAdmin: true,
      load: vi.fn().mockResolvedValue(user('admin')),
      login: vi.fn().mockResolvedValue(undefined),
      logout: vi.fn().mockResolvedValue(undefined),
      logoutError: null,
      signingOut: false,
      clear: vi.fn(),
    };
    vi.spyOn(sessionModule, 'useSession').mockImplementation(() => ({
      ...baseSession,
      user: isAdmin ? user('admin') : user('analyst'),
      isAdmin,
    }));

    const { rerender } = render(
      <MemoryRouter initialEntries={['/alerts']}>
        <AlertsPage />
      </MemoryRouter>,
    );
    await flush();
    const ui = setup();

    await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    isAdmin = false;
    rerender(
      <MemoryRouter initialEntries={['/alerts']}>
        <AlertsPage />
      </MemoryRouter>,
    );
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Clear all alerts' })).toBeNull();
    expect(screen.getByRole('main')).toHaveFocus();
  });

  it('shows Alert Hold callout with disabled Release block and hides all admin controls from analysts', async () => {
    mockAlerts(
      alertsView([
        alert({
          id: 1,
          current_state: 'blocked',
          alert_hold_active: true,
          unresolved_alert_count: 2,
          malicious_alert_count: 1,
        }),
        alert({
          id: 2,
          ip: '198.51.100.55',
          current_state: 'blocked',
          alert_hold_active: true,
          unresolved_alert_count: 0,
          malicious_alert_count: 0,
        }),
      ]),
    );
    await open('/alerts', 'analyst');
    const ui = setup();

    const releaseBtn = within(getSheet()).getByRole('button', { name: 'Release block' });
    expect(releaseBtn).toBeDisabled();
    expect(releaseBtn).toHaveAttribute(
      'title',
      'Alert hold active — mark all alerts safe before releasing',
    );
    const describedBy = releaseBtn.getAttribute('aria-describedby');
    expect(describedBy).toBeTruthy();
    const callout = document.getElementById(describedBy!);
    expect(callout).toHaveTextContent(/3 alert\(s\) pending review/);

    for (const name of [
      'Force release',
      'Trust IP',
      'Remove trust',
      'Suppress 1h',
      'End suppression',
      'Clear all alerts',
    ]) {
      expect(screen.queryByRole('button', { name })).toBeNull();
    }

    // Older-alert hold copy when pendingReview === 0.
    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    const olderBtn = within(getSheet()).getByRole('button', { name: 'Release block' });
    expect(olderBtn).toBeDisabled();
    const olderCallout = document.getElementById(olderBtn.getAttribute('aria-describedby')!);
    expect(olderCallout).toHaveTextContent(
      /older unresolved\/malicious alert\(s\) pending review/i,
    );
  });

  it('releases a non-held blocked IP directly and blocks synchronous double-clicks across verdicts, confirm, and release', async () => {
    mockAlerts(
      alertsView([
        alert({ id: 1, ip: '203.0.113.7', manual_blocked: true, alert_hold_active: false }),
        alert({
          id: 2,
          ip: '203.0.113.7',
          manual_blocked: true,
          alert_hold_active: false,
          message: 'Second same-IP alert',
        }),
        alert({ id: 3, ip: '198.51.100.9', manual_blocked: false, message: 'Unblocked IP' }),
      ]),
    );

    let finishRelease!: () => void;
    const release = vi
      .spyOn(siemApi, 'releaseIp')
      .mockReturnValue(new Promise((resolve) => (finishRelease = () => resolve({} as never))));
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());
    const block = vi.spyOn(siemApi, 'blockIp').mockResolvedValue({} as never);

    await open();
    const ui = setup();

    // Synchronous double-click on direct Release block fires once and disables same-IP controls on alert #2 too.
    const releaseBtn = within(getSheet()).getByRole('button', { name: 'Release block' });
    act(() => {
      releaseBtn.click();
      releaseBtn.click();
    });
    expect(release).toHaveBeenCalledTimes(1);
    expect(release).toHaveBeenCalledWith('203.0.113.7');
    expect(releaseBtn).toBeDisabled();

    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    expect(within(getSheet()).getByRole('button', { name: 'Release block' })).toBeDisabled();

    finishRelease();
    await flush();
    expect(within(getSheet()).getByRole('button', { name: 'Release block' })).toBeEnabled();

    // Synchronous double-click on verdict Safe fires once.
    const safeBtn = within(getSheet()).getByRole('button', { name: 'Safe' });
    act(() => {
      safeBtn.click();
      safeBtn.click();
    });
    await flush();
    expect(setStatus).toHaveBeenCalledTimes(1);

    // Synchronous double-click on inline Confirm for Manual block IP fires once.
    await ui.click(within(getQueue()).getByRole('button', { name: /#3/ }));
    await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
    const confirmBtn = screen.getByRole('button', { name: 'Confirm' });
    act(() => {
      confirmBtn.click();
      confirmBtn.click();
    });
    await flush();
    expect(block).toHaveBeenCalledTimes(1);
  });

  it('toggles data-mobile-view between queue and sheet with Back to queue and resets to queue when empty', async () => {
    let view = alertsView([
      alert({ id: 1, message: 'First mobile alert' }),
      alert({ id: 2, message: 'Second mobile alert' }),
    ]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    const { container } = await open();
    const ui = setup();

    const workspace = container.querySelector('[data-mobile-view]') as HTMLElement;
    expect(workspace).not.toBeNull();
    expect(workspace).toHaveAttribute('data-mobile-view', 'queue');

    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    expect(workspace).toHaveAttribute('data-mobile-view', 'sheet');

    await ui.click(within(getSheet()).getByRole('button', { name: 'Back to queue' }));
    expect(workspace).toHaveAttribute('data-mobile-view', 'queue');

    // Selecting again, then polling empty resets to queue and stays queue when alerts return.
    await ui.click(within(getQueue()).getByRole('button', { name: /#1/ }));
    expect(workspace).toHaveAttribute('data-mobile-view', 'sheet');
    view = alertsView([]);
    await tick(5_000);
    await flush();
    expect(workspace).toHaveAttribute('data-mobile-view', 'queue');
    view = alertsView([alert({ id: 2, message: 'Second mobile alert' })]);
    await tick(5_000);
    await flush();
    expect(workspace).toHaveAttribute('data-mobile-view', 'queue');

    // Selecting again, then filtering to empty falls back to queue.
    await ui.click(within(getQueue()).getByRole('button', { name: /#2/ }));
    expect(workspace).toHaveAttribute('data-mobile-view', 'sheet');
    view = alertsView([]);
    await ui.click(screen.getByRole('button', { name: 'Blocked only' }));
    await flush();
    expect(workspace).toHaveAttribute('data-mobile-view', 'queue');
  });

  it('labels automatic blocks "Would block" in observe mode but manual blocks "Blocked"', async () => {
    mockAlerts(
      alertsView(
        [
          alert({ id: 1, ip: '198.51.100.1', current_state: 'blocked', manual_blocked: false }),
          alert({ id: 2, ip: '198.51.100.2', current_state: 'blocked', manual_blocked: true }),
        ],
        { enforcement_mode: 'observe' },
      ),
    );
    await open();

    const sheet = within(getSheet());
    expect(getSheet().querySelector('[aria-current="step"]')).toHaveTextContent('Would block');
    expect(sheet.getByText('IP enforcement').nextElementSibling).toHaveTextContent('would block');
    expect(sheet.queryByRole('button', { name: 'Release block' })).toBeNull();
    const block = vi.spyOn(siemApi, 'blockIp').mockResolvedValue({} as never);
    const ui = setup();
    await ui.click(sheet.getByRole('button', { name: 'Manual block IP' }));
    await ui.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(block).toHaveBeenCalledWith('198.51.100.1', '/login');
    expect(
      within(within(getQueue()).getByRole('button', { name: /#1/ })).getByText('Would block'),
    ).toBeInTheDocument();
    expect(
      within(within(getQueue()).getByRole('button', { name: /#2/ })).getByText('Blocked'),
    ).toBeInTheDocument();
  });

  it('asks a second inline confirmation before overriding a protected-range block', async () => {
    mockAlerts(alertsView([alert({ id: 1, ip: '127.0.0.1', manual_blocked: false })]));
    const windowConfirm = vi.spyOn(window, 'confirm');
    const block = vi
      .spyOn(siemApi, 'blockIp')
      .mockRejectedValueOnce(new ApiError(409, 'protected_range'))
      .mockResolvedValueOnce({} as never);
    await open();
    const ui = setup();

    await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
    await ui.click(screen.getByRole('button', { name: 'Confirm' }));
    await flush();
    expect(block).toHaveBeenCalledWith('127.0.0.1', '/login');
    expect(screen.queryByRole('alert')).toBeNull();
    expectDescribed(
      '127.0.0.1 is in a protected range (loopback, proxy or operator network). Block it anyway?',
    );
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();

    await ui.click(screen.getByRole('button', { name: 'Confirm' }));
    await flush();
    expect(block).toHaveBeenLastCalledWith('127.0.0.1', '/login', undefined, true);
    expect(windowConfirm).not.toHaveBeenCalled();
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

  it('cancels an open IP confirmation when polling changes the selected alert IP enforcement state', async () => {
    let current = alertsView([
      alert({
        id: 3,
        ip: '198.51.100.3',
        manual_blocked: false,
        current_state: 'suspicious',
        alert_hold_active: false,
        analyst_override: 'suppress_auto_block',
        cooldown_countdown_seconds: 60,
      }),
    ]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
    const control = vi.spyOn(siemApi, 'ipControl').mockResolvedValue({} as never);

    await open('/alerts', 'admin');
    const ui = setup();

    await ui.click(within(getSheet()).getByRole('button', { name: 'End suppression' }));
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    // Polling reports another analyst manually blocked the same IP.
    current = alertsView([
      alert({
        id: 3,
        ip: '198.51.100.3',
        manual_blocked: true,
        current_state: 'blocked',
        alert_hold_active: true,
        analyst_override: 'suppress_auto_block',
        cooldown_countdown_seconds: 60,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(control).not.toHaveBeenCalled();

    // Open Force release while hold is active; polling clears the hold and cancels confirmation.
    await ui.click(within(getSheet()).getByRole('button', { name: 'Force release' }));
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    current = alertsView([
      alert({
        id: 3,
        ip: '198.51.100.3',
        manual_blocked: true,
        current_state: 'blocked',
        alert_hold_active: false,
        analyst_override: 'suppress_auto_block',
        cooldown_countdown_seconds: 60,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(control).not.toHaveBeenCalled();
  });

  it('cancels an armed confirmation when pressing Escape inside the IP filter input', async () => {
    mockAlerts(alertsView([alert({ id: 1 })]));
    await open('/alerts', 'admin');
    const ui = setup();

    const clearTrigger = screen.getByRole('button', { name: 'Clear all alerts' });
    await ui.click(clearTrigger);
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    const ipInput = screen.getByLabelText('IP');
    await ui.click(ipInput);
    await ui.type(ipInput, '198.51');
    expect(ipInput).toHaveFocus();

    await ui.keyboard('{Escape}');
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(clearTrigger).toHaveFocus();
    expect(ipInput).toHaveValue('198.51');
  });

  it('moves focus on mobile pane transitions and cancels open IP confirmations on Back to queue', async () => {
    const viewport = mockViewportWidth(959);

    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', message: 'First mobile alert' }),
          alert({ id: 2, ip: '198.51.100.2', message: 'Second mobile alert' }),
        ]),
      );
      const { container } = await open('/alerts', 'admin');
      const ui = setup();
      const workspace = container.querySelector('[data-mobile-view]') as HTMLElement;

      const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
      await ui.click(row2);
      expect(workspace).toHaveAttribute('data-mobile-view', 'sheet');
      const backBtn = within(getSheet()).getByRole('button', { name: 'Back to queue' });
      expect(backBtn).toHaveFocus();

      // Open an IP confirmation inside the sheet, then return to queue.
      await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
      expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

      await ui.click(backBtn);
      expect(workspace).toHaveAttribute('data-mobile-view', 'queue');
      expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
      expect(row2).toHaveFocus();

      // Shortcuts work again because the hidden IP confirmation was cancelled.
      await ui.keyboard('k');
      expect(within(getSheet()).getByText('First mobile alert')).toBeInTheDocument();

      // Desktop (>= 960px): clicking a queue row does not steal focus to Back to queue.
      viewport.setWidth(960);
      await ui.click(row2);
      expect(row2).toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('renders visible severity text, blocked lock icon and state label for manual_blocked rows without hold, and neutral hairline status tags in queue rows', async () => {
    mockAlerts(
      alertsView([
        alert({
          id: 1,
          ip: '203.0.113.7',
          type: 'brute_force',
          severity: 'high',
          status: 'unresolved',
          endpoint: '/login',
          message: 'Manual block without hold',
          confidence: 85,
          current_score: 4.5,
          current_state: 'suspicious',
          manual_blocked: true,
          alert_hold_active: false,
        }),
        alert({
          id: 2,
          ip: '198.51.100.8',
          type: 'path_probe',
          severity: 'low',
          status: 'safe',
          endpoint: '/admin',
          message: 'Throttled probe',
          confidence: 40,
          current_score: 1.25,
          current_state: 'throttled',
          manual_blocked: false,
          alert_hold_active: false,
        }),
      ]),
    );
    await open();

    const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
    expect(within(row1).getByText('high')).toBeInTheDocument();
    expect(within(row1).getByText('Blocked')).toBeInTheDocument();
    expect(row1.querySelector('svg')).not.toBeNull();
    expect(within(row1).getByText('brute force')).toBeInTheDocument();
    expect(within(row1).getByText('/login')).toBeInTheDocument();
    expect(within(row1).getByText('203.0.113.7')).toBeInTheDocument();
    expect(within(row1).getByText('unresolved')).toBeInTheDocument();
    expect(within(row1).queryByText('Hold')).toBeNull();
    expect(within(row1).getByText('4.50')).toBeInTheDocument();
    expect(within(row1).getByText('85%')).toBeInTheDocument();

    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    expect(within(row2).getByText('low')).toBeInTheDocument();
    expect(within(row2).getByText('Throttled')).toBeInTheDocument();
    expect(row2.querySelector('svg')).toBeNull();
    expect(within(row2).getByText('safe')).toBeInTheDocument();
  });

  it('cancels Force release confirmation when polling flips manual_blocked while hold stays active, but keeps it across ticking countdowns', async () => {
    let current = alertsView([
      alert({
        id: 10,
        ip: '198.51.100.10',
        current_state: 'blocked',
        reputation_status: 'blocked',
        manual_blocked: false,
        alert_hold_active: true,
        blocked_reason: 'alert_hold',
        block_countdown_seconds: 120,
        current_score: 8.5,
      }),
    ]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
    const control = vi.spyOn(siemApi, 'ipControl').mockResolvedValue({} as never);

    await open('/alerts', 'admin');
    const ui = setup();

    await ui.click(within(getSheet()).getByRole('button', { name: 'Force release' }));
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    // Ticking countdown / score change alone must not cancel the confirmation.
    current = alertsView([
      alert({
        id: 10,
        ip: '198.51.100.10',
        current_state: 'blocked',
        reputation_status: 'blocked',
        manual_blocked: false,
        alert_hold_active: true,
        blocked_reason: 'alert_hold',
        block_countdown_seconds: 115,
        current_score: 8.2,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    // Polling reports manual_blocked flipped to true while alert_hold_active and blocked remain true.
    current = alertsView([
      alert({
        id: 10,
        ip: '198.51.100.10',
        current_state: 'blocked',
        reputation_status: 'blocked',
        manual_blocked: true,
        alert_hold_active: true,
        blocked_reason: 'alert_hold',
        block_countdown_seconds: 110,
        current_score: 8.2,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(control).not.toHaveBeenCalled();
  });

  it('cancels hidden IP confirmation when resizing below 960px (including 959.5px) in queue view, while keeping header Clear all confirmation', async () => {
    const viewport = mockViewportWidth(1024);

    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', message: 'First alert' }),
          alert({ id: 2, ip: '198.51.100.2', message: 'Second alert' }),
        ]),
      );
      const { container } = await open('/alerts', 'admin');
      const ui = setup();
      const workspace = container.querySelector('[data-mobile-view]') as HTMLElement;
      expect(workspace).toHaveAttribute('data-mobile-view', 'queue');

      // Open Manual block IP on the initially selected alert at desktop width (1024px).
      await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
      expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

      // Resize to fractional 959.5px (< 960px): .sheet is hidden in queue mode, so IP confirm auto-cancels.
      viewport.setWidth(959.5);
      expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();

      // Queue shortcuts work again because the hidden IP confirmation was cancelled.
      await ui.keyboard('j');
      expect(within(getSheet()).getByText('Second alert')).toBeInTheDocument();

      // Header Clear all confirmation stays open across desktop -> 959.5px mobile resize.
      viewport.setWidth(960);
      await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
      expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
      viewport.setWidth(959.5);
      expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();
    } finally {
      viewport.restore();
    }
  });

  it('moves focus into the mobile sheet Back button at 959.5px (and to the queue row at 960px) when selecting an alert from CommandPalette', async () => {
    const viewport = mockViewportWidth(959.5);

    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', message: 'First alert' }),
          alert({ id: 2, ip: '198.51.100.2', message: 'Second alert' }),
        ]),
      );
      const { container } = await open('/alerts', 'analyst');
      const ui = setup();
      const workspace = container.querySelector('[data-mobile-view]') as HTMLElement;
      expect(workspace).toHaveAttribute('data-mobile-view', 'queue');

      const jumpTrigger = screen.getByRole('button', { name: /Jump to/ });
      await ui.click(jumpTrigger);
      const palette = within(screen.getByRole('dialog'));
      await ui.type(palette.getByRole('combobox'), '#2');
      await ui.keyboard('{Enter}');

      expect(workspace).toHaveAttribute('data-mobile-view', 'sheet');
      expect(within(getSheet()).getByText('Second alert')).toBeInTheDocument();
      const backBtn = within(getSheet()).getByRole('button', { name: 'Back to queue' });
      expect(backBtn).toHaveFocus();
      expect(jumpTrigger).not.toHaveFocus();

      // Desktop (>= 960px): picking an alert from CommandPalette focuses its queue row, not the opener.
      viewport.setWidth(960);
      await ui.click(jumpTrigger);
      const desktopPalette = within(screen.getByRole('dialog'));
      await ui.click(desktopPalette.getByRole('option', { name: /#1/ }));
      expect(within(getQueue()).getByRole('button', { name: /#1/ })).toHaveFocus();
      expect(jumpTrigger).not.toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('ignores single-key shortcuts when focus is outside triage and supports an in-memory Shortcuts opt-out while keeping queue arrow navigation', async () => {
    const getItem = vi.spyOn(Storage.prototype, 'getItem');
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    mockAlerts(
      alertsView([
        alert({ id: 1, status: 'unresolved', message: 'Alert one' }),
        alert({ id: 2, status: 'safe', message: 'Alert two' }),
      ]),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());
    await open('/alerts', 'analyst');
    const ui = setup();

    const jumpTrigger = screen.getByRole('button', { name: /Jump to/ });
    const ipInput = screen.getByLabelText('IP');

    // Focus on closed header Jump to… (outside <main>): single-key shortcuts must not fire.
    jumpTrigger.focus();
    expect(jumpTrigger).toHaveFocus();
    for (const key of ['m', 's', 'u', 'j', 'k', '/']) {
      await ui.keyboard(key);
    }
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();
    expect(ipInput).not.toHaveFocus();
    expect(jumpTrigger).toHaveFocus();

    // Toggling Shortcuts off disables character shortcuts everywhere without touching localStorage.
    const shortcutsToggle = screen.getByRole('button', { name: /Shortcuts:/i });
    expect(shortcutsToggle).toHaveAttribute('aria-pressed', 'true');
    await ui.click(shortcutsToggle);
    expect(shortcutsToggle).toHaveAttribute('aria-pressed', 'false');
    expect(shortcutsToggle).toHaveTextContent('Shortcuts: Off');

    const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    row1.focus();
    for (const key of ['j', 'k', 'u', 's', 'm', '/']) {
      await ui.keyboard(key);
    }
    expect(setStatus).not.toHaveBeenCalled();
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();
    expect(ipInput).not.toHaveFocus();

    // Focused-queue ArrowDown / ArrowUp still work while character shortcuts are disabled.
    await ui.keyboard('{ArrowDown}');
    expect(row2).toHaveFocus();
    expect(within(getSheet()).getByText('Alert two')).toBeInTheDocument();
    await ui.keyboard('{ArrowUp}');
    expect(row1).toHaveFocus();
    expect(within(getSheet()).getByText('Alert one')).toBeInTheDocument();

    // Re-enabling Shortcuts does not fire verdict writes while focus stays outside the workspace.
    await ui.click(shortcutsToggle);
    expect(shortcutsToggle).toHaveAttribute('aria-pressed', 'true');
    expect(shortcutsToggle).toHaveTextContent('Shortcuts: On');
    await ui.keyboard('m');
    await flush();
    expect(setStatus).not.toHaveBeenCalled();

    // Focusing a queue row inside the workspace restores single-key verdict shortcuts.
    row1.focus();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenCalledWith(1, 'malicious');
    expect(getItem).not.toHaveBeenCalled();
    expect(setItem).not.toHaveBeenCalled();
  });

  it('requires focus on the selected alert before verdict shortcuts fire', async () => {
    mockAlerts(
      alertsView([
        alert({ id: 1, ip: '198.51.100.1', status: 'unresolved', message: 'Alert one' }),
        alert({ id: 2, ip: '198.51.100.2', status: 'unresolved', message: 'Alert two' }),
      ]),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue({} as never);
    await open();
    const ui = setup();

    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    row2.focus();
    expect(row2).toHaveFocus();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).not.toHaveBeenCalled();

    await ui.click(row2);
    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenCalledWith(2, 'malicious');
  });

  it('drops focus when polling replaces the selected alert or flips its enforcement button', async () => {
    let current = alertsView([
      alert({
        id: 1,
        ip: '198.51.100.1',
        manual_blocked: true,
        current_state: 'blocked',
        alert_hold_active: false,
      }),
    ]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
    const release = vi.spyOn(siemApi, 'releaseIp').mockResolvedValue({} as never);
    await open();
    const ui = setup();

    const releaseBtn = within(getSheet()).getByRole('button', { name: 'Release block' });
    releaseBtn.focus();
    expect(releaseBtn).toHaveFocus();

    current = alertsView([
      alert({
        id: 2,
        ip: '198.51.100.2',
        manual_blocked: true,
        current_state: 'blocked',
        alert_hold_active: false,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(document.body).toHaveFocus();
    await ui.keyboard('{Enter}');
    await flush();
    expect(release).not.toHaveBeenCalled();
  });

  it('drops focus off the enforcement button on same-alert unblocked-to-blocked flip', async () => {
    let current = alertsView([
      alert({
        id: 1,
        ip: '198.51.100.1',
        manual_blocked: false,
        current_state: 'suspicious',
        alert_hold_active: false,
      }),
    ]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
    const release = vi.spyOn(siemApi, 'releaseIp').mockResolvedValue({} as never);
    await open();
    const ui = setup();

    const blockBtn = within(getSheet()).getByRole('button', { name: 'Manual block IP' });
    blockBtn.focus();
    expect(blockBtn).toHaveFocus();

    current = alertsView([
      alert({
        id: 1,
        ip: '198.51.100.1',
        manual_blocked: true,
        current_state: 'blocked',
        alert_hold_active: false,
      }),
    ]);
    await tick(5_000);
    await flush();
    expect(within(getSheet()).getByRole('button', { name: 'Release block' })).not.toHaveFocus();
    await ui.keyboard('{Enter}');
    await flush();
    expect(release).not.toHaveBeenCalled();
  });

  it('drops focus on mobile sheet when polling replaces the selected alert', async () => {
    const viewport = mockViewportWidth(959.5);
    try {
      let current = alertsView([
        alert({ id: 1, ip: '198.51.100.1', status: 'unresolved', message: 'Mobile one' }),
      ]);
      vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(current));
      const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue({} as never);
      await open();
      const ui = setup();

      await ui.click(within(getQueue()).getByRole('button', { name: /#1/ }));
      const backBtn = within(getSheet()).getByRole('button', { name: 'Back to queue' });
      expect(backBtn).toHaveFocus();

      current = alertsView([
        alert({ id: 2, ip: '198.51.100.2', status: 'unresolved', message: 'Mobile two' }),
      ]);
      await tick(5_000);
      await flush();
      expect(document.body).toHaveFocus();
      await ui.keyboard('m');
      await flush();
      expect(setStatus).not.toHaveBeenCalled();
    } finally {
      viewport.restore();
    }
  });

  it('hides stale alerts and IP confirmations while a Needs review filter fetch is pending, then allows m once resolved', async () => {
    const resolvePending: Array<(value: AlertsView) => void> = [];
    vi.spyOn(siemApi, 'alerts').mockImplementation((filters) =>
      filters.status === 'unresolved'
        ? new Promise((resolve) => {
            resolvePending.push(resolve);
          })
        : Promise.resolve(
            alertsView([
              alert({
                id: 10,
                ip: '203.0.113.8',
                status: 'safe',
                message: 'Stale safe alert',
              }),
            ]),
          ),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue({} as never);
    const blockIp = vi.spyOn(siemApi, 'blockIp').mockResolvedValue({} as never);

    await open();
    const ui = setup();

    const maliciousBtn = within(getSheet()).getByRole('button', { name: 'Malicious' });
    await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    await ui.click(screen.getByRole('button', { name: 'Needs review' }));
    await flush();
    expect(location()).toBe('/alerts?status=unresolved');

    expect(screen.queryByRole('button', { name: /#10/ })).toBeNull();
    expect(maliciousBtn).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(screen.getByText('Loading alerts…')).toBeInTheDocument();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).not.toHaveBeenCalled();
    expect(blockIp).not.toHaveBeenCalled();

    const filteredView = alertsView([
      alert({
        id: 11,
        ip: '198.51.100.42',
        status: 'unresolved',
        message: 'Filtered unresolved alert',
      }),
    ]);
    await act(async () => {
      for (const resolve of resolvePending) resolve(filteredView);
    });
    await flush();

    const row11 = within(getQueue()).getByRole('button', { name: /#11/ });
    row11.focus();
    expect(row11).toHaveFocus();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenCalledWith(11, 'malicious');
    expect(blockIp).not.toHaveBeenCalled();
  });

  it('rescues focus from hidden controls when crossing the 960px breakpoint', async () => {
    const viewport = mockViewportWidth(959.5);
    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', status: 'unresolved', message: 'Resize alert' }),
        ]),
      );
      const { container } = await open();
      const ui = setup();
      const workspace = container.querySelector('[data-mobile-view]') as HTMLElement;

      const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
      await ui.click(row1);
      const backBtn = within(getSheet()).getByRole('button', { name: 'Back to queue' });
      expect(backBtn).toHaveFocus();

      backBtn.blur();
      expect(document.body).toHaveFocus();
      viewport.setWidth(960);
      expect(backBtn).not.toHaveFocus();
      expect(row1).toHaveFocus();

      row1.blur();
      expect(document.body).toHaveFocus();
      viewport.setWidth(959.5);
      expect(backBtn).toHaveFocus();

      await ui.click(backBtn);
      expect(workspace).toHaveAttribute('data-mobile-view', 'queue');
      expect(row1).toHaveFocus();

      viewport.setWidth(960);
      const safeBtn = within(getSheet()).getByRole('button', { name: 'Safe' });
      safeBtn.focus();
      expect(safeBtn).toHaveFocus();

      safeBtn.blur();
      expect(document.body).toHaveFocus();
      viewport.setWidth(959.5);
      expect(safeBtn).not.toHaveFocus();
      expect(row1).toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('does not revive stale All rows when returning from a pending Needs review fetch', async () => {
    const initialAll = alertsView([
      alert({ id: 10, ip: '203.0.113.8', status: 'safe', message: 'Stale all alert' }),
    ]);
    let sawNeedsReview = false;
    const resolveFreshAll: Array<(value: AlertsView) => void> = [];
    vi.spyOn(siemApi, 'alerts').mockImplementation((filters) => {
      if (filters.status === 'unresolved') {
        sawNeedsReview = true;
        return new Promise(() => {});
      }
      if (sawNeedsReview) {
        return new Promise((resolve) => {
          resolveFreshAll.push(resolve);
        });
      }
      return Promise.resolve(initialAll);
    });
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue({} as never);

    await open();
    const ui = setup();
    expect(within(getQueue()).getByRole('button', { name: /#10/ })).toBeInTheDocument();

    await ui.click(screen.getByRole('button', { name: 'Needs review' }));
    await ui.click(screen.getByRole('button', { name: 'All' }));
    await flush();
    expect(location()).toBe('/alerts');

    expect(screen.queryByRole('button', { name: /#10/ })).toBeNull();
    expect(screen.getByText('Loading alerts…')).toBeInTheDocument();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).not.toHaveBeenCalled();

    const freshAll = alertsView([
      alert({ id: 12, ip: '198.51.100.12', status: 'unresolved', message: 'Fresh all alert' }),
    ]);
    await act(async () => {
      for (const resolve of resolveFreshAll) resolve(freshAll);
    });
    await flush();

    const row12 = within(getQueue()).getByRole('button', { name: /#12/ });
    row12.focus();
    expect(row12).toHaveFocus();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenCalledWith(12, 'malicious');
  });

  it('rescues a Tab-focused unselected queue row when narrowing hides the queue', async () => {
    const viewport = mockViewportWidth(1100);
    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', status: 'unresolved', message: 'First alert' }),
          alert({ id: 2, ip: '198.51.100.2', status: 'unresolved', message: 'Second alert' }),
        ]),
      );
      await open();
      const ui = setup();

      await ui.click(within(getQueue()).getByRole('button', { name: /#1/ }));
      const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
      row2.focus();
      row2.blur();
      expect(document.body).toHaveFocus();
      viewport.setWidth(900);
      expect(within(getSheet()).getByRole('button', { name: 'Back to queue' })).toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('rescues focus on palette close when the 960px breakpoint was crossed while it was open', async () => {
    const viewport = mockViewportWidth(900);
    try {
      mockAlerts(
        alertsView([
          alert({ id: 1, ip: '198.51.100.1', status: 'unresolved', message: 'Resize alert' }),
        ]),
      );
      await open();
      const ui = setup();

      const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
      await ui.click(row1);
      const backBtn = within(getSheet()).getByRole('button', { name: 'Back to queue' });
      expect(backBtn).toHaveFocus();

      await ui.keyboard('{Control>}k{/Control}');
      viewport.setWidth(1100);
      backBtn.focus = () => {};
      await ui.keyboard('{Escape}');
      await flush();
      expect(row1).toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('moves ArrowDown and ArrowUp from the focused queue row, not the selected one', async () => {
    mockAlerts(
      alertsView(
        [1, 2, 3, 4].map((id) =>
          alert({ id, ip: `198.51.100.${id}`, status: 'unresolved', message: `Alert ${id}` }),
        ),
      ),
    );
    await open();
    const ui = setup();
    const row = (id: number) =>
      within(getQueue()).getByRole('button', { name: new RegExp(`#${id}`) });

    await ui.click(row(1));
    act(() => row(3).focus());
    await ui.keyboard('{ArrowDown}');
    expect(row(4)).toHaveFocus();
    expect(within(getSheet()).getByText(/#4/)).toBeInTheDocument();

    act(() => row(3).focus());
    await ui.keyboard('{ArrowUp}');
    expect(row(2)).toHaveFocus();
    expect(within(getSheet()).getByText(/#2/)).toBeInTheDocument();
  });

  it('insets the queue row focus ring so the queue scrollport cannot clip it', () => {
    // @ts-expect-error import.meta.dirname is typed by @types/node
    const css: string = readFileSync(`${import.meta.dirname}/AlertsPage.module.css`, 'utf8');
    const rule = /\.queue__row:focus-visible\s*\{([^}]*)\}/.exec(css)?.[1];

    expect(rule).toContain('outline: 2px solid var(--ink);');
    expect(rule).toContain('outline-offset: -2px;');
  });

  it('keeps keyboard focus off the body after Confirm unmounts the confirm bar', async () => {
    mockAlerts(alertsView([alert({ id: 1, ip: '198.51.100.1', status: 'unresolved' })]));
    let finish = () => {};
    const pending = () => new Promise<never>((resolve) => (finish = resolve as () => void));
    const block = vi.spyOn(siemApi, 'blockIp').mockImplementation(pending);
    const clear = vi.spyOn(siemApi, 'clearAlerts').mockImplementation(pending);
    await open('/alerts', 'admin');
    const ui = setup();

    for (const [name, spy, target] of [
      ['Manual block IP', block, () => screen.getByRole('main')],
      ['Clear all alerts', clear, () => screen.getByRole('main')],
    ] as const) {
      act(() => screen.getByRole('button', { name }).focus());
      await ui.keyboard('{Enter}');
      await ui.tab();
      expect(screen.getByRole('button', { name: 'Confirm' })).toHaveFocus();
      await ui.keyboard('{Enter}');
      expect(spy).toHaveBeenCalledTimes(1);
      expect(document.body).not.toHaveFocus();
      expect(target()).toHaveFocus();
      finish();
      await flush();
      expect(target()).toHaveFocus();
    }
  });

  it.each([
    ['Force release', 'ipControl', true],
    ['Release block', 'releaseIp', false],
  ] as const)(
    'keeps focus on main when %s removes the alert from the blocked-only queue',
    async (name, method, held) => {
      let view = alertsView([
        alert({
          id: 1,
          current_state: 'blocked',
          reputation_status: 'blocked',
          manual_blocked: !held,
          alert_hold_active: held,
        }),
      ]);
      const alerts = vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
      let finish = () => {};
      const action = vi
        .spyOn(siemApi, method)
        .mockReturnValue(new Promise<never>((resolve) => (finish = resolve as () => void)));
      await open('/alerts?blocked_only=true', 'admin');
      const ui = setup();
      expect(lastFilters(alerts)?.blockedOnly).toBe(true);

      act(() => within(getSheet()).getByRole('button', { name }).focus());
      await ui.keyboard('{Enter}');
      if (held) {
        await ui.tab();
        expect(screen.getByRole('button', { name: 'Confirm' })).toHaveFocus();
        await ui.keyboard('{Enter}');
      }
      expect(action).toHaveBeenCalledTimes(1);
      expect(screen.getByRole('main')).toHaveFocus();

      view = alertsView([]);
      finish();
      await flush();
      expect(screen.queryByRole('button', { name })).toBeNull();
      expect(screen.getByRole('main')).toHaveFocus();
      expect(lastFilters(alerts)?.blockedOnly).toBe(true);
    },
  );

  it('moves focus to main when a verdict refresh drops the focused queue row', async () => {
    const one = alert({ id: 1, status: 'unresolved' });
    const two = alert({ id: 2, status: 'unresolved' });
    let view = alertsView([one, two]);
    const alerts = vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    let finish = () => {};
    const setStatus = vi
      .spyOn(siemApi, 'setAlertStatus')
      .mockReturnValue(new Promise<never>((resolve) => (finish = resolve as () => void)));
    await open('/alerts?status=unresolved');
    const ui = setup();
    expect(lastFilters(alerts)?.status).toBe('unresolved');

    const row1 = within(getQueue()).getByRole('button', { name: /#1/ });
    act(() => row1.focus());
    await ui.keyboard('m');
    expect(row1).toHaveFocus();

    view = alertsView([two]);
    finish();
    await flush();
    expect(screen.getByRole('main')).toHaveFocus();
    await ui.keyboard('m');
    await flush();
    expect(setStatus).toHaveBeenCalledTimes(1);
  });

  it('moves focus to main when the palette closes after a verdict refresh dropped its opener', async () => {
    const one = alert({ id: 1, status: 'unresolved' });
    const two = alert({ id: 2, status: 'unresolved' });
    let view = alertsView([one, two]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    let finish = () => {};
    vi.spyOn(siemApi, 'setAlertStatus').mockReturnValue(
      new Promise<never>((resolve) => (finish = resolve as () => void)),
    );
    await open('/alerts?status=unresolved');
    const ui = setup();

    act(() => within(getQueue()).getByRole('button', { name: /#1/ }).focus());
    await ui.keyboard('m');
    await ui.keyboard('{Control>}k{/Control}');
    view = alertsView([two]);
    finish();
    await flush();
    expect(within(getQueue()).queryByRole('button', { name: /#1/ })).toBeNull();
    await ui.keyboard('{Escape}');
    await flush();
    expect(screen.getByRole('main')).toHaveFocus();
  });

  it('moves focus to main when the palette closes after polling disabled its opener', async () => {
    let view = alertsView([alert({ id: 1, status: 'unresolved' })]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    await open();
    const ui = setup();

    const safeBtn = within(getSheet()).getByRole('button', { name: 'Safe' });
    act(() => safeBtn.focus());
    await ui.keyboard('{Control>}k{/Control}');
    view = alertsView([alert({ id: 1, status: 'safe' })]);
    await tick(5_000);
    await flush();
    expect(safeBtn).toBeDisabled();
    await ui.keyboard('{Escape}');
    expect(screen.getByRole('main')).toHaveFocus();
  });

  it('cancels the Clear all confirmation when another alert is selected', async () => {
    mockAlerts(alertsView([alert({ id: 1 }), alert({ id: 2 })]));
    const clear = vi.spyOn(siemApi, 'clearAlerts').mockResolvedValue({ deleted: 2 });
    await open('/alerts', 'admin');
    const ui = setup();

    await ui.click(screen.getByRole('button', { name: 'Clear all alerts' }));
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    await ui.click(row2);
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(clear).not.toHaveBeenCalled();
    expect(row2).toHaveFocus();
  });

  it('restores focus to Clear all alerts when polling replaces the selected alert', async () => {
    let view = alertsView([alert({ id: 1 })]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    await open('/alerts', 'admin');
    const ui = setup();

    const trigger = screen.getByRole('button', { name: 'Clear all alerts' });
    await ui.click(trigger);
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    view = alertsView([alert({ id: 2 })]);
    await tick(5_000);
    await flush();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(trigger).toHaveFocus();
  });

  it.each([
    [
      'Force release',
      true,
      () => within(getSheet()).getByRole('button', { name: 'Force release' }),
    ],
    ['Manual block IP', false, () => screen.getByRole('main')],
  ] as const)(
    'restores focus when polling cancels the %s confirmation while Cancel is focused',
    async (name, held, target) => {
      const item = {
        id: 1,
        current_state: held ? 'blocked' : 'suspicious',
        manual_blocked: false,
        alert_hold_active: held,
      } as const;
      let view = alertsView([alert(item)]);
      vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
      await open('/alerts', 'admin');
      const ui = setup();

      await ui.click(within(getSheet()).getByRole('button', { name }));
      expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();

      view = alertsView([alert({ ...item, current_state: 'blocked', manual_blocked: true })]);
      await tick(5_000);
      await flush();
      expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
      expect(target()).toHaveFocus();
    },
  );

  it('moves focus to main when polling replaces the alert under an open confirmation', async () => {
    let view = alertsView([alert({ id: 1 })]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    await open();
    const ui = setup();

    await ui.click(within(getSheet()).getByRole('button', { name: 'Manual block IP' }));
    view = alertsView([alert({ id: 2 })]);
    await tick(5_000);
    await flush();
    expect(screen.queryByRole('button', { name: 'Confirm' })).toBeNull();
    expect(screen.getByRole('main')).toHaveFocus();
  });

  it('moves focus to main when a verdict from Back to queue empties the mobile queue', async () => {
    const viewport = mockViewportWidth(900);
    try {
      let view = alertsView([alert({ id: 1, status: 'unresolved' })]);
      vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
      vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue({} as never);
      await open('/alerts?status=unresolved');
      const ui = setup();

      await ui.click(within(getQueue()).getByRole('button', { name: /#1/ }));
      expect(within(getSheet()).getByRole('button', { name: 'Back to queue' })).toHaveFocus();

      view = alertsView([]);
      await ui.keyboard('m');
      await flush();
      expect(screen.getByRole('main')).toHaveFocus();
    } finally {
      viewport.restore();
    }
  });

  it('moves focus to main when Clear filters or the error Dismiss unmounts itself', async () => {
    mockAlerts(alertsView([alert({ id: 1, status: 'unresolved' })]));
    vi.spyOn(siemApi, 'setAlertStatus').mockRejectedValue(new ApiError(500, 'boom'));
    await open('/alerts?status=unresolved');
    const ui = setup();

    act(() => screen.getByRole('button', { name: 'Clear filters' }).focus());
    await ui.keyboard('{Enter}');
    await flush();
    expect(screen.getByRole('main')).toHaveFocus();

    act(() => within(getQueue()).getByRole('button', { name: /#1/ }).focus());
    await ui.keyboard('m');
    await flush();
    act(() => screen.getByRole('button', { name: 'Dismiss' }).focus());
    await ui.keyboard('{Enter}');
    expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
    expect(screen.getByRole('main')).toHaveFocus();

    const all = screen.getByRole('button', { name: 'All' });
    act(() => all.focus());
    await ui.keyboard('{Enter}');
    await flush();
    expect(all).toHaveFocus();
  });

  it('keeps watching a newer verdict when an earlier one refreshes first', async () => {
    const one = alert({ id: 1, status: 'unresolved' });
    const two = alert({ id: 2, status: 'unresolved' });
    let view = alertsView([one, two]);
    vi.spyOn(siemApi, 'alerts').mockImplementation(() => Promise.resolve(view));
    const finish: (() => void)[] = [];
    vi.spyOn(siemApi, 'setAlertStatus').mockImplementation(
      () => new Promise<never>((resolve) => finish.push(resolve as () => void)),
    );
    await open('/alerts?status=unresolved');
    const ui = setup();

    act(() => within(getQueue()).getByRole('button', { name: /#1/ }).focus());
    await ui.keyboard('m');
    await ui.keyboard('j');
    const row2 = within(getQueue()).getByRole('button', { name: /#2/ });
    expect(row2).toHaveFocus();
    await ui.keyboard('m');
    expect(finish).toHaveLength(2);

    view = alertsView([two]);
    finish[0]!();
    await flush();
    expect(row2).toHaveFocus();

    view = alertsView([]);
    finish[1]!();
    await flush();
    expect(screen.getByRole('main')).toHaveFocus();
  });
});
