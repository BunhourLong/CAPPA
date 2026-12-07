import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { MemoryRouter } from 'react-router';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { SessionProvider, useSession } from '../core/session';
import { siemApi } from '../core/siem-api';
import {
  alert,
  alertsView,
  dashboardView,
  navigate,
  renderApp,
  signIn,
  user,
} from '../test/fixtures';
import { CommandPaletteProvider, useCommandPalette } from './CommandPalette';

beforeAll(async () => {
  // jsdom does not implement the native dialog methods used for focus trapping.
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
  await Promise.all([import('../pages/AlertsPage'), import('../pages/DashboardPage')]);
});

beforeEach(() => {
  signIn(user());
  vi.spyOn(siemApi, 'dashboard').mockResolvedValue(
    dashboardView({
      analytics: {
        ...dashboardView().analytics,
        top_ips: [
          { ip: '203.0.113.8', alert_count: 2, current_state: 'unknown', current_score: 0 },
          { ip: '203.0.113.9', alert_count: 1, current_state: 'unknown', current_score: 0 },
        ],
      },
    }),
  );
  vi.spyOn(siemApi, 'mapPoints').mockResolvedValue([]);
  vi.spyOn(siemApi, 'alerts').mockResolvedValue(alertsView());
});

describe('CommandPalette', () => {
  it.each(['Meta', 'Control'])('opens with %s+K and restores focus on Escape', async (modifier) => {
    renderApp('/dashboard');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    trigger.focus();

    await userEvent.keyboard(`{${modifier}>}k{/${modifier}}`);
    const dialog = screen.getByRole('dialog', { name: 'Jump to…' });
    expect(within(dialog).getByRole('combobox')).toHaveFocus();

    await userEvent.keyboard('{Escape}');
    expect(dialog).not.toBeVisible();
    expect(trigger).toHaveFocus();
  });

  it.each([
    ['main', 'unmounted', true],
    ['the header Jump to… button', 'unmounted', false],
    ['main', 'was disabled', true],
    ['the header Jump to… button', 'was disabled', false],
  ])('focuses %s on Escape when the opener %s while open', async (_, change, hasMain) => {
    renderApp('/dashboard');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    await act(async () => {});
    const main = screen.getByRole('main');
    if (hasMain) main.tabIndex = -1;
    const opener = main.appendChild(document.createElement('button'));
    opener.focus();

    await userEvent.keyboard('{Control>}k{/Control}');
    if (change === 'unmounted') opener.remove();
    else opener.disabled = true;
    await userEvent.keyboard('{Escape}');
    expect(hasMain ? main : trigger).toHaveFocus();
  });

  it('prevents repeated Ctrl+K and Meta+K without toggling the palette', async () => {
    renderApp('/dashboard');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    await act(async () => {});

    const pressRepeatedShortcuts = (dialog: HTMLElement | null) => {
      for (const modifier of [{ ctrlKey: true }, { metaKey: true }]) {
        const event = new KeyboardEvent('keydown', {
          ...modifier,
          key: 'k',
          repeat: true,
          bubbles: true,
          cancelable: true,
        });
        fireEvent(document.activeElement!, event);
        expect(event.defaultPrevented).toBe(true);
        expect(screen.queryByRole('dialog', { name: 'Jump to…' })).toBe(dialog);
      }
    };

    trigger.focus();
    pressRepeatedShortcuts(null);

    fireEvent.click(trigger);
    pressRepeatedShortcuts(screen.getByRole('dialog', { name: 'Jump to…' }));
  });

  it('restores focus to the trigger when a pointer activates it without focusing it', async () => {
    renderApp('/dashboard');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    expect(trigger).not.toHaveFocus();
    fireEvent.click(trigger);
    expect(screen.getByRole('combobox')).toHaveFocus();
    await userEvent.keyboard('{Escape}');
    expect(trigger).toHaveFocus();
  });

  it('filters views and dashboard IPs and opens the selected IP with Enter', async () => {
    renderApp('/dashboard');
    await screen.findByRole('link', { name: '203.0.113.9' });
    await userEvent.click(screen.getByRole('button', { name: /Jump to/ }));

    const palette = within(screen.getByRole('dialog'));
    const search = palette.getByRole('combobox');
    expect(palette.getByRole('option', { name: 'Sign out' })).toBeInTheDocument();
    await userEvent.type(search, 'dash');
    expect(palette.getByRole('option', { name: 'Dashboard' })).toBeInTheDocument();
    expect(palette.queryByRole('option', { name: 'Alerts' })).toBeNull();
    await userEvent.clear(search);
    await userEvent.type(search, '203.0.113');
    expect(palette.getAllByRole('option')).toHaveLength(2);
    await userEvent.keyboard('{ArrowDown}{ArrowUp}{ArrowDown}');
    expect(palette.getByRole('option', { name: /203\.0\.113\.9/ })).toHaveAttribute(
      'aria-selected',
      'true',
    );
    await userEvent.keyboard('{Enter}');
    await waitFor(() =>
      expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts\?ip=203\.0\.113\.9$/),
    );
  });

  it('offers Dashboard and Sign out to readonly users', async () => {
    signIn(user('readonly'));
    renderApp('/dashboard');
    await userEvent.click(await screen.findByRole('button', { name: /Jump to/ }));
    const palette = within(screen.getByRole('dialog'));
    expect(palette.getByRole('option', { name: 'Dashboard' })).toBeInTheDocument();
    expect(palette.getByRole('option', { name: 'Sign out' })).toBeInTheDocument();
    expect(palette.getAllByRole('option')).toHaveLength(2);
  });

  it('runs G A and G D outside editable controls', async () => {
    renderApp('/dashboard');
    await screen.findByRole('button', { name: /Jump to/ });
    await userEvent.keyboard('ga');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts$/));
    await screen.findByRole('heading', { name: 'Cappa' });
    await userEvent.keyboard('gd');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/));
  });

  describe.each([
    { next: 'a', start: '/dashboard' },
    { next: 'd', start: '/alerts' },
  ])('G $next', ({ next, start }) => {
    it.each(['input', 'textarea', 'select', 'contenteditable'])(
      'ignores both parts of a chord inside %s',
      async (tag) => {
        const { container } = renderApp(start);
        await screen.findByRole('button', { name: /Jump to/ });
        const editable = document.createElement(tag === 'contenteditable' ? 'div' : tag);
        if (tag === 'contenteditable') editable.setAttribute('contenteditable', 'true');
        const child = document.createElement('span');
        if (tag === 'contenteditable') editable.append(child);
        const target = tag === 'contenteditable' ? child : editable;
        container.append(editable);

        await act(async () => {
          fireEvent.keyDown(target, { key: 'g' });
          fireEvent.keyDown(document.body, { key: next });
        });
        expect(screen.getByTestId('location').textContent).toBe(start);

        await act(async () => {
          fireEvent.keyDown(document.body, { key: 'g' });
          fireEvent.keyDown(target, { key: next });
        });
        expect(screen.getByTestId('location').textContent).toBe(start);
      },
    );
  });

  it('registers loaded alerts and deduplicated IPs on /alerts, selects via onSelect, and clears on unmount', async () => {
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(
      alertsView([
        alert({ id: 10, ip: '203.0.113.8', type: 'brute_force', message: 'First alert' }),
        alert({
          id: 11,
          ip: '198.51.100.42',
          type: 'payload_sqli',
          severity: 'medium',
          message: 'Second alert',
        }),
        alert({
          id: 12,
          ip: '198.51.100.42',
          type: 'path_probe',
          message: 'Third alert same IP',
        }),
      ]),
    );

    renderApp('/dashboard');
    await screen.findByRole('link', { name: '203.0.113.8' });

    await userEvent.keyboard('ga');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts$/));
    await screen.findByText('Second alert');

    await userEvent.click(screen.getByRole('button', { name: /Jump to/ }));
    const palette = within(screen.getByRole('dialog'));

    // Deduplicated IPs: 203.0.113.8 appears once (from dashboard), 198.51.100.42 appears once (from alerts).
    expect(palette.getAllByRole('option', { name: 'Alerts for 203.0.113.8' })).toHaveLength(1);
    expect(palette.getAllByRole('option', { name: 'Alerts for 198.51.100.42' })).toHaveLength(1);

    // Selecting a loaded alert uses onSelect to switch the right sheet without navigating away.
    const alertOption = palette.getByRole('option', {
      name: /#11.*payload sqli.*198\.51\.100\.42/i,
    });
    await userEvent.click(alertOption);
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts$/);
    const sheet = screen.getByRole('region', { name: 'Alert details' });
    expect(within(sheet).getByText('Second alert')).toBeInTheDocument();

    // Unmounting /alerts clears alert-specific commands.
    await userEvent.keyboard('gd');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/));
    await userEvent.click(screen.getByRole('button', { name: /Jump to/ }));
    const dashboardPalette = within(screen.getByRole('dialog'));
    expect(dashboardPalette.queryByRole('option', { name: /#11/ })).toBeNull();
    expect(dashboardPalette.queryByRole('option', { name: 'Alerts for 198.51.100.42' })).toBeNull();
  });

  it('deduplicates alert IP commands against dashboardIps when both are registered', async () => {
    function Harness() {
      const { openPalette, setDashboardIps, setAlertCommands } = useCommandPalette();
      useEffect(() => {
        setDashboardIps(['203.0.113.8']);
        setAlertCommands([
          {
            id: 'alert-ip:203.0.113.8',
            label: 'Alerts for 203.0.113.8',
            to: '/alerts?ip=203.0.113.8',
          },
          {
            id: 'alert-ip:198.51.100.42',
            label: 'Alerts for 198.51.100.42',
            to: '/alerts?ip=198.51.100.42',
          },
        ]);
      }, [setDashboardIps, setAlertCommands]);
      return (
        <button type="button" onClick={(e) => openPalette(e.currentTarget)}>
          Open
        </button>
      );
    }

    function Boot() {
      const { load } = useSession();
      useEffect(() => {
        void load();
      }, [load]);
      return <Harness />;
    }

    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <SessionProvider>
          <CommandPaletteProvider>
            <Boot />
          </CommandPaletteProvider>
        </SessionProvider>
      </MemoryRouter>,
    );

    await waitFor(() => expect(siemApi.me).toHaveBeenCalled());
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    const palette = within(screen.getByRole('dialog'));
    expect(palette.getAllByRole('option', { name: 'Alerts for 203.0.113.8' })).toHaveLength(1);
    expect(palette.getAllByRole('option', { name: 'Alerts for 198.51.100.42' })).toHaveLength(1);
  });

  it('keeps highlighted alert stable when polling prepends a matching alert before Enter', async () => {
    const select10 = vi.fn();
    const select11 = vi.fn();
    const select12 = vi.fn();
    let pushCommands!: (
      commands: { id: string; label: string; hint?: string; onSelect: () => void }[],
    ) => void;

    function Harness() {
      const { openPalette, setAlertCommands } = useCommandPalette();
      useEffect(() => {
        pushCommands = setAlertCommands;
        setAlertCommands([
          {
            id: 'alert:10',
            label: '#10 brute force — 198.51.100.10',
            hint: 'high',
            onSelect: select10,
          },
          {
            id: 'alert:11',
            label: '#11 payload sqli — 198.51.100.11',
            hint: 'high',
            onSelect: select11,
          },
        ]);
      }, [setAlertCommands]);
      return (
        <button type="button" onClick={(e) => openPalette(e.currentTarget)}>
          Open
        </button>
      );
    }

    function Boot() {
      const { load } = useSession();
      useEffect(() => {
        void load();
      }, [load]);
      return <Harness />;
    }

    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <SessionProvider>
          <CommandPaletteProvider>
            <Boot />
          </CommandPaletteProvider>
        </SessionProvider>
      </MemoryRouter>,
    );

    await waitFor(() => expect(siemApi.me).toHaveBeenCalled());
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    const palette = within(screen.getByRole('dialog'));
    const search = palette.getByRole('combobox');

    await userEvent.type(search, '#1');
    await userEvent.keyboard('{ArrowDown}');
    expect(palette.getByRole('option', { name: /#11/ })).toHaveAttribute('aria-selected', 'true');

    // Simulate 5s polling prepending a newer matching alert before the analyst presses Enter.
    act(() => {
      pushCommands([
        {
          id: 'alert:12',
          label: '#12 path probe — 198.51.100.12',
          hint: 'high',
          onSelect: select12,
        },
        {
          id: 'alert:10',
          label: '#10 brute force — 198.51.100.10',
          hint: 'high',
          onSelect: select10,
        },
        {
          id: 'alert:11',
          label: '#11 payload sqli — 198.51.100.11',
          hint: 'high',
          onSelect: select11,
        },
      ]);
    });

    expect(palette.getByRole('option', { name: /#11/ })).toHaveAttribute('aria-selected', 'true');
    expect(palette.getByRole('option', { name: /#10/ })).toHaveAttribute('aria-selected', 'false');

    await userEvent.keyboard('{Enter}');
    expect(select11).toHaveBeenCalledTimes(1);
    expect(select10).not.toHaveBeenCalled();
    expect(select12).not.toHaveBeenCalled();
  });

  it('keeps default index-0 match and fallback match stable when polling prepends alerts without arrow navigation', async () => {
    const select10 = vi.fn();
    const select11 = vi.fn();
    const select12 = vi.fn();
    const select13 = vi.fn();
    let pushCommands!: (
      commands: { id: string; label: string; hint?: string; onSelect: () => void }[],
    ) => void;

    function Harness() {
      const { openPalette, setAlertCommands } = useCommandPalette();
      useEffect(() => {
        pushCommands = setAlertCommands;
        setAlertCommands([
          {
            id: 'alert:10',
            label: '#10 brute force — 198.51.100.10',
            hint: 'high',
            onSelect: select10,
          },
          {
            id: 'alert:11',
            label: '#11 payload sqli — 198.51.100.11',
            hint: 'high',
            onSelect: select11,
          },
        ]);
      }, [setAlertCommands]);
      return (
        <button type="button" onClick={(e) => openPalette(e.currentTarget)}>
          Open
        </button>
      );
    }

    function Boot() {
      const { load } = useSession();
      useEffect(() => {
        void load();
      }, [load]);
      return <Harness />;
    }

    render(
      <MemoryRouter initialEntries={['/alerts']}>
        <SessionProvider>
          <CommandPaletteProvider>
            <Boot />
          </CommandPaletteProvider>
        </SessionProvider>
      </MemoryRouter>,
    );

    await waitFor(() => expect(siemApi.me).toHaveBeenCalled());
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    const palette = within(screen.getByRole('dialog'));
    const search = palette.getByRole('combobox');

    // Type '#1' without pressing ArrowDown/ArrowUp: #10 is highlighted by default.
    await userEvent.type(search, '#1');
    expect(palette.getByRole('option', { name: /#10/ })).toHaveAttribute('aria-selected', 'true');

    // Poll prepends #12: #10 must remain highlighted, not shift to #12.
    act(() => {
      pushCommands([
        {
          id: 'alert:12',
          label: '#12 path probe — 198.51.100.12',
          hint: 'high',
          onSelect: select12,
        },
        {
          id: 'alert:10',
          label: '#10 brute force — 198.51.100.10',
          hint: 'high',
          onSelect: select10,
        },
        {
          id: 'alert:11',
          label: '#11 payload sqli — 198.51.100.11',
          hint: 'high',
          onSelect: select11,
        },
      ]);
    });

    expect(palette.getByRole('option', { name: /#10/ })).toHaveAttribute('aria-selected', 'true');
    expect(palette.getByRole('option', { name: /#12/ })).toHaveAttribute('aria-selected', 'false');

    // If #10 disappears, fallback to index 0 (#12) must lock onto #12 before the next poll prepends #13.
    act(() => {
      pushCommands([
        {
          id: 'alert:12',
          label: '#12 path probe — 198.51.100.12',
          hint: 'high',
          onSelect: select12,
        },
        {
          id: 'alert:11',
          label: '#11 payload sqli — 198.51.100.11',
          hint: 'high',
          onSelect: select11,
        },
      ]);
    });
    expect(palette.getByRole('option', { name: /#12/ })).toHaveAttribute('aria-selected', 'true');

    act(() => {
      pushCommands([
        {
          id: 'alert:13',
          label: '#13 port scan — 198.51.100.13',
          hint: 'high',
          onSelect: select13,
        },
        {
          id: 'alert:12',
          label: '#12 path probe — 198.51.100.12',
          hint: 'high',
          onSelect: select12,
        },
        {
          id: 'alert:11',
          label: '#11 payload sqli — 198.51.100.11',
          hint: 'high',
          onSelect: select11,
        },
      ]);
    });
    expect(palette.getByRole('option', { name: /#12/ })).toHaveAttribute('aria-selected', 'true');
    expect(palette.getByRole('option', { name: /#13/ })).toHaveAttribute('aria-selected', 'false');

    await userEvent.keyboard('{Enter}');
    expect(select12).toHaveBeenCalledTimes(1);
    expect(select10).not.toHaveBeenCalled();
    expect(select11).not.toHaveBeenCalled();
    expect(select13).not.toHaveBeenCalled();
  });

  it('keeps alert commands hidden from readonly users even when alert commands are populated', async () => {
    signIn(user('readonly'));

    function Harness() {
      const { openPalette, setDashboardIps, setAlertCommands } = useCommandPalette();
      useEffect(() => {
        setDashboardIps(['203.0.113.8']);
        setAlertCommands([
          {
            id: 'alert:1',
            label: '#1 brute force — 203.0.113.8',
            hint: 'high',
            onSelect: vi.fn(),
          },
          {
            id: 'alert-ip:198.51.100.42',
            label: 'Alerts for 198.51.100.42',
            to: '/alerts?ip=198.51.100.42',
          },
        ]);
      }, [setDashboardIps, setAlertCommands]);
      return (
        <button type="button" onClick={(e) => openPalette(e.currentTarget)}>
          Open
        </button>
      );
    }

    function Boot() {
      const { load } = useSession();
      useEffect(() => {
        void load();
      }, [load]);
      return <Harness />;
    }

    render(
      <MemoryRouter initialEntries={['/dashboard']}>
        <SessionProvider>
          <CommandPaletteProvider>
            <Boot />
          </CommandPaletteProvider>
        </SessionProvider>
      </MemoryRouter>,
    );

    await waitFor(() => expect(siemApi.me).toHaveBeenCalled());
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    const palette = within(screen.getByRole('dialog'));
    expect(palette.getAllByRole('option')).toHaveLength(2);
    expect(palette.getByRole('option', { name: 'Dashboard' })).toBeInTheDocument();
    expect(palette.getByRole('option', { name: 'Sign out' })).toBeInTheDocument();
    expect(palette.queryByRole('option', { name: /#1/ })).toBeNull();
    expect(palette.queryByRole('option', { name: /198\.51\.100\.42/ })).toBeNull();
  });

  it('restores focus to Jump to… when choosing Unresolved alerts on /alerts, while onSelect hands focus to the selected alert', async () => {
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(
      alertsView([
        alert({ id: 10, ip: '203.0.113.8', type: 'brute_force', message: 'First alert' }),
        alert({ id: 11, ip: '198.51.100.42', type: 'payload_sqli', message: 'Second alert' }),
      ]),
    );

    renderApp('/alerts');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    await screen.findByText('Second alert');
    trigger.focus();

    await userEvent.keyboard('{Control>}k{/Control}');
    const palette = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    await userEvent.type(palette.getByRole('combobox'), 'Unresolved alerts');
    await userEvent.keyboard('{Enter}');

    await waitFor(() =>
      expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts\?status=unresolved$/),
    );
    expect(trigger).toHaveFocus();

    // Choosing an alert via onSelect still hands focus to the desktop queue row instead of Jump to….
    await userEvent.keyboard('{Control>}k{/Control}');
    const alertPalette = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    await userEvent.type(alertPalette.getByRole('combobox'), '#11');
    await userEvent.keyboard('{Enter}');

    expect(
      within(screen.getByRole('list', { name: 'Alert queue' })).getByRole('button', {
        name: /#11/,
      }),
    ).toHaveFocus();
    expect(trigger).not.toHaveFocus();
  });

  it('focuses the new Jump to… button after cross-route navigation from /dashboard so pressing m does not mark an alert malicious', async () => {
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(
      alertsView([
        alert({
          id: 10,
          ip: '203.0.113.8',
          type: 'brute_force',
          status: 'unresolved',
          message: 'Unresolved target alert',
        }),
      ]),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());

    renderApp('/dashboard');
    const dashboardTrigger = await screen.findByRole('button', { name: /Jump to/ });
    dashboardTrigger.focus();

    await userEvent.keyboard('{Control>}k{/Control}');
    const palette = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    await userEvent.type(palette.getByRole('combobox'), 'Unresolved alerts');
    await userEvent.keyboard('{Enter}');

    await waitFor(() =>
      expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts\?status=unresolved$/),
    );
    await screen.findAllByText('Unresolved target alert');

    const alertsTrigger = screen.getByRole('button', { name: /Jump to/ });
    expect(alertsTrigger).not.toBe(dashboardTrigger);
    expect(alertsTrigger).toHaveFocus();
    expect(document.activeElement).not.toBe(document.body);

    await userEvent.keyboard('m');
    expect(setStatus).not.toHaveBeenCalled();
  });

  it('gates G D / G A navigation chords on the Shortcuts toggle while keeping Ctrl+K active', async () => {
    renderApp('/alerts');
    const toggle = await screen.findByRole('button', { name: /Shortcuts: On/i });

    await userEvent.click(toggle);
    expect(toggle).toHaveTextContent('Shortcuts: Off');

    await userEvent.keyboard('gd');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts$/);

    await userEvent.keyboard('{Control>}k{/Control}');
    expect(screen.getByRole('dialog', { name: 'Jump to…' })).toBeVisible();
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Jump to…' })).toBeNull();

    await userEvent.click(toggle);
    expect(toggle).toHaveTextContent('Shortcuts: On');

    await userEvent.keyboard('gd');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/));
  });

  it('moves focus to Jump to… and does not mark the replacement alert malicious when Unresolved alerts removes the focused row', async () => {
    vi.spyOn(siemApi, 'alerts').mockImplementation(async (filters) =>
      filters.status === 'unresolved'
        ? alertsView([
            alert({
              id: 11,
              ip: '198.51.100.42',
              type: 'payload_sqli',
              status: 'unresolved',
              message: 'Replacement unresolved alert',
            }),
          ])
        : alertsView([
            alert({
              id: 10,
              ip: '203.0.113.8',
              type: 'brute_force',
              status: 'safe',
              message: 'Previously focused safe alert',
            }),
          ]),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());

    renderApp('/alerts');
    const row10 = await within(await screen.findByRole('list', { name: 'Alert queue' })).findByRole(
      'button',
      { name: /#10/ },
    );
    row10.focus();
    expect(row10).toHaveFocus();

    await userEvent.keyboard('{Control>}k{/Control}');
    const palette = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    await userEvent.type(palette.getByRole('combobox'), 'Unresolved alerts');
    await userEvent.keyboard('{Enter}');

    await waitFor(() =>
      expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts\?status=unresolved$/),
    );
    await screen.findAllByText('Replacement unresolved alert');
    expect(screen.queryByRole('button', { name: /#10/ })).toBeNull();
    expect(screen.getByRole('button', { name: /Jump to/ })).toHaveFocus();

    await userEvent.keyboard('m');
    expect(setStatus).not.toHaveBeenCalled();
  });

  it('focuses Jump to… and blocks m while a deferred Unresolved alerts fetch is pending and after it resolves', async () => {
    const resolvePending: Array<(value: ReturnType<typeof alertsView>) => void> = [];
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
                type: 'brute_force',
                status: 'safe',
                message: 'Old safe alert',
              }),
            ]),
          ),
    );
    const setStatus = vi.spyOn(siemApi, 'setAlertStatus').mockResolvedValue(alert());

    renderApp('/alerts');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });
    const row10 = await within(await screen.findByRole('list', { name: 'Alert queue' })).findByRole(
      'button',
      { name: /#10/ },
    );
    row10.focus();
    expect(row10).toHaveFocus();

    await userEvent.keyboard('{Control>}k{/Control}');
    const palette = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    await userEvent.type(palette.getByRole('combobox'), 'Unresolved alerts');
    await userEvent.keyboard('{Enter}');

    await waitFor(() =>
      expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts\?status=unresolved$/),
    );
    expect(trigger).toHaveFocus();
    expect(row10).not.toHaveFocus();

    await userEvent.keyboard('m');
    expect(setStatus).not.toHaveBeenCalled();

    const filteredView = alertsView([
      alert({
        id: 11,
        ip: '198.51.100.42',
        type: 'payload_sqli',
        status: 'unresolved',
        message: 'Fresh unresolved alert',
      }),
    ]);
    await act(async () => {
      for (const resolve of resolvePending) resolve(filteredView);
    });

    await screen.findAllByText('Fresh unresolved alert');
    expect(screen.queryByRole('button', { name: /#10/ })).toBeNull();
    expect(trigger).toHaveFocus();

    await userEvent.keyboard('m');
    expect(setStatus).not.toHaveBeenCalled();
  });

  it('blocks G A for readonly users and toggles Shortcuts inside the palette dialog', async () => {
    signIn(user('readonly'));
    renderApp('/dashboard');
    await screen.findByRole('button', { name: /Jump to/ });

    await userEvent.keyboard('ga');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/);

    await userEvent.keyboard('{Control>}k{/Control}');
    const dialog = screen.getByRole('dialog', { name: 'Jump to…' });
    const palette = within(dialog);
    expect(palette.getAllByRole('option')).toHaveLength(2);
    expect(palette.getByRole('option', { name: 'Dashboard' })).toBeInTheDocument();
    expect(palette.getByRole('option', { name: 'Sign out' })).toBeInTheDocument();
    expect(
      within(palette.getByRole('option', { name: 'Dashboard' })).getByText('G D'),
    ).toBeVisible();

    const toggle = palette.getByRole('button', { name: 'Shortcuts: On' });
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    await userEvent.click(toggle);
    expect(toggle).toHaveTextContent('Shortcuts: Off');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(
      within(palette.getByRole('option', { name: 'Dashboard' })).queryByText('G D'),
    ).toBeNull();

    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Jump to…' })).toBeNull();

    await act(async () => {
      void navigate('/dashboard?ref=1');
    });
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard\?ref=1$/);
    await userEvent.keyboard('gd');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard\?ref=1$/);

    await userEvent.keyboard('{Control>}k{/Control}');
    const reopened = within(screen.getByRole('dialog', { name: 'Jump to…' }));
    const offToggle = reopened.getByRole('button', { name: 'Shortcuts: Off' });
    await userEvent.click(offToggle);
    expect(offToggle).toHaveTextContent('Shortcuts: On');
    expect(offToggle).toHaveAttribute('aria-pressed', 'true');
    await userEvent.keyboard('{Escape}');

    await userEvent.keyboard('gd');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/));
  });

  it('suspends G D while an inline confirmation is open on Alerts', async () => {
    signIn(user('admin'));
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(alertsView([alert()]));
    renderApp('/alerts');

    await userEvent.click(await screen.findByRole('button', { name: 'Manual block IP' }));
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    await userEvent.keyboard('gd');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/alerts$/);
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument();

    await userEvent.keyboard('{Escape}');
    await userEvent.keyboard('gd');
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/));
  });
});
