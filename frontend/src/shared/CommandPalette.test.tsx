import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { siemApi } from '../core/siem-api';
import { alertsView, dashboardView, renderApp, signIn, user } from '../test/fixtures';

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

  it('prevents repeated Ctrl+K and Meta+K without toggling the palette', async () => {
    renderApp('/dashboard');
    const trigger = await screen.findByRole('button', { name: /Jump to/ });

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
});
