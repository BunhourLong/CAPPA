import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { ApiError, siemApi } from '../core/siem-api';
import { renderApp, signIn, user } from '../test/fixtures';

describe('AppHeader', () => {
  it('shows navigation, the active page, the user and their role', async () => {
    signIn(user('admin'));
    vi.spyOn(siemApi, 'dashboard').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'mapPoints').mockReturnValue(new Promise(() => undefined));
    renderApp('/dashboard');

    const nav = await screen.findByRole('navigation', { name: 'Main' });
    expect(screen.getByRole('heading', { level: 1, name: 'Cappa' })).toBeInTheDocument();
    expect(screen.getByText('Overview')).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Dashboard' })).toHaveAttribute(
      'aria-current',
      'page',
    );
    expect(within(nav).getByRole('link', { name: 'Alerts' })).not.toHaveAttribute('aria-current');
    expect(within(nav).getByText('admin-user')).toBeInTheDocument();
    expect(within(nav).getByText('admin').className).toMatch(/role-badge--admin/);
    expect(within(nav).getByText('admin').className).toMatch(/role-badge\b/);
    expect(within(nav).getByRole('button', { name: 'Jump to…' })).toBeInTheDocument();
  });

  it('shows a lock cue on Alerts for readonly users', async () => {
    signIn(user('readonly'));
    vi.spyOn(siemApi, 'dashboard').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'mapPoints').mockReturnValue(new Promise(() => undefined));
    renderApp('/dashboard');

    const link = await screen.findByRole('link', { name: 'Alerts (analyst access required)' });
    expect(link.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
    expect(screen.getByText('readonly').className).toMatch(/role-badge--readonly/);
  });

  it('shows only the dashboard link and sign-out in minimal mode', async () => {
    signIn(user('readonly'));
    renderApp('/denied');
    const nav = await screen.findByRole('navigation', { name: 'Main' });
    expect(
      within(nav)
        .getAllByRole('link')
        .map((link) => link.textContent),
    ).toEqual(['Dashboard']);
    expect(within(nav).queryByText('readonly-user')).toBeNull();
    expect(within(nav).getByRole('button', { name: 'Sign out' })).toBeInTheDocument();
  });

  it('signs out to the login screen, disabling the button meanwhile, even if the API fails', async () => {
    signIn(user('readonly'));
    let fail!: (error: unknown) => void;
    vi.spyOn(siemApi, 'logout').mockReturnValue(new Promise((_, reject) => (fail = reject)));
    renderApp('/denied');

    const button = await screen.findByRole('button', { name: 'Sign out' });
    await userEvent.click(button);
    expect(button).toBeDisabled();

    vi.spyOn(siemApi, 'me').mockRejectedValue(new ApiError(401, null));
    fail(new ApiError(0, null));
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
  });
});
