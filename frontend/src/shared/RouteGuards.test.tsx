import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { App } from '../App';
import { ApiError, siemApi } from '../core/siem-api';
import { alertsView, renderApp, signIn, user } from '../test/fixtures';

const location = () => screen.getByTestId('location');

describe('route guards', () => {
  beforeEach(() => {
    // Pages poll; keep their requests pending so only routing is under test.
    vi.spyOn(siemApi, 'dashboard').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'mapPoints').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(alertsView([]));
  });

  it('sends signed-out visitors to login with the full return path', async () => {
    signIn(null);
    renderApp('/alerts?type=payload_sqli&ip=203.0.113.7');
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    const returnUrl = new URLSearchParams(location().textContent?.split('?')[1]).get('returnUrl');
    expect(location().textContent?.startsWith('/login?')).toBe(true);
    expect(returnUrl).toBe('/alerts?type=payload_sqli&ip=203.0.113.7');
  });

  it('treats an unreachable API as signed out', async () => {
    vi.spyOn(siemApi, 'me').mockRejectedValue(new ApiError(0, null));
    renderApp('/dashboard');
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(location()).toHaveTextContent('/login?returnUrl=%2Fdashboard');
  });

  it('lets any signed-in user see the dashboard', async () => {
    signIn(user('readonly'));
    renderApp('/dashboard');
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    expect(location()).toHaveTextContent('/dashboard');
  });

  it('sends read-only users from alerts to access denied', async () => {
    signIn(user('readonly'));
    renderApp('/alerts');
    expect(await screen.findByText('Access Denied')).toBeInTheDocument();
    expect(location()).toHaveTextContent('/denied?required=analyst');
    expect(siemApi.alerts).not.toHaveBeenCalled();
  });

  it.each(['analyst', 'admin'] as const)('lets an %s open alerts', async (role) => {
    signIn(user(role));
    renderApp('/alerts');
    expect(await screen.findByText('No alerts found.')).toBeInTheDocument();
    expect(location()).toHaveTextContent('/alerts');
  });

  it('sends signed-in users away from login', async () => {
    signIn(user('analyst'));
    renderApp('/login');
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    expect(location()).toHaveTextContent('/dashboard');
  });

  it('redirects the root and unknown paths to the dashboard', async () => {
    signIn(user('analyst'));
    renderApp('/nowhere');
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    expect(location()).toHaveTextContent('/dashboard');
  });
});

describe('app under the /siem/ proxy mount', () => {
  afterEach(() => window.history.replaceState(null, '', '/'));

  it('routes /siem/alerts through the <base href> basename', async () => {
    const base = document.createElement('base');
    base.setAttribute('href', '/siem/');
    document.head.append(base);
    window.history.replaceState(null, '', '/siem/alerts');
    signIn(user('analyst'));
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(alertsView([]));

    render(<App />);
    expect(await screen.findByText('No alerts found.')).toBeInTheDocument();
    expect(window.location.pathname).toBe('/siem/alerts');
    expect(screen.getByRole('link', { name: 'Dashboard' })).toHaveAttribute(
      'href',
      '/siem/dashboard',
    );
  });
});
