import { act, fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ApiError, siemApi } from '../core/siem-api';
import { alertsView, navigate, renderApp, signIn, user } from '../test/fixtures';
import { safeReturnUrl } from './LoginPage';

describe('safeReturnUrl', () => {
  it.each(['/alerts', '/alerts?type=brute_force&ip=1.2.3.4', '/denied?required=admin'])(
    'follows the in-app path %s',
    (url) => expect(safeReturnUrl(url)).toBe(url),
  );

  it('normalises the path it follows', () => {
    expect(safeReturnUrl('/a/../alerts?x=1#h')).toBe('/alerts?x=1#h');
  });

  it.each([
    null,
    '',
    'alerts',
    'https://evil.example',
    '//evil.example',
    '/\\evil.example',
    '/\\/evil.example',
    '/\t/evil.example',
    '/\n/evil.example',
    '/\r/evil.example',
    '/ /evil.example',
    '/\u0000x',
    '/login',
    '/login?returnUrl=/alerts',
    'javascript:alert(1)',
    '/./login',
    '/a/../login',
    '/LOGIN',
    '/Login?x=1',
    '/login/',
    '/l%6Fgin',
    '/%4C%4F%47%49%4E?x=1',
    '/%2e/login',
    '/a/%2e%2e/login',
    '/%2f/evil.example',
    '/%5c/evil.example',
    '/%09/evil.example',
    '/%ZZ',
    '/a\\b',
  ])('falls back to the dashboard for %j', (url) => {
    expect(safeReturnUrl(url)).toBe('/dashboard');
  });
});

describe('LoginPage', () => {
  beforeEach(() => {
    signIn(null);
    vi.spyOn(siemApi, 'dashboard').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'mapPoints').mockReturnValue(new Promise(() => undefined));
    vi.spyOn(siemApi, 'alerts').mockResolvedValue(alertsView([]));
  });

  async function startSignIn() {
    let reject!: (error: unknown) => void;
    vi.spyOn(siemApi, 'login').mockReturnValue(new Promise((_, no) => (reject = no)));
    renderApp('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'wrong');
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    return () => act(async () => reject(new ApiError(401, 'Invalid username or password')));
  }

  it('requires both fields before calling the API', async () => {
    const login = vi.spyOn(siemApi, 'login');
    renderApp('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in' }));

    expect(login).not.toHaveBeenCalled();
    expect(document.title).toBe('Cappa Login');
    expect(screen.getByLabelText('Username')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Password')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Username')).toHaveAccessibleDescription('Enter your username.');
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Enter your password.');
    // Focus lands on the first invalid field so a screen reader reads its message.
    expect(screen.getByLabelText('Username')).toHaveFocus();
  });

  it('focuses the password when only the password is missing', async () => {
    const login = vi.spyOn(siemApi, 'login');
    renderApp('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'analyst');
    // The message must already be associated when focus lands, or it is not announced.
    const describedOnFocus: (string | null)[] = [];
    screen.getByLabelText('Password').addEventListener('focus', (e) => {
      describedOnFocus.push((e.target as HTMLElement).getAttribute('aria-describedby'));
    });
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(login).not.toHaveBeenCalled();
    expect(screen.getByLabelText('Username')).not.toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Password')).toHaveFocus();
    expect(describedOnFocus).toEqual(['password-required']);
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Enter your password.');
  });

  it.each([
    ['Username', 'Password', 'Enter your username.'],
    ['Password', 'Username', 'Enter your password.'],
  ])(
    'announces the %s message on every Enter in the focused empty field',
    async (empty, filled, message) => {
      const login = vi.spyOn(siemApi, 'login');
      renderApp('/login');
      await userEvent.type(await screen.findByLabelText(filled), 'x');
      await userEvent.click(screen.getByLabelText(empty));
      await userEvent.keyboard('{Enter}');

      // Focus does not move, so only a freshly inserted alert gets the message announced.
      const first = screen.getByRole('alert');
      expect(first).toHaveTextContent(message);
      expect(screen.getByLabelText(empty)).toHaveFocus();
      await userEvent.keyboard('{Enter}');
      expect(screen.getByRole('alert')).toHaveTextContent(message);
      expect(screen.getByRole('alert')).not.toBe(first);
      expect(login).not.toHaveBeenCalled();
    },
  );

  it('shows both messages without an alert when an empty submit has to move focus', async () => {
    renderApp('/login');
    const username = await screen.findByLabelText('Username');
    await userEvent.click(username);
    for (let click = 0; click < 2; click++) {
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
      expect(screen.queryByRole('alert')).toBeNull();
      expect(screen.getByText('Enter your username.')).toBeInTheDocument();
      expect(screen.getByText('Enter your password.')).toBeInTheDocument();
      expect(username).toHaveFocus();
    }
  });

  it('says nothing about a field the user only tabbed past', async () => {
    renderApp('/login');
    await userEvent.click(await screen.findByLabelText('Username'));
    await userEvent.tab();
    await userEvent.tab();

    expect(screen.queryByText(/^Enter your/)).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByLabelText('Username')).not.toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Password')).not.toHaveAttribute('aria-invalid', 'true');
  });

  it('announces each message once per Enter when both fields are empty', async () => {
    const messages = ['Enter your username.', 'Enter your password.'];
    renderApp('/login');
    await userEvent.click(await screen.findByLabelText('Username'));
    await userEvent.keyboard('{Enter}');
    const first = screen.getAllByRole('alert');
    expect(first.map((alert) => alert.textContent)).toEqual(messages);

    await userEvent.keyboard('{Enter}');
    const second = screen.getAllByRole('alert');
    expect(second.map((alert) => alert.textContent)).toEqual(messages);
    expect(second.filter((alert) => first.includes(alert))).toEqual([]);
  });

  it('uses no alert when Enter has to move focus to the first empty field', async () => {
    renderApp('/login');
    await userEvent.click(await screen.findByLabelText('Password'));
    await userEvent.keyboard('{Enter}');

    expect(screen.getByLabelText('Username')).toHaveFocus();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription('Enter your password.');
  });

  it.each([
    ['Username', 'Password', 'Enter your username.'],
    ['Password', 'Username', 'Enter your password.'],
  ])(
    'does not announce the %s message again while the user edits the field',
    async (empty, filled, message) => {
      renderApp('/login');
      await userEvent.type(await screen.findByLabelText(filled), 'x');
      await userEvent.click(screen.getByLabelText(empty));
      await userEvent.keyboard('{Enter}');
      await userEvent.keyboard('a{Backspace}');

      expect(screen.getByText(message)).toBeInTheDocument();
      expect(screen.queryByRole('alert')).toBeNull();
    },
  );

  it('shows no password message when a failed sign-in clears the password', async () => {
    let reject!: (error: unknown) => void;
    vi.spyOn(siemApi, 'login').mockReturnValue(new Promise((_, no) => (reject = no)));
    renderApp('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in' }));
    await userEvent.type(screen.getByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'wrong{Enter}');
    await act(async () => reject(new ApiError(401, 'Invalid username or password')));

    expect(screen.getByLabelText('Password')).toHaveValue('');
    expect(screen.getByLabelText('Password')).not.toHaveAttribute('aria-invalid', 'true');
    expect(screen.queryByText('Enter your password.')).toBeNull();
  });

  it('focuses the password before the error renders when focus left the form', async () => {
    const fail = await startSignIn();
    // Chrome blurs a button that becomes disabled; jsdom leaves it focused, so blur it here.
    act(() => screen.getByRole('button', { name: 'Signing in…' }).blur());
    expect(document.body).toHaveFocus();
    const password = screen.getByLabelText('Password');
    const alertOnFocus: (HTMLElement | null)[] = [];
    password.addEventListener('focus', () => alertOnFocus.push(screen.queryByRole('alert')));
    await fail();

    expect(password).toHaveFocus();
    expect(alertOnFocus).toEqual([null]);
    expect(screen.getByRole('alert')).toHaveTextContent('Invalid username or password');
  });

  it('leaves focus in a field the user went back to while signing in', async () => {
    const fail = await startSignIn();
    await userEvent.click(screen.getByLabelText('Username'));
    await fail();

    expect(screen.getByLabelText('Username')).toHaveFocus();
    expect(screen.getByRole('alert')).toHaveTextContent('Invalid username or password');
  });

  it('names the product and what it guarantees', async () => {
    renderApp('/login');

    expect(await screen.findByRole('heading', { level: 1, name: 'Cappa' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 2, name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByText('Every block keeps its reason and evidence')).toBeInTheDocument();
    expect(screen.getByText('Every analyst action is audited')).toBeInTheDocument();
  });

  it('shows and hides the password without submitting the form', async () => {
    const login = vi.spyOn(siemApi, 'login');
    renderApp('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    const toggle = screen.getByRole('button', { name: 'Show password' });
    expect(toggle).toHaveAttribute('type', 'button');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');

    await userEvent.click(toggle);
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'text');
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    await userEvent.click(toggle);
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(login).not.toHaveBeenCalled();
  });

  it('hides the password again when the form is submitted', async () => {
    vi.spyOn(siemApi, 'login').mockReturnValue(new Promise(() => undefined));
    renderApp('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    await userEvent.click(screen.getByRole('button', { name: 'Show password' }));
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'text');

    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password');
    expect(screen.getByRole('button', { name: 'Show password' })).toHaveAttribute(
      'aria-pressed',
      'false',
    );
    expect(screen.getByRole('button', { name: 'Show password' })).toBeDisabled();
  });

  it('signs in once when the form is submitted twice in the same tick', async () => {
    const login = vi.spyOn(siemApi, 'login').mockReturnValue(new Promise(() => undefined));
    renderApp('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    const form = screen.getByRole('button', { name: 'Sign in' }).closest('form')!;

    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });
    expect(login).toHaveBeenCalledTimes(1);
  });

  it('shows the API error, clears the password and re-enables the button', async () => {
    let fail!: (error: unknown) => void;
    vi.spyOn(siemApi, 'login').mockReturnValue(new Promise((_, reject) => (fail = reject)));
    renderApp('/login');

    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'wrong');
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(screen.getByRole('button', { name: 'Signing in…' })).toBeDisabled();

    fail(new ApiError(401, 'Invalid username or password'));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid username or password');
    expect(screen.getByLabelText('Password')).toHaveValue('');
    expect(screen.getByLabelText('Username')).toHaveValue('ana');
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled();
  });

  it('follows a safe return URL after signing in', async () => {
    const login = vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    renderApp(`/login?returnUrl=${encodeURIComponent('/alerts?type=brute_force')}`);

    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw{Enter}');
    expect(await screen.findByText('No alerts found.')).toBeInTheDocument();
    expect(login).toHaveBeenCalledWith('ana', 'pw');
    expect(screen.getByTestId('location')).toHaveTextContent('/alerts?type=brute_force');
  });

  it('warns and stays signed out when the server sign-out fails, then retries it', async () => {
    const me = signIn(user('analyst'));
    const logout = vi
      .spyOn(siemApi, 'logout')
      .mockRejectedValueOnce(new ApiError(503, 'Service unavailable'))
      .mockResolvedValueOnce(undefined);
    renderApp('/alerts');

    const signOut = await screen.findByRole('button', { name: 'Sign out' });
    const checks = me.mock.calls.length;
    await userEvent.click(signOut);
    const warning = await screen.findByRole('alert');
    expect(warning).toHaveTextContent('Service unavailable');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Dashboard' })).toBeNull();
    // The still-valid cookie must not sign the user back in through /api/auth/me.
    expect(me).toHaveBeenCalledTimes(checks);

    await userEvent.click(screen.getByRole('button', { name: 'Retry sign out' }));
    expect(logout).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
  });

  it('keeps every guarded page signed out after a failed sign-out until it is retried', async () => {
    const me = signIn(user('analyst'));
    let retried!: () => void;
    vi.spyOn(siemApi, 'logout')
      .mockRejectedValueOnce(new ApiError(503, 'Service unavailable'))
      .mockReturnValueOnce(new Promise((resolve) => (retried = () => resolve(undefined))));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Service unavailable');
    const checks = me.mock.calls.length;
    const loads = vi.mocked(siemApi.alerts).mock.calls.length;

    // Back to the protected page: the still-valid cookie must not let the user back in.
    await act(() => navigate(-1));
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByTestId('location')).toHaveTextContent('/login?returnUrl=%2Falerts');
    await act(() => navigate('/dashboard'));
    expect(screen.getByTestId('location')).toHaveTextContent('/login?returnUrl=%2Fdashboard');
    expect(me).toHaveBeenCalledTimes(checks);
    expect(siemApi.alerts).toHaveBeenCalledTimes(loads);
    expect(screen.getByRole('alert')).toHaveTextContent('Service unavailable');

    const retry = screen.getByRole('button', { name: 'Retry sign out' });
    await userEvent.click(retry);
    expect(retry).toBeDisabled();
    await act(async () => retried());
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('hides the password and locks the reveal toggle while a sign-out retry is in flight', async () => {
    signIn(user('analyst'));
    vi.spyOn(siemApi, 'logout')
      .mockRejectedValueOnce(new ApiError(503, 'Service unavailable'))
      .mockReturnValue(new Promise(() => undefined));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await userEvent.type(await screen.findByLabelText('Password'), 'pw');
    const toggle = screen.getByRole('button', { name: 'Show password' });
    await userEvent.click(toggle);
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'text');

    await userEvent.click(screen.getByRole('button', { name: 'Retry sign out' }));
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(toggle).toBeDisabled();
  });

  it('clears the sign-out warning once the user signs in again', async () => {
    signIn(user('analyst'));
    vi.spyOn(siemApi, 'logout').mockRejectedValue(new ApiError(503, 'Service unavailable'));
    vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Service unavailable');

    await userEvent.type(screen.getByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw{Enter}');
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    await act(() => navigate('/login'));
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
  });

  it('warns and stays signed out when a proxy answers the sign-out with 401', async () => {
    // The API always answers 204, so the cookie may still be valid and /api/auth/me still 200.
    const me = signIn(user('analyst'));
    vi.spyOn(siemApi, 'logout').mockRejectedValue(new ApiError(401, 'Not signed in'));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Not signed in');
    expect(screen.getByRole('button', { name: 'Retry sign out' })).toBeInTheDocument();
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
    const checks = me.mock.calls.length;

    await act(() => navigate('/dashboard'));
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Dashboard' })).toBeNull();
    expect(me).toHaveBeenCalledTimes(checks);
  });

  it('blocks signing in while a sign-out retry is in flight', async () => {
    const login = vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    vi.spyOn(siemApi, 'logout')
      .mockRejectedValueOnce(new ApiError(503, 'Service unavailable'))
      .mockReturnValue(new Promise(() => undefined));
    signIn(user('analyst'));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    const signInButton = screen.getByRole('button', { name: 'Sign in' });
    const form = signInButton.closest('form')!;

    // Same tick, before React commits the disabled state.
    act(() => {
      screen.getByRole('button', { name: 'Retry sign out' }).click();
      fireEvent.submit(form);
    });
    expect(signInButton).toBeDisabled();
    fireEvent.submit(form);
    await act(async () => undefined);
    expect(login).not.toHaveBeenCalled();
  });

  it('keeps sign-in blocked across a remount while a sign-out retry is in flight', async () => {
    const login = vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    let retried!: () => void;
    const logout = vi
      .spyOn(siemApi, 'logout')
      .mockRejectedValueOnce(new ApiError(503, 'Service unavailable'))
      .mockReturnValueOnce(new Promise((resolve) => (retried = () => resolve(undefined))));
    signIn(user('analyst'));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Retry sign out' }));

    // Back to /alerts redirects to a fresh LoginPage while the retry is still pending.
    await act(() => navigate(-1));
    expect(screen.getByTestId('location')).toHaveTextContent('/login?returnUrl=%2Falerts');
    expect(screen.getByRole('button', { name: 'Retry sign out' })).toBeDisabled();
    const signInButton = screen.getByRole('button', { name: 'Sign in' });
    expect(signInButton).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    fireEvent.submit(signInButton.closest('form')!);
    await act(async () => undefined);
    expect(login).not.toHaveBeenCalled();

    await act(async () => retried());
    expect(screen.queryByRole('alert')).toBeNull();
    expect(logout).toHaveBeenCalledTimes(2);
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    expect(login).toHaveBeenCalledWith('ana', 'pw');
  });

  it('blocks retrying the sign-out while signing in', async () => {
    vi.spyOn(siemApi, 'login').mockReturnValue(new Promise(() => undefined));
    const logout = vi
      .spyOn(siemApi, 'logout')
      .mockRejectedValue(new ApiError(503, 'Service unavailable'));
    signIn(user('analyst'));
    renderApp('/alerts');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw');
    const retry = screen.getByRole('button', { name: 'Retry sign out' });
    const form = screen.getByRole('button', { name: 'Sign in' }).closest('form')!;

    act(() => {
      fireEvent.submit(form);
      retry.click();
    });
    expect(retry).toBeDisabled();
    await userEvent.click(retry);
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('ignores an off-site return URL', async () => {
    vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    renderApp(`/login?returnUrl=${encodeURIComponent('/\\evil.example')}`);

    await userEvent.type(await screen.findByLabelText('Username'), 'ana');
    await userEvent.type(screen.getByLabelText('Password'), 'pw{Enter}');
    expect(await screen.findByText('Loading dashboard…')).toBeInTheDocument();
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/dashboard$/);
  });
});
