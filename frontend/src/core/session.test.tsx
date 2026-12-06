import { act, render, screen } from '@testing-library/react';
import {
  MemoryRouter,
  Route,
  Routes,
  useLocation,
  useNavigate,
  type NavigateFunction,
} from 'react-router';
import { describe, expect, it, vi } from 'vitest';

import { unauthorized, user } from '../test/fixtures';
import { useSession, SessionProvider, type Session } from './session';
import { ApiError, resetAuthRedirect, siemApi } from './siem-api';

let navigate: NavigateFunction;

function Probe({ onSession }: { onSession: (session: Session) => void }) {
  const session = useSession();
  const location = useLocation();
  navigate = useNavigate();
  onSession(session);
  return <output data-testid="location">{location.pathname + location.search}</output>;
}

function renderSession(path = '/dashboard?x=1') {
  let current: Session | null = null;
  render(
    <MemoryRouter initialEntries={[path]}>
      <SessionProvider>
        <Routes>
          <Route path="*" element={<Probe onSession={(session) => (current = session)} />} />
        </Routes>
      </SessionProvider>
    </MemoryRouter>,
  );
  return () => current as unknown as Session;
}

describe('session', () => {
  it('loads the user once for concurrent callers and then caches it', async () => {
    const me = vi.spyOn(siemApi, 'me').mockResolvedValue(user('admin'));
    const session = renderSession();

    const [a, b] = await act(() => Promise.all([session().load(), session().load()]));
    expect(a).toEqual(user('admin'));
    expect(b).toEqual(user('admin'));
    expect(me).toHaveBeenCalledTimes(1);
    expect(session().isAdmin).toBe(true);
    expect(session().isAnalyst).toBe(true);

    await act(() => session().load());
    expect(me).toHaveBeenCalledTimes(1);
  });

  it('treats 401 as signed out and rethrows other failures', async () => {
    const me = vi.spyOn(siemApi, 'me').mockRejectedValueOnce(unauthorized());
    const session = renderSession();
    await expect(act(() => session().load())).resolves.toBeNull();

    me.mockRejectedValueOnce(new ApiError(500, null));
    await expect(act(() => session().load())).rejects.toBeInstanceOf(ApiError);
    expect(session().user).toBeNull();
  });

  it('derives roles from the signed-in user', async () => {
    vi.spyOn(siemApi, 'login').mockResolvedValue(user('readonly'));
    const session = renderSession();
    await act(() => session().login('r', 'pw'));
    expect(session().user).toEqual(user('readonly'));
    expect(session().isAnalyst).toBe(false);
    expect(session().isAdmin).toBe(false);
  });

  it('signs out locally and goes to login even when the API call fails', async () => {
    vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    vi.spyOn(siemApi, 'logout').mockRejectedValue(new ApiError(0, null));
    const session = renderSession();
    await act(() => session().login('a', 'pw'));

    await expect(act(() => session().logout())).resolves.toBeUndefined();
    expect(session().user).toBeNull();
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
  });

  it('keeps /login and its return URL on a late 401 or 403', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 401 }));
    vi.stubGlobal('fetch', fetchMock);
    renderSession('/login?returnUrl=%2Falerts');
    await act(() => siemApi.dashboard().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login\?returnUrl=%2Falerts$/);

    resetAuthRedirect();
    fetchMock.mockImplementation(
      async () => new Response('{"detail":"Admin role required"}', { status: 403 }),
    );
    await act(() => siemApi.clearAlerts().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login\?returnUrl=%2Falerts$/);
    vi.unstubAllGlobals();
  });

  it('keeps the sign-out warning and skips /api/auth/me after a failed sign-out', async () => {
    const me = vi.spyOn(siemApi, 'me').mockResolvedValue(user('analyst'));
    vi.spyOn(siemApi, 'logout').mockRejectedValue(new ApiError(503, 'Service unavailable'));
    const session = renderSession('/alerts');
    await act(() => session().logout());
    expect(session().logoutError).toBe('Service unavailable');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('{}', { status: 401 })),
    );
    await act(() => siemApi.dashboard().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
    expect(session().logoutError).toBe('Service unavailable');
    await expect(act(() => session().load())).resolves.toBeNull();
    expect(me).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('treats a 401 on sign-out as a failure, since the API never sends one there', async () => {
    // Only a proxy in front of the API can answer 401 here, so the cookie may still be valid.
    const me = vi.spyOn(siemApi, 'me').mockResolvedValue(user('analyst'));
    vi.spyOn(siemApi, 'logout').mockRejectedValue(unauthorized());
    const session = renderSession('/alerts');
    await act(() => session().logout());
    expect(session().logoutError).toBe('Not signed in');
    expect(screen.getByTestId('location')).toHaveTextContent(/^\/login$/);
    await expect(act(() => session().load())).resolves.toBeNull();
    expect(me).not.toHaveBeenCalled();
  });

  it('holds a sign-in until a pending sign-out settles, so its late answer cannot end the new session', async () => {
    let fail!: (error: unknown) => void;
    const logout = vi
      .spyOn(siemApi, 'logout')
      .mockReturnValue(new Promise((_, reject) => (fail = reject)));
    const login = vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    const session = renderSession('/alerts');
    let signedOut!: Promise<void>;
    let signedIn!: Promise<void>;
    act(() => {
      signedOut = session().logout();
    });
    expect(session().signingOut).toBe(true);
    act(() => {
      expect(session().logout()).toBe(signedOut);
      signedIn = session().login('a', 'pw');
    });
    await act(async () => undefined);
    expect(login).not.toHaveBeenCalled();
    expect(logout).toHaveBeenCalledTimes(1);

    await act(async () => {
      fail(new ApiError(503, 'Service unavailable'));
      await Promise.all([signedOut, signedIn]);
    });
    expect(login).toHaveBeenCalledTimes(1);
    expect(session().signingOut).toBe(false);
    expect(session().user).toEqual(user('analyst'));
    expect(session().logoutError).toBeNull();
  });

  it('still returns to login on a 401 after an earlier 403 sent the user to denied', async () => {
    const fetchMock = vi.fn(
      async () => new Response('{"detail":"Admin role required"}', { status: 403 }),
    );
    vi.stubGlobal('fetch', fetchMock);
    renderSession('/alerts');
    await act(() => siemApi.clearAlerts().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent('/denied?required=admin');

    await act(() => navigate('/dashboard'));
    fetchMock.mockImplementation(async () => new Response('{}', { status: 401 }));
    await act(() => siemApi.dashboard().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent('/login?returnUrl=%2Fdashboard');
    vi.unstubAllGlobals();
  });

  it('clears the session and returns to login with the current path on a 401', async () => {
    vi.spyOn(siemApi, 'login').mockResolvedValue(user('analyst'));
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('{}', { status: 401 })),
    );
    const session = renderSession('/alerts?type=brute_force');
    await act(() => session().login('a', 'pw'));

    await act(() => siemApi.dashboard().catch(() => undefined));
    expect(session().user).toBeNull();
    const returnUrl = new URLSearchParams(
      screen.getByTestId('location').textContent?.split('?')[1],
    ).get('returnUrl');
    expect(returnUrl).toBe('/alerts?type=brute_force');
    vi.unstubAllGlobals();
  });

  it('shows access denied with the required role on a 403', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('{"detail":"Admin role required"}', { status: 403 })),
    );
    renderSession('/alerts');
    await act(() => siemApi.clearAlerts().catch(() => undefined));
    expect(screen.getByTestId('location')).toHaveTextContent('/denied?required=admin');
    vi.unstubAllGlobals();
  });
});
