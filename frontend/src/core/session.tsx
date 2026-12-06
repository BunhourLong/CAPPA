import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useLocation, useNavigate } from 'react-router';

import type { CurrentUser } from './models';
import {
  ApiError,
  apiErrorMessage,
  resetAuthRedirect,
  setAuthRedirects,
  siemApi,
} from './siem-api';

export interface Session {
  user: CurrentUser | null;
  isAnalyst: boolean;
  isAdmin: boolean;
  /** The signed-in user, or null when there is no valid session cookie. */
  load: () => Promise<CurrentUser | null>;
  login: (username: string, password: string) => Promise<void>;
  /**
   * Never rejects: the local session ends even if the API call fails. If the server may still
   * hold the session, `logoutError` says why until a sign-out or sign-in succeeds.
   */
  logout: () => Promise<void>;
  /** Why the last sign-out may have left the server session valid, or null. */
  logoutError: string | null;
  /** A sign-out request is in flight; sign-in waits for it. */
  signingOut: boolean;
  /** Forget the cached user, e.g. after the server reports the session expired. */
  clear: () => void;
}

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const userRef = useRef<CurrentUser | null>(null);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  // Synchronous twin of `logoutError`, read by load() before the next render.
  const logoutErrorRef = useRef<string | null>(null);
  const pending = useRef<Promise<CurrentUser | null> | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  // Sign-in and sign-out never overlap: a late sign-out 204 would delete the new session cookie.
  const loginPending = useRef<Promise<void> | null>(null);
  const logoutPending = useRef<Promise<void> | null>(null);
  const navigate = useNavigate();
  const location = useLocation();
  const here = useRef({
    navigate,
    path: location.pathname,
    url: location.pathname + location.search,
  });

  useEffect(() => {
    here.current = { navigate, path: location.pathname, url: location.pathname + location.search };
  });

  // Each new screen re-arms the auth redirects, so a 401 after leaving /denied still redirects.
  useEffect(resetAuthRedirect, [location.pathname, location.search]);

  const remember = useCallback((next: CurrentUser | null) => {
    userRef.current = next;
    setUser(next);
  }, []);

  const clear = useCallback(() => remember(null), [remember]);

  const rememberLogoutError = useCallback((next: string | null) => {
    logoutErrorRef.current = next;
    setLogoutError(next);
  }, []);

  const load = useCallback(() => {
    // After a failed sign-out the cookie may still be valid: /api/auth/me must not sign back in.
    if (logoutErrorRef.current !== null) return Promise.resolve(null);
    if (userRef.current) return Promise.resolve(userRef.current);
    // Single flight: every guard mounting at once shares one /api/auth/me call.
    pending.current ??= siemApi
      .me()
      .then(
        (me) => {
          remember(me);
          return me;
        },
        (error: unknown) => {
          if (error instanceof ApiError && error.status === 401) return null;
          throw error;
        },
      )
      .finally(() => {
        pending.current = null;
      });
    return pending.current;
  }, [remember]);

  const login = useCallback(
    async (username: string, password: string) => {
      while (logoutPending.current) await logoutPending.current;
      const task = siemApi.login(username, password).then((me) => {
        rememberLogoutError(null);
        remember(me);
      });
      loginPending.current = task;
      try {
        await task;
      } finally {
        if (loginPending.current === task) loginPending.current = null;
      }
    },
    [remember, rememberLogoutError],
  );

  const logout = useCallback(() => {
    // Single flight: a second sign-out joins the one already running.
    logoutPending.current ??= (async () => {
      setSigningOut(true);
      await loginPending.current?.catch(() => undefined);
      let failure: string | null = null;
      try {
        await siemApi.logout();
      } catch (error) {
        // The API answers 204 even when signed out, so any error (a proxy 401 too) may leave the cookie valid.
        failure = apiErrorMessage(error);
      }
      rememberLogoutError(failure);
      clear();
      void here.current.navigate('/login', {
        replace: here.current.path.toLowerCase() === '/login',
      });
    })().finally(() => {
      logoutPending.current = null;
      setSigningOut(false);
    });
    return logoutPending.current;
  }, [clear, rememberLogoutError]);

  // Session expiry (401) goes back to login; a role rejection (403) shows access denied.
  useEffect(() => {
    const onLogin = () => here.current.path.toLowerCase() === '/login';
    setAuthRedirects({
      // A late failure from the screen just left must not rewrite /login and its returnUrl.
      onUnauthorized: () => {
        clear();
        if (onLogin()) return;
        void here.current.navigate(
          `/login?${new URLSearchParams({ returnUrl: here.current.url })}`,
        );
      },
      onForbidden: (required) => {
        if (onLogin()) return;
        void here.current.navigate(`/denied?required=${required}`);
      },
    });
    return () => setAuthRedirects(null);
  }, [clear]);

  const value = useMemo<Session>(
    () => ({
      user,
      isAnalyst: user?.role === 'analyst' || user?.role === 'admin',
      isAdmin: user?.role === 'admin',
      load,
      login,
      logout,
      logoutError,
      signingOut,
      clear,
    }),
    [user, load, login, logout, logoutError, signingOut, clear],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error('useSession must be used inside <SessionProvider>');
  return session;
}
