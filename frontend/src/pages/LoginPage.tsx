import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router';

import { useSession } from '../core/session';
import { apiErrorMessage } from '../core/siem-api';
import s from './LoginPage.module.css';

const ORIGIN = 'http://cappa.invalid';

/** Only follow in-app paths, never another origin or back to the login screen. */
export function safeReturnUrl(url: string | null): string {
  if (
    !url ||
    !url.startsWith('/') ||
    url.startsWith('//') ||
    url.includes('\\') ||
    // Browsers drop tabs and newlines in URLs, so "/\t/evil.com" would become "//evil.com".
    /[\u0000-\u001f\u007f\s]/.test(url)
  ) {
    return '/dashboard';
  }
  // Normalise dot segments and case as the router would ("/a/../LOGIN" is the login screen).
  const parsed = new URL(url, ORIGIN);
  // The router matches the decoded path, so "/l%6Fgin" is the login screen too.
  let decoded: string;
  try {
    decoded = decodeURIComponent(parsed.pathname);
  } catch {
    return '/dashboard';
  }
  if (decoded.startsWith('//') || /[\\\u0000-\u001f\u007f\s]/.test(decoded)) return '/dashboard';
  const normal = new URL(decoded, ORIGIN);
  const path = normal.pathname.toLowerCase();
  if (
    parsed.origin !== ORIGIN ||
    normal.origin !== ORIGIN ||
    path === '/login' ||
    path.startsWith('/login/') ||
    path.startsWith('//')
  ) {
    return '/dashboard';
  }
  return parsed.pathname + parsed.search + parsed.hash;
}

export default function LoginPage() {
  const session = useSession();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [touched, setTouched] = useState({ username: false, password: false });
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  // Synchronous guard shared by sign-in and sign-out retry: state alone lags a same-tick double action.
  const busyRef = useRef(false);
  // `signingOut` lives in the session, so a remounted page still sees a pending retry.
  const busy = submitting || session.signingOut;

  useEffect(() => {
    document.title = 'Cappa Login';
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (busyRef.current || session.signingOut) return;
    if (!username || !password) {
      setTouched({ username: true, password: true });
      return;
    }
    busyRef.current = true;
    setSubmitting(true);
    setError(null);
    try {
      await session.login(username, password);
      void navigate(safeReturnUrl(params.get('returnUrl')));
    } catch (failure) {
      setError(apiErrorMessage(failure));
      setPassword('');
      setTouched((t) => ({ ...t, password: false }));
    } finally {
      busyRef.current = false;
      setSubmitting(false);
    }
  }

  async function retrySignOut(): Promise<void> {
    if (busyRef.current || session.signingOut) return;
    busyRef.current = true;
    try {
      await session.logout();
    } finally {
      busyRef.current = false;
    }
  }

  return (
    <main className={s['login']}>
      <div className={s['login__column']}>
        <div className={s['login__heading']}>
          <h1 className={s['login__brand']}>Cappa</h1>
          <p className={s['login__lead']}>Sign in to continue</p>
        </div>

        <div className={`panel ${s['login__panel']}`}>
          {session.logoutError !== null && (
            <div className={`notice ${s['login__error']}`} role="alert">
              <p>Sign out may not have completed: {session.logoutError}</p>
              <button
                type="button"
                className="btn btn--sm"
                disabled={busy}
                onClick={() => void retrySignOut()}
              >
                Retry sign out
              </button>
            </div>
          )}
          {error && (
            <div className={`notice ${s['login__error']}`} role="alert">
              {error}
            </div>
          )}

          <form className={s['login__form']} onSubmit={(e) => void submit(e)} noValidate>
            <div>
              <label htmlFor="username" className={s['login__label']}>
                Username
              </label>
              <input
                id="username"
                type="text"
                className={s['login__input']}
                autoComplete="username"
                required
                aria-invalid={touched.username && !username}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                onBlur={() => setTouched((t) => ({ ...t, username: true }))}
              />
            </div>
            <div>
              <label htmlFor="password" className={s['login__label']}>
                Password
              </label>
              <input
                id="password"
                type="password"
                className={s['login__input']}
                autoComplete="current-password"
                required
                aria-invalid={touched.password && !password}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onBlur={() => setTouched((t) => ({ ...t, password: true }))}
              />
            </div>
            <button
              type="submit"
              className={`btn btn--primary ${s['login__submit']}`}
              disabled={busy}
            >
              {submitting ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        </div>
      </div>
    </main>
  );
}
