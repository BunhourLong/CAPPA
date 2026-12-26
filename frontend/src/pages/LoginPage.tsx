import { useEffect, useRef, useState, type FormEvent } from 'react';
import { flushSync } from 'react-dom';
import { useNavigate, useSearchParams } from 'react-router';

import { useSession } from '../core/session';
import { apiErrorMessage } from '../core/siem-api';
import { CappaLogo } from '../shared/CappaLogo';
import { Icon } from '../shared/Icons';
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
  // Bumped per empty submit to re-insert the alerts: an unchanged alert is not read again.
  const [emptySubmits, setEmptySubmits] = useState(0);
  // Only when focus cannot move: a focus move reads the message as the field's description.
  const [announce, setAnnounce] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  // Synchronous guard shared by sign-in and sign-out retry: state alone lags a same-tick double action.
  const busyRef = useRef(false);
  // `signingOut` lives in the session, so a remounted page still sees a pending retry.
  const busy = submitting || session.signingOut;
  const usernameMissing = emptySubmits > 0 && !username;
  const passwordMissing = emptySubmits > 0 && !password;

  useEffect(() => {
    document.title = 'Cappa Login';
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    if (busyRef.current || session.signingOut) return;
    setShowPassword(false);
    if (!username || !password) {
      const first = form.querySelector<HTMLElement>(username ? '#password' : '#username')!;
      const focused = first === document.activeElement;
      // Render the error links first so focusing the field announces its message.
      flushSync(() => {
        setEmptySubmits((n) => n + 1);
        setAnnounce(focused);
      });
      first.focus();
      return;
    }
    setEmptySubmits(0);
    busyRef.current = true;
    setSubmitting(true);
    setError(null);
    try {
      await session.login(username, password);
      void navigate(safeReturnUrl(params.get('returnUrl')));
    } catch (failure) {
      // Chrome drops focus to <body> when it disables the button. Move it before the alert renders.
      if (!form.contains(document.activeElement)) {
        form.querySelector<HTMLElement>('#password')?.focus();
      }
      setError(apiErrorMessage(failure));
      setPassword('');
    } finally {
      busyRef.current = false;
      setSubmitting(false);
    }
  }

  async function retrySignOut(): Promise<void> {
    if (busyRef.current || session.signingOut) return;
    busyRef.current = true;
    setShowPassword(false);
    try {
      await session.logout();
    } finally {
      busyRef.current = false;
    }
  }

  return (
    <main className={s['login']}>
      <div className={s['login__grid']}>
        <section className={s['login__identity']}>
          <div className={s['login__brand']}>
            <CappaLogo />
            <h1>Cappa</h1>
          </div>
          <p className={s['login__lead']}>
            Edge security in front of your site and API. Cappa reads NGINX traffic, scores each
            source IP, and blocks the malicious ones.
          </p>
          <ul className={s['login__guarantees']}>
            <li>
              <Icon name="check" />
              Every block keeps its reason and evidence
            </li>
            <li>
              <Icon name="check" />
              Every analyst action is audited
            </li>
          </ul>
        </section>

        <section className={s['login__signin']} aria-labelledby="signin-heading">
          <h2 id="signin-heading" className={s['login__title']}>
            Sign in
          </h2>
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
                spellCheck={false}
                required
                aria-invalid={usernameMissing}
                aria-describedby={usernameMissing ? 'username-required' : undefined}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  setAnnounce(false);
                }}
              />
              {usernameMissing && (
                <p
                  key={emptySubmits}
                  id="username-required"
                  className={s['login__required']}
                  role={announce ? 'alert' : undefined}
                >
                  Enter your username.
                </p>
              )}
            </div>
            <div>
              <label htmlFor="password" className={s['login__label']}>
                Password
              </label>
              <div className={s['login__secret']}>
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  className={s['login__input']}
                  autoComplete="current-password"
                  // Shown text must never reach a spellchecker or autocorrect service.
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  required
                  aria-invalid={passwordMissing}
                  aria-describedby={passwordMissing ? 'password-required' : undefined}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setAnnounce(false);
                  }}
                />
                {/* Constant label with aria-pressed: a flipping label would read "Hide password, pressed". */}
                <button
                  type="button"
                  className={s['login__reveal']}
                  aria-label="Show password"
                  aria-pressed={showPassword}
                  disabled={busy}
                  onClick={() => setShowPassword((shown) => !shown)}
                >
                  <Icon name="eye" />
                </button>
              </div>
              {passwordMissing && (
                <p
                  key={emptySubmits}
                  id="password-required"
                  className={s['login__required']}
                  role={announce ? 'alert' : undefined}
                >
                  Enter your password.
                </p>
              )}
            </div>
            <button
              type="submit"
              className={`btn btn--primary ${s['login__submit']}`}
              disabled={busy}
            >
              {submitting ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
          <p className={s['login__footnote']}>
            Accounts are created by a Cappa admin. There is no self sign-up.
          </p>
        </section>
      </div>
    </main>
  );
}
