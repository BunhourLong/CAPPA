import { NavLink } from 'react-router';

import { cx } from '../core/format';
import { useSession } from '../core/session';
import s from './AppHeader.module.css';

const navClass = ({ isActive }: { isActive: boolean }) => cx('btn', isActive && s['is-active']);

export function AppHeader({
  subtitle,
  minimal = false,
}: {
  subtitle: string;
  /** Dashboard link and sign-out only (used by the access-denied screen). */
  minimal?: boolean;
}) {
  const session = useSession();
  const signOutButton = (
    <button
      type="button"
      className={cx('btn', s['header__signout'])}
      disabled={session.signingOut}
      onClick={() => void session.logout()}
    >
      Sign out
    </button>
  );

  return (
    <header className={s['header']}>
      <div className={cx('container', s['header__inner'])}>
        <div>
          <h1 className={s['header__brand']}>Cappa</h1>
          <p className={s['header__subtitle']}>{subtitle}</p>
        </div>

        <nav className={s['header__nav']} aria-label="Main">
          <NavLink to="/dashboard" className={navClass}>
            Dashboard
          </NavLink>

          {minimal ? (
            signOutButton
          ) : (
            <>
              <NavLink to="/alerts" className={navClass}>
                Alerts
              </NavLink>

              <div className={s['header__user']}>
                {session.user && (
                  <>
                    <span className={cx('mono', s['header__username'])}>
                      {session.user.username}
                    </span>
                    <span className={cx(s['role-badge'], s[`role-badge--${session.user.role}`])}>
                      {session.user.role}
                    </span>
                  </>
                )}
                {signOutButton}
              </div>
            </>
          )}
        </nav>
      </div>
    </header>
  );
}
