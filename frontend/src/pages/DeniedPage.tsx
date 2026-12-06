import { useEffect } from 'react';
import { Link, useSearchParams } from 'react-router';

import { cx } from '../core/format';
import { useSession } from '../core/session';
import { AppHeader } from '../shared/AppHeader';
import s from './DeniedPage.module.css';

export default function DeniedPage() {
  const { user } = useSession();
  // Minimum role the rejected screen or action needs.
  const required = useSearchParams()[0].get('required');

  useEffect(() => {
    document.title = 'Cappa — Access Denied';
  }, []);

  return (
    <>
      <AppHeader subtitle="Access control" minimal />

      <main className={cx('container', s['denied'])}>
        <section className={s['denied__card']}>
          <div className={s['denied__icon']} aria-hidden="true">
            <svg fill="none" viewBox="0 0 24 24" strokeWidth="1.5" stroke="currentColor">
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z"
              />
            </svg>
          </div>

          <h2 className={s['denied__title']}>Access Denied</h2>
          <p className={s['denied__text']}>
            Your account role <span className={s['denied__code']}>({user?.role})</span> does not
            have permission to access this resource.
          </p>
          {required && (
            <p className={s['denied__required']}>
              Required role:{' '}
              <span className={cx(s['denied__code'], s['denied__code--muted'])}>{required}</span> or
              above.
            </p>
          )}

          <Link to="/dashboard" className={cx('btn btn--primary', s['denied__back'])}>
            Return to Dashboard
          </Link>
        </section>
      </main>
    </>
  );
}
