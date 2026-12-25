import { useEffect } from 'react';
import { Link, useSearchParams } from 'react-router';

import { cx } from '../core/format';
import { useSession } from '../core/session';
import { AppHeader } from '../shared/AppHeader';
import { Icon } from '../shared/Icons';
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
          <div className={s['denied__icon']}>
            <Icon name="lock" />
          </div>

          <h2 className={s['denied__title']}>Access Denied</h2>
          <p className={s['denied__text']}>
            Your account role <span className={s['denied__code']}>({user?.role})</span> does not
            have permission to access this resource.
          </p>
          {(required === 'analyst' || required === 'admin') && (
            <p className={s['denied__required']}>
              Required role: <span className={s['denied__code']}>{required}</span> or above.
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
