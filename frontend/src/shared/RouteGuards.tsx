import { useEffect, useState } from 'react';
import { Navigate, Outlet, useLocation, type Location } from 'react-router';

import type { CurrentUser } from '../core/models';
import { useSession } from '../core/session';

/** Redirect target for this user, or null to let them in. */
type Decide = (user: CurrentUser | null, location: Location) => string | null;

function loginRedirect(location: Location): string {
  return `/login?${new URLSearchParams({ returnUrl: location.pathname + location.search })}`;
}

/**
 * Decides once, when the route is entered, like a navigation guard: signing in on
 * /login or out elsewhere must not re-trigger the redirect mid-screen.
 */
function Guard({ decide }: { decide: Decide }) {
  const { user, load } = useSession();
  const location = useLocation();
  // undefined while the first /api/auth/me check is in flight.
  const [checked, setChecked] = useState<CurrentUser | null | undefined>(user ?? undefined);

  useEffect(() => {
    let live = true;
    load()
      // API unreachable: treat as signed out so the login screen can report it.
      .catch(() => null)
      .then((me) => {
        if (live) setChecked(me);
      });
    return () => {
      live = false;
    };
  }, [load]);

  if (checked === undefined) {
    return (
      <p className="visually-hidden" role="status">
        Checking session…
      </p>
    );
  }
  const target = decide(checked, location);
  return target ? <Navigate to={target} replace /> : <Outlet />;
}

const signedIn: Decide = (user, location) => (user ? null : loginRedirect(location));

const analyst: Decide = (user, location) => {
  if (!user) return loginRedirect(location);
  return user.role === 'analyst' || user.role === 'admin' ? null : '/denied?required=analyst';
};

const guest: Decide = (user) => (user ? '/dashboard' : null);

/** Any signed-in user. */
export const ProtectedRoute = () => <Guard decide={signedIn} />;
/** Analyst or admin; read-only users land on the access-denied screen. */
export const AnalystRoute = () => <Guard decide={analyst} />;
/** The login screen is only for signed-out visitors. */
export const GuestRoute = () => <Guard decide={guest} />;
