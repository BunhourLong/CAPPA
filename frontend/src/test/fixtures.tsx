import { act, render } from '@testing-library/react';
import { StrictMode } from 'react';
import {
  MemoryRouter,
  Route,
  Routes,
  useLocation,
  useNavigate,
  type NavigateFunction,
} from 'react-router';
import { vi } from 'vitest';

import { AppRoutes } from '../App';
import type { Alert, AlertsView, CurrentUser, DashboardView, Role } from '../core/models';
import { ApiError, siemApi } from '../core/siem-api';

export const user = (role: Role = 'analyst'): CurrentUser => ({ username: `${role}-user`, role });

export function alert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 1,
    event_id: 10,
    ip: '203.0.113.7',
    ip_scope: 'public',
    endpoint: '/login',
    type: 'brute_force',
    severity: 'high',
    status: 'unresolved',
    message: 'Many failed logins',
    confidence: 85,
    metadata: {},
    created_at: '2026-03-04T05:06:07Z',
    updated_at: null,
    country: 'France',
    country_code: 'FR',
    city: 'Paris',
    subdivision: null,
    accuracy_radius_km: 20,
    reputation_status: 'suspicious',
    current_state: 'suspicious',
    current_score: 4.5,
    lifetime_score: 9,
    alert_count: 3,
    malicious_count: 0,
    block_count: 1,
    offense_streak: 2,
    whitelist: false,
    analyst_override: null,
    manual_blocked: false,
    blocked_reason: null,
    threshold_reached: false,
    total_alert_count: 3,
    safe_alert_count: 0,
    unresolved_alert_count: 3,
    malicious_alert_count: 0,
    alert_hold_active: false,
    reputation_reasons: [],
    block_countdown_seconds: null,
    cooldown_countdown_seconds: null,
    ...overrides,
  };
}

export function alertsView(alerts: Alert[] = [alert()], overrides: Partial<AlertsView> = {}) {
  return {
    alerts,
    alert_types: ['brute_force', 'payload_sqli'],
    blocked_ip_count: 2,
    enforcement_mode: 'enforce' as const,
    ...overrides,
  };
}

export function dashboardView(overrides: Partial<DashboardView> = {}): DashboardView {
  return {
    analytics: {
      alert_type_counts: [],
      severity_counts: [],
      top_ips: [],
      alerts_per_hour: [],
      hours_window: 24,
    },
    alert_summary: { loaded: 0, unresolved: 0, safe: 0, malicious: 0 },
    state_counts: {},
    blocked_ips: [],
    top_offenders: [],
    recent_transitions: [],
    enforcement_mode: 'enforce',
    ...overrides,
  };
}

export const unauthorized = () => new ApiError(401, 'Not signed in');

/** Signed-in (or signed-out with null) session for the guards. */
export function signIn(me: CurrentUser | null) {
  return vi
    .spyOn(siemApi, 'me')
    .mockImplementation(() => (me ? Promise.resolve(me) : Promise.reject(unauthorized())));
}

/** Navigates the app rendered by `renderApp`, like the back/forward buttons or a link would. */
export let navigate: NavigateFunction;

/** Shows the current router location so tests can assert redirects. */
function Where() {
  const location = useLocation();
  navigate = useNavigate();
  return <output data-testid="location">{location.pathname + location.search}</output>;
}

/** The real route table and guards, starting at `path`, under StrictMode like main.tsx. */
export function renderApp(path: string) {
  return render(
    <StrictMode>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
        <Routes>
          <Route path="*" element={<Where />} />
        </Routes>
      </MemoryRouter>
    </StrictMode>,
  );
}

/** With fake timers: let lazy routes, the session check and fetches settle. */
export async function flush(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await act(() => vi.advanceTimersByTimeAsync(0));
}

export const tick = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));
