import { apiUrl } from './base-path';
import type {
  Alert,
  AlertFilters,
  AlertStatus,
  AlertsView,
  BlockedIp,
  CurrentUser,
  DashboardView,
  IpControlAction,
  MapPoint,
} from './models';

const ALERT_LIMIT = 100;
const SUPPRESS_SECONDS = 3600;

/** A failed API call; status 0 means the API could not be reached. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: unknown,
  ) {
    super(`API request failed (HTTP ${status})`);
    this.name = 'ApiError';
  }
}

export interface AuthRedirects {
  /** The session expired (401). */
  onUnauthorized: () => void;
  /** The role is too low (403); `required` is the role the server asked for. */
  onForbidden: (required: 'admin' | 'analyst') => void;
}

let redirects: AuthRedirects | null = null;
// Concurrent pollers can all fail at once; only the first failure of each kind redirects,
// and an expired session (401) still wins over an earlier role rejection (403).
let redirecting: null | 'forbidden' | 'unauthorized' = null;

/** Registered by the app shell, which owns navigation. */
export function setAuthRedirects(handlers: AuthRedirects | null): void {
  redirects = handlers;
  redirecting = null;
}

/** Re-arms the redirects, e.g. once the user navigates on after one fired. */
export function resetAuthRedirect(): void {
  redirecting = null;
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError';
}

async function request<T>(
  path: string,
  init: {
    method?: string;
    body?: unknown;
    signal?: AbortSignal;
    expectNoContent?: boolean;
  } = {},
): Promise<T> {
  const hasBody = init.body !== undefined;
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method: init.method ?? 'GET',
      credentials: 'same-origin',
      headers: hasBody
        ? { Accept: 'application/json', 'Content-Type': 'application/json' }
        : { Accept: 'application/json' },
      body: hasBody ? JSON.stringify(init.body) : undefined,
      signal: init.signal,
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(0, null);
  }

  // A proxy page answering 200 is not the API's 204, so it must not count as success.
  if (init.expectNoContent && response.ok) {
    if (response.status !== 204) {
      throw new ApiError(response.status, 'Invalid response from the Cappa API.');
    }
    redirecting = null;
    return undefined as T;
  }

  const text = await response.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    // Empty or not JSON. A proxy error page keeps its status; a "success" must be real JSON.
    if (response.ok) {
      throw new ApiError(response.status, 'Invalid response from the Cappa API.');
    }
  }

  if (!response.ok) {
    const detail =
      body !== null && typeof body === 'object' ? (body as { detail?: unknown }).detail : null;
    // Auth calls report their own errors (wrong password, signed out).
    if (!path.startsWith('api/auth/') && redirects) {
      if (response.status === 401 && redirecting !== 'unauthorized') {
        redirecting = 'unauthorized';
        redirects.onUnauthorized();
      } else if (response.status === 403 && redirecting === null) {
        redirecting = 'forbidden';
        redirects.onForbidden(
          String(detail ?? '')
            .toLowerCase()
            .startsWith('admin')
            ? 'admin'
            : 'analyst',
        );
      }
    }
    throw new ApiError(response.status, detail);
  }
  redirecting = null;
  return body as T;
}

// Paths are relative to <base href> (see base-path.ts), so the build works at / and /siem/.
export const siemApi = {
  me: (signal?: AbortSignal) => request<CurrentUser>('api/auth/me', { signal }),

  login: (username: string, password: string, signal?: AbortSignal) =>
    request<CurrentUser>('api/auth/login', {
      method: 'POST',
      body: { username, password },
      signal,
    }),

  // The API answers 204 No Content; anything else that looks like success is not.
  logout: (signal?: AbortSignal) =>
    request<void>('api/auth/logout', { method: 'POST', signal, expectNoContent: true }),

  dashboard: (signal?: AbortSignal) => request<DashboardView>('api/ui/dashboard', { signal }),

  mapPoints: (signal?: AbortSignal) => request<MapPoint[]>('api/ui/map-points', { signal }),

  alerts: (filters: AlertFilters, signal?: AbortSignal) => {
    const params = new URLSearchParams({ limit: String(ALERT_LIMIT) });
    if (filters.type) params.set('type', filters.type);
    if (filters.severity) params.set('severity', filters.severity);
    if (filters.status) params.set('status', filters.status);
    if (filters.ip) params.set('ip', filters.ip);
    if (filters.blockedOnly) params.set('blocked_only', 'true');
    return request<AlertsView>(`api/ui/alerts?${params}`, { signal });
  },

  setAlertStatus: (alertId: number, status: AlertStatus, signal?: AbortSignal) =>
    request<Alert>(`api/alerts/${alertId}/status`, { method: 'POST', body: { status }, signal }),

  blockIp: (ip: string, endpoint: string, signal?: AbortSignal, overrideProtected = false) =>
    request<BlockedIp>('api/blocked-ips', {
      method: 'POST',
      body: {
        ip,
        endpoint,
        reason: 'Manual block requested by analyst',
        override_protected: overrideProtected || undefined,
      },
      signal,
    }),

  releaseIp: (ip: string, signal?: AbortSignal) =>
    request<BlockedIp>(`api/blocked-ips/${encodeURIComponent(ip)}`, { method: 'DELETE', signal }),

  ipControl: (ip: string, action: IpControlAction, signal?: AbortSignal) =>
    request<BlockedIp>('api/ip-controls', {
      method: 'POST',
      body: {
        ip,
        action,
        duration_seconds: action === 'suppress_auto_block' ? SUPPRESS_SECONDS : undefined,
      },
      signal,
    }),

  clearAlerts: (signal?: AbortSignal) =>
    request<{ deleted: number }>('api/alerts', { method: 'DELETE', signal }),
};

/** Human-readable message for a failed API call. */
export function apiErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return 'Something went wrong. Please try again.';
  }
  if (error.status === 0) {
    return 'Cannot reach the Cappa API.';
  }
  if (typeof error.detail === 'string' && error.detail) {
    return error.detail;
  }
  return `Request failed (HTTP ${error.status}).`;
}
