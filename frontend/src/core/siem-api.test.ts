import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  ApiError,
  apiErrorMessage,
  isAbortError,
  resetAuthRedirect,
  setAuthRedirects,
  siemApi,
} from './siem-api';

const fetchMock = vi.fn<typeof fetch>();

function respond(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), { status });
}

function lastCall(): { url: string; init: RequestInit } {
  const call = fetchMock.mock.calls.at(-1);
  if (!call) throw new Error('fetch was not called');
  return { url: String(call[0]), init: call[1] ?? {} };
}

describe('siemApi', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setAuthRedirects(null);
    document.querySelectorAll('base').forEach((base) => base.remove());
  });

  it('sends same-origin requests to base-relative URLs', async () => {
    const base = document.createElement('base');
    base.setAttribute('href', '/siem/');
    document.head.append(base);
    fetchMock.mockResolvedValue(respond(200, { username: 'ana', role: 'analyst' }));

    await expect(siemApi.me()).resolves.toEqual({ username: 'ana', role: 'analyst' });
    expect(lastCall().url).toBe('/siem/api/auth/me');
    expect(lastCall().init).toMatchObject({ method: 'GET', credentials: 'same-origin' });
  });

  it('builds every endpoint with the expected method, path and body', async () => {
    fetchMock.mockImplementation(async (url) =>
      String(url).endsWith('/auth/logout') ? respond(204) : respond(200, {}),
    );
    const calls: [() => Promise<unknown>, string, string, unknown][] = [
      [
        () => siemApi.login('ana', 'pw'),
        'POST',
        '/api/auth/login',
        { username: 'ana', password: 'pw' },
      ],
      [() => siemApi.logout(), 'POST', '/api/auth/logout', undefined],
      [() => siemApi.dashboard(), 'GET', '/api/ui/dashboard', undefined],
      [() => siemApi.mapPoints(), 'GET', '/api/ui/map-points', undefined],
      [() => siemApi.setAlertStatus(7, 'safe'), 'POST', '/api/alerts/7/status', { status: 'safe' }],
      [
        () => siemApi.blockIp('203.0.113.7', '/login'),
        'POST',
        '/api/blocked-ips',
        { ip: '203.0.113.7', endpoint: '/login', reason: 'Manual block requested by analyst' },
      ],
      [
        () => siemApi.blockIp('127.0.0.1', '/login', undefined, true),
        'POST',
        '/api/blocked-ips',
        {
          ip: '127.0.0.1',
          endpoint: '/login',
          reason: 'Manual block requested by analyst',
          override_protected: true,
        },
      ],
      [
        () => siemApi.releaseIp('2001:db8::1/64'),
        'DELETE',
        '/api/blocked-ips/2001%3Adb8%3A%3A1%2F64',
        undefined,
      ],
      [
        () => siemApi.ipControl('203.0.113.7', 'trust'),
        'POST',
        '/api/ip-controls',
        { ip: '203.0.113.7', action: 'trust' },
      ],
      [
        () => siemApi.ipControl('203.0.113.7', 'suppress_auto_block'),
        'POST',
        '/api/ip-controls',
        { ip: '203.0.113.7', action: 'suppress_auto_block', duration_seconds: 3600 },
      ],
      [() => siemApi.clearAlerts(), 'DELETE', '/api/alerts', undefined],
    ];
    for (const [call, method, url, body] of calls) {
      await call();
      const { init } = lastCall();
      expect([lastCall().url, init.method]).toEqual([url, method]);
      expect(init.body === undefined ? undefined : JSON.parse(String(init.body))).toEqual(body);
    }
  });

  it('encodes alert filters as query parameters', async () => {
    fetchMock.mockImplementation(async () =>
      respond(200, { alerts: [], alert_types: [], blocked_ip_count: 0 }),
    );
    await siemApi.alerts({ type: '', severity: '', status: '', ip: '', blockedOnly: false });
    expect(lastCall().url).toBe('/api/ui/alerts?limit=100');
    await siemApi.alerts({
      type: 'payload_sqli',
      severity: 'high',
      status: 'unresolved',
      ip: '203.0.113.7',
      blockedOnly: true,
    });
    expect(lastCall().url).toBe(
      '/api/ui/alerts?limit=100&type=payload_sqli&severity=high&status=unresolved&ip=203.0.113.7&blocked_only=true',
    );
  });

  it('turns failures into ApiError and readable messages', async () => {
    fetchMock.mockResolvedValueOnce(respond(429, { detail: 'Too many attempts' }));
    const failure = await siemApi.login('a', 'b').catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiError);
    expect(apiErrorMessage(failure)).toBe('Too many attempts');

    fetchMock.mockResolvedValueOnce(new Response('<html>Bad gateway</html>', { status: 502 }));
    expect(apiErrorMessage(await siemApi.dashboard().catch((e: unknown) => e))).toBe(
      'Request failed (HTTP 502).',
    );

    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    expect(apiErrorMessage(await siemApi.dashboard().catch((e: unknown) => e))).toBe(
      'Cannot reach the Cappa API.',
    );
    expect(apiErrorMessage(new Error('boom'))).toBe('Something went wrong. Please try again.');
  });

  it('rejects a success that is not JSON but resolves an empty logout', async () => {
    fetchMock.mockResolvedValueOnce(new Response('<html>Portal login</html>', { status: 200 }));
    const html = await siemApi.dashboard().catch((e: unknown) => e);
    expect(html).toBeInstanceOf(ApiError);
    expect(apiErrorMessage(html)).toBe('Invalid response from the Cappa API.');

    fetchMock.mockResolvedValueOnce(new Response('', { status: 200 }));
    await expect(siemApi.setAlertStatus(1, 'safe')).rejects.toBeInstanceOf(ApiError);

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(siemApi.logout()).resolves.toBeUndefined();
  });

  it.each([
    ['a proxy HTML page', '<html>Maintenance</html>'],
    ['a JSON body', '{}'],
  ])('rejects a logout answered by HTTP 200 with %s', async (_, body) => {
    fetchMock.mockResolvedValueOnce(new Response(body, { status: 200 }));
    const failure = await siemApi.logout().catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(ApiError);
    expect(apiErrorMessage(failure)).toBe('Invalid response from the Cappa API.');
  });

  it('forwards an abort signal on mutations', async () => {
    fetchMock.mockImplementation(async () => respond(200, {}));
    const { signal } = new AbortController();
    await siemApi.blockIp('203.0.113.7', '/login', signal);
    expect(lastCall().init.signal).toBe(signal);
    fetchMock.mockImplementation(async () => respond(204));
    await siemApi.logout(signal);
    expect(lastCall().init.signal).toBe(signal);
  });

  it('passes aborts through untouched', async () => {
    fetchMock.mockRejectedValueOnce(new DOMException('aborted', 'AbortError'));
    const failure = await siemApi.dashboard(new AbortController().signal).catch((e: unknown) => e);
    expect(isAbortError(failure)).toBe(true);
  });

  it('redirects once for concurrent 401s and not for auth endpoints', async () => {
    const onUnauthorized = vi.fn();
    const onForbidden = vi.fn();
    setAuthRedirects({ onUnauthorized, onForbidden });

    fetchMock.mockImplementation(async () => respond(401, { detail: 'Not signed in' }));
    await siemApi.me().catch(() => undefined);
    await siemApi.login('a', 'b').catch(() => undefined);
    expect(onUnauthorized).not.toHaveBeenCalled();

    await Promise.all([
      siemApi.dashboard().catch(() => undefined),
      siemApi.mapPoints().catch(() => undefined),
    ]);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    // A successful call (signing back in) re-arms the redirect.
    fetchMock.mockResolvedValueOnce(respond(200, { username: 'a', role: 'admin' }));
    await siemApi.login('a', 'b');
    await siemApi.dashboard().catch(() => undefined);
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
    expect(onForbidden).not.toHaveBeenCalled();
  });

  it('sends 403s to access denied with the role the server asked for', async () => {
    const onForbidden = vi.fn();
    setAuthRedirects({ onUnauthorized: vi.fn(), onForbidden });

    fetchMock.mockResolvedValueOnce(respond(403, { detail: 'Admin role required' }));
    await siemApi.clearAlerts().catch(() => undefined);
    expect(onForbidden).toHaveBeenLastCalledWith('admin');

    fetchMock.mockResolvedValueOnce(respond(200, {}));
    await siemApi.dashboard();
    fetchMock.mockResolvedValueOnce(respond(403, { detail: 'Analyst role required' }));
    await siemApi
      .alerts({ type: '', severity: '', status: '', ip: '', blockedOnly: false })
      .catch(() => undefined);
    expect(onForbidden).toHaveBeenLastCalledWith('analyst');
  });

  it('lets a 401 override an earlier 403 and re-arms on reset', async () => {
    const onUnauthorized = vi.fn();
    const onForbidden = vi.fn();
    setAuthRedirects({ onUnauthorized, onForbidden });

    fetchMock.mockResolvedValueOnce(respond(403, { detail: 'Admin role required' }));
    await siemApi.clearAlerts().catch(() => undefined);
    fetchMock.mockResolvedValueOnce(respond(403, { detail: 'Admin role required' }));
    await siemApi.clearAlerts().catch(() => undefined);
    expect(onForbidden).toHaveBeenCalledTimes(1);

    fetchMock.mockImplementation(async () => respond(401, { detail: 'Not signed in' }));
    await Promise.all([siemApi.dashboard(), siemApi.mapPoints()].map((p) => p.catch(() => null)));
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    resetAuthRedirect();
    await siemApi.dashboard().catch(() => undefined);
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
  });
});
