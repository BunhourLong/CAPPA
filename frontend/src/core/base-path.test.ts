import { afterEach, describe, expect, it } from 'vitest';

import { apiUrl, resolveBaseHref, resolveRouterBasename } from './base-path';

function setBase(href: string | null): void {
  document.querySelectorAll('base').forEach((base) => base.remove());
  if (href !== null) {
    const base = document.createElement('base');
    base.setAttribute('href', href);
    document.head.append(base);
  }
}

describe('base path', () => {
  afterEach(() => setBase(null));

  it('uses the site root when <base href="/">', () => {
    setBase('/');
    expect(resolveBaseHref()).toBe('/');
    expect(resolveRouterBasename()).toBe('/');
    expect(apiUrl('api/ui/dashboard')).toBe('/api/ui/dashboard');
  });

  it('follows the stack proxy mount when <base href="/siem/">', () => {
    setBase('/siem/');
    expect(resolveBaseHref()).toBe('/siem/');
    expect(resolveRouterBasename()).toBe('/siem');
    expect(apiUrl('api/ui/dashboard')).toBe('/siem/api/ui/dashboard');
    expect(apiUrl('alerts')).toBe('/siem/alerts');
  });

  it('normalizes a missing trailing slash and a leading slash on the path', () => {
    setBase('/siem');
    expect(resolveBaseHref()).toBe('/siem/');
    expect(resolveRouterBasename()).toBe('/siem');
    expect(apiUrl('/api/auth/me')).toBe('/siem/api/auth/me');
  });

  it('falls back to the root without a <base> element', () => {
    setBase(null);
    expect(resolveBaseHref()).toBe('/');
    expect(resolveRouterBasename()).toBe('/');
    expect(apiUrl('api/auth/me')).toBe('/api/auth/me');
  });
});
