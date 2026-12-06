// The same build runs at / and behind the stack proxy at /siem/, which rewrites
// <base href>. Router paths and API URLs both follow that base.

/** The <base href> path with one trailing slash: "/" or "/siem/". */
export function resolveBaseHref(): string {
  const href = document.querySelector('base')?.getAttribute('href') || '/';
  return href.endsWith('/') ? href : `${href}/`;
}

/** React Router basename: "/" at the root, "/siem" behind the proxy. */
export function resolveRouterBasename(): string {
  return resolveBaseHref().slice(0, -1) || '/';
}

/** "api/ui/dashboard" -> "/siem/api/ui/dashboard" behind the proxy. */
export function apiUrl(path: string): string {
  return resolveBaseHref() + path.replace(/^\/+/, '');
}
