import { describe, expect, it } from 'vitest';

import config from '../../vite.config';

describe('vite config', () => {
  it('emits relative asset URLs so the build also works behind /siem/', () => {
    // The stack NGINX rewrites href="/" but not src="/", so absolute URLs would break.
    expect(config.base).toBe('./');
    expect(config.build?.outDir).toBe('dist');
  });

  it('serves on :4200 and proxies the API without rewriting the origin', () => {
    expect(config.server?.port).toBe(4200);
    expect(config.server?.proxy).toEqual({
      '/api': { target: 'http://localhost:8000', changeOrigin: false },
    });
  });
});
