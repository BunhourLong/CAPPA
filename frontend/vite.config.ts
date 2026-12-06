import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react()],
  // Relative asset URLs resolve against <base href>, which the stack NGINX rewrites to
  // /siem/. It only rewrites href="/", so absolute src="/assets/..." would break there.
  base: './',
  build: { outDir: 'dist' },
  server: {
    port: 4200,
    proxy: { '/api': { target: 'http://localhost:8000', changeOrigin: false } },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['src/test/setup.ts'],
  },
});
