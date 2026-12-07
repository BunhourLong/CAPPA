import { lazy, Suspense } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';

import s from './App.module.css';
import { resolveRouterBasename } from './core/base-path';
import { SessionProvider } from './core/session';
import { CommandPaletteProvider } from './shared/CommandPalette';
import { AnalystRoute, GuestRoute, ProtectedRoute } from './shared/RouteGuards';

// Lazy chunks keep Leaflet out of the login bundle.
const LoginPage = lazy(() => import('./pages/LoginPage'));
const DashboardPage = lazy(() => import('./pages/DashboardPage'));
const AlertsPage = lazy(() => import('./pages/AlertsPage'));
const DeniedPage = lazy(() => import('./pages/DeniedPage'));

/** Every path here must also be served the SPA shell by FastAPI (src/api/main.py). */
export function AppRoutes() {
  return (
    <SessionProvider>
      <CommandPaletteProvider>
        <div className={s['app']}>
          <Suspense fallback={null}>
            <Routes>
              <Route element={<GuestRoute />}>
                <Route path="login" element={<LoginPage />} />
              </Route>
              <Route element={<ProtectedRoute />}>
                <Route path="dashboard" element={<DashboardPage />} />
                <Route path="denied" element={<DeniedPage />} />
              </Route>
              <Route element={<AnalystRoute />}>
                <Route path="alerts" element={<AlertsPage />} />
              </Route>
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </Suspense>
        </div>
      </CommandPaletteProvider>
    </SessionProvider>
  );
}

export function App() {
  return (
    <BrowserRouter basename={resolveRouterBasename()}>
      <AppRoutes />
    </BrowserRouter>
  );
}
