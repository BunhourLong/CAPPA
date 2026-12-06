# 0003. Migrate the UI to React + Vite
Date: 2026-12-06 · Status: accepted · Supersedes: 0002
## Context
0002 kept the Angular 22 UI until a feature needed something Angular could not do. The owner has since decided to switch to React for familiarity with their other projects and easier code review. The UI is small (login, dashboard with map, alerts, denied) and talks to FastAPI only through the JSON API, so the port does not touch the backend.
## Decision
Replace `frontend/` with a React 19 + Vite + strict TypeScript SPA with React Router and plain Leaflet, and no other runtime dependency (no state, HTTP, CSS or map wrapper libraries). Keep behaviour, look, accessibility and security at parity: same routes and guards, same polling, CSS Modules carrying the same styles, JSX text rendering, and Leaflet popups built with `textContent`. Build to `frontend/dist` with relative asset URLs so the bundle still works behind the stack proxy at `/siem/`, which only rewrites `href="/"`.
## Alternatives considered
- Keep Angular (0002) — no migration cost, but stays at odds with the owner's other projects.
- React with a UI kit, state library or `react-leaflet` — less code to write, but more dependencies to audit and keep patched for a four-screen app.
## Consequences
- Vite does not type-check, so `tsc --noEmit` runs in `npm run build` and `task frontend`.
- React Router ignores `<base href>`, so `core/base-path.ts` derives the basename and API URLs from it.
- Semgrep `no-raw-html-sink` now also flags `dangerouslySetInnerHTML`.
- `_ANGULAR_BUNDLE` stays in the static-asset classifier: it protects downstream Angular sites, not this UI.
- To reverse: the JSON API is unchanged, so the Angular UI can be restored from git history (`git show <commit-before-T-055>:frontend/...`) and the dist path, Dockerfile copy and Taskfile `frontend` target reverted.
