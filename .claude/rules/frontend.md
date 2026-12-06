---
paths:
  - "frontend/src/**"
---

# Frontend rules (React 19 + Vite, strict TypeScript)
- Each screen is a `.tsx` component with its own `.module.css`; global tokens and primitives live in `src/styles.css`.
- `core/models.ts` mirrors `src/api/schemas.py`; change both together until T-020 generates the types.
- Alert fields hold attacker-controlled text. Render it as JSX text (auto-escaped). No `dangerouslySetInnerHTML`, `innerHTML` or string `bindPopup(...)`: Leaflet popups are DOM nodes built with `textContent`, as `pages/dashboard/AttackMap.tsx` does. Semgrep `no-raw-html-sink` enforces this.
- The app is served under `/siem/` in the deployment stack: keep Vite `base: './'`, and build API and link URLs with `apiUrl()` / the router basename from `core/base-path.ts`, never an absolute `/api/...` string.
- Vite does not type-check: `npm run typecheck` (`tsc --noEmit`) is part of the build.
- Run with `task brief -- frontend`, which prints one line on a pass.
