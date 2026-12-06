# Cappa UI

React 19 + Vite front end for the Cappa SIEM, in strict TypeScript. See the "Frontend
Development" section of the root README for how it is built and served.

```
src/
├── core/        # siem-api (fetch client), session, base-path, models, format helpers
├── shared/      # AppHeader (top bar) and RouteGuards
└── pages/
    ├── LoginPage       # /login
    ├── DashboardPage   # /dashboard (+ dashboard/AttackMap, Leaflet)
    ├── AlertsPage      # /alerts   (analyst or admin)
    └── DeniedPage      # /denied   (role check failed)
```

Each screen has its own `.tsx` and `.module.css` file; tests sit next to the code as
`*.test.ts(x)`. Global tokens and shared primitives (buttons, panels, tables, tone colours)
are in `src/styles.css`.

```bash
npm ci
npm start          # dev server on :4200, proxies /api to localhost:8000
npm run typecheck  # tsc --noEmit
npm test           # Vitest + Testing Library
npm run build      # type-check, then dist/ with ./assets/* (copied into the api image)
```

The build emits relative asset URLs (`base: './'`), and `core/base-path.ts` reads
`<base href>` for the router basename and API URLs, so the same build works at `/` and
behind the stack proxy at `/siem/`, which rewrites `<base href>`.
