# CrossX Frontend

React 19 + TypeScript + Vite console for the CrossX AI Security Platform.

## Folder Structure

```text
frontend/
├── public/                 # Static assets served at / (fonts, icons, illos, spark-badge.html)
├── src/
│   ├── components/
│   │   ├── auth/           # LoginScreen
│   │   ├── landing/        # LandingPage
│   │   ├── layout/         # Sidebar, TopNavbar
│   │   ├── tabs/           # 18 SOC console tab views
│   │   └── ui/             # Reusable UI primitives (Modal, Badge, ErrorBoundary, etc.)
│   ├── config/
│   │   └── env.ts          # Centralized VITE_* environment config & constants
│   ├── context/            # State management (AuthContext, RouterContext, SecurityPlatformContext, ToastContext)
│   ├── hooks/              # Data-fetching & domain logic hooks (useAgents, useMonitoring, useOverview, useTools)
│   ├── services/           # Unified API client (api.client.ts) and domain services (agent, tool)
│   ├── shaders/            # Registered SparkBadge shader assets (do not modify hashed sources)
│   ├── types/              # Shared TypeScript domain interfaces
│   └── utils/              # Formatters & canonical tokenStorage helper
├── tests/                  # Routing, SparkBadge hash integrity, and UI consistency tests
├── nginx.conf              # Container reverse-proxy & security header config (used by Dockerfile.frontend)
└── vite.config.ts
```

## Architecture & Conventions

- **Environment Config**: All runtime URLs, polling intervals, request timeouts, and storage keys live in `src/config/env.ts`. See `.env.example` for supported `VITE_*` variables.
- **API Layer**: All HTTP requests go through `src/services/api.client.ts`, which provides `AbortController` timeouts, unified `ApiError` parsing, bearer token injection via `tokenStorage`, and safe network/timeout error handling.
- **State Management**:
  - `AuthContext` — session state, token persistence via `tokenStorage`, and fail-closed login verification (never fabricates privileged roles if `/auth/me` fails).
  - `RouterContext` — client-side route synchronization with `routes.ts`.
  - `SecurityPlatformContext` — active tab, global refresh trigger, polling interval (`ENV.POLL_INTERVAL_MS`), health status/errors, sidebar/search modal state, and keyboard shortcuts.
  - `ToastContext` — transient notification queue.
- **Assets**: `public/illos/` is the single canonical location for SVG illustrations (duplicate `frontend/illos/` removed).

## Scripts

```bash
npm run dev      # Start Vite dev server (proxies /api to backend :8080)
npm run test     # Run router, SparkBadge SHA-256, and UI consistency tests
npm run build    # Type-check with tsc -b and build production bundle to dist/
```
