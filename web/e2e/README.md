# E2E smoke tests (Playwright)

A thin browser layer over the full stack. These drive the **real** OIDC
login/consent flow and the admin SPA, so they catch browser-side wiring
regressions (auth redirects, React Query data flow, the grant→worker→UI
loop) that the Go integration tests and curl flow scripts can't.

Deliberately few — 4 journeys, not exhaustive coverage:

- admin logs in → reaches the admin nav
- non-admin hits `/admin` → sees the access-required gate
  (also the consent-loop regression's happy path: login must *complete*)
- inspector by-user shows a seeded grant
- grant → revoke round-trips through the outbox worker

## Not part of the default test loop

They are **not** run by `go test`, `npm run build`, or CI-by-default:
they need the whole stack up and are slower/heavier than unit tests. Run
them explicitly when touching auth or the admin UI.

## Prerequisites

1. **Stack running with seeded data + an active signing key:**
   ```
   make up
   make dev-all      # seeds users, FGA store, grants, and a signing key
   make dev-up        # backgrounds idp + worker + docs-api + Vite
   ```
2. **Browser installed** (one-time): `npx playwright install chromium`
   (run from `web/`).

## Run

```
cd web
npm run e2e          # headless
npm run e2e:ui       # interactive UI mode for debugging
```
Or from the repo root: `make e2e`.

## Notes

- Serial, single worker: the tests share one backend + dev DB and the
  grant/revoke test mutates FGA state, so parallel runs would race.
- Credentials + seeded resource IDs live in `helpers.ts` and track
  `make dev-all` / `make dev-grant`. If those seeds change, update
  `helpers.ts`.
- The login helper resumes the flow explicitly (re-hitting `/authorize`)
  because the login POST's redirect chain can momentarily race the
  session-cookie write — a browser-timing quirk, not a product bug.
