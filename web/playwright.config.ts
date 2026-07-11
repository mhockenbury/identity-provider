import { defineConfig, devices } from "@playwright/test";

// Smoke E2E suite — a thin browser layer over the full stack (idp +
// worker + docs-api + FGA + Vite). NOT part of `go test` / `npm run
// build`; run explicitly with `npm run e2e` (or `make e2e`) after the
// stack is up. See e2e/README.md.
//
// These tests drive the REAL OIDC login/consent flow and the SPA, so
// they need everything running (make dev-up) plus a seeded dev DB
// (make dev-all) with an active signing key. They're deliberately few:
// they catch browser-side wiring regressions (auth redirects, the SPA's
// data flow) that the Go integration tests and curl scripts can't.
export default defineConfig({
  testDir: "./e2e",
  // Serial: the tests share one backend + one dev DB; grant/revoke
  // mutate FGA state, so parallel runs would race each other.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:5173",
    trace: "retain-on-failure",
    // The dev stack uses http on localhost; the OIDC redirects bounce
    // between :5173 and :8080. Nothing here needs a real cert.
    ignoreHTTPSErrors: true,
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
