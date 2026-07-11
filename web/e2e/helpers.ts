import { type Page, expect } from "@playwright/test";

// Seeded dev credentials (make dev-all). admin-alice is is_admin;
// smoke-alice is not.
export const ADMIN = {
  email: "admin-alice@example.com",
  password: "correct-horse-battery-staple",
};
export const USER = {
  email: "smoke-alice@example.com",
  password: "correct-horse-battery-staple",
};

// Seeded resource IDs from `make dev-grant` (alice = smoke-alice,
// user:aaaa…). These are stable across a fresh dev-all.
export const SEED = {
  aliceUserID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  engineeringFolder: "folder:11111111-1111-1111-1111-000000000001",
  ownedDoc: "document:22222222-2222-2222-2222-000000000005",
};

// login drives the real OIDC login (+ consent on first grant) starting
// from a protected URL. The IdP redirects anonymous requests to /login;
// we fill the form, approve consent if shown, and land back in the SPA.
//
// Consent only appears the first time a (user, client) pair grants — on
// reruns against the same dev DB the row already exists, so we handle
// consent conditionally rather than asserting it always shows.
export async function login(
  page: Page,
  creds: { email: string; password: string },
  startPath: string,
) {
  await page.goto(startPath);

  // Redirected to the IdP's login form (on :8080). Capture the return_to
  // (the original /authorize URL) so we can resume the flow deterministically.
  await page.waitForURL(/\/login/, { timeout: 15_000 });
  const returnTo = new URL(page.url()).searchParams.get("return_to");
  if (!returnTo) throw new Error("no return_to on /login: " + page.url());

  await page.fill('input[name="email"]', creds.email);
  await page.fill('input[name="password"]', creds.password);
  await page.click('button[type="submit"]');

  // The login POST sets the session cookie and 302s onward. Depending on
  // redirect-chain timing the browser can momentarily bounce back to
  // /login (the /authorize hop raced the cookie write). Rather than
  // depend on that timing, resume the flow explicitly by re-hitting the
  // /authorize URL — the session is now established, so it proceeds to
  // consent or straight to the SPA.
  await page.waitForLoadState("networkidle");
  if (/\/login/.test(page.url())) {
    await page.goto("http://localhost:8080" + returnTo);
    await page.waitForLoadState("networkidle");
  }

  // Consent screen may appear (first grant only). If it does, approve
  // and wait for the redirect back to the SPA to settle.
  if (/\/consent/.test(page.url())) {
    await page.click('button[name="decision"][value="approve"]');
    await page.waitForLoadState("networkidle");
  }

  // The SPA's OIDC callback finishes the code exchange and routes to a
  // default landing page (not necessarily startPath). Wait for the app
  // shell to settle, then navigate explicitly to the page under test —
  // the session is live now, so this is a plain client-side route.
  await page.waitForURL(/localhost:5173/, { timeout: 15_000 });
  await page.waitForLoadState("networkidle");
  await page.goto(startPath);
  await page.waitForLoadState("networkidle");
}

// waitForWorker gives the outbox worker a beat to apply an async
// grant/revoke before we re-read the inspector. The UI itself waits
// ~800ms; we wait a touch longer to stay ahead of flakiness.
export async function waitForWorker(page: Page) {
  await page.waitForTimeout(1500);
}

// expectPermissionRow asserts a row for the given resource + relation is
// visible in the inspector results table.
export async function expectPermissionRow(
  page: Page,
  resource: string,
  relation: string,
) {
  const row = page.locator("tr", { hasText: resource }).filter({
    hasText: relation,
  });
  await expect(row.first()).toBeVisible();
}
