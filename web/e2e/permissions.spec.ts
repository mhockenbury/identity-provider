import { test, expect } from "@playwright/test";
import {
  ADMIN,
  SEED,
  login,
  waitForWorker,
  expectPermissionRow,
} from "./helpers";

// These run serially (see playwright.config) — they share the dev DB and
// FGA store, and the grant/revoke test mutates state.
test.describe.configure({ mode: "serial" });

test.describe("permission inspector + editor", () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN, "/admin/permissions");
  });

  test("inspector by-user shows a seeded grant", async ({ page }) => {
    // alice (smoke-alice) owns a seeded doc — inspect her and expect it.
    await page.fill('input[list="admin-users"]', SEED.aliceUserID);
    await page.getByRole("button", { name: "Inspect" }).click();
    await expectPermissionRow(page, SEED.ownedDoc, "owner");
  });

  test("grant then revoke round-trips through the worker", async ({
    page,
  }) => {
    // Use a fresh principal so the test is idempotent across reruns.
    const principal = "user:eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";

    // Grant viewer on the seeded doc via the grant form.
    await page.fill('input[placeholder="user:… or group:…#member"]', principal);
    await page.fill('input[list="grant-relations"]', "viewer");
    await page.fill('input[placeholder="document:d1"]', SEED.ownedDoc);
    await page.getByRole("button", { name: "Grant" }).click();
    await waitForWorker(page);

    // Inspect that principal — the granted viewer row should now show,
    // labelled direct (explicit tuple).
    await page.fill('input[list="admin-users"]', principal);
    await page.getByRole("button", { name: "Inspect" }).click();
    await waitForWorker(page);
    const grantedRow = page
      .locator("tr", { hasText: SEED.ownedDoc })
      .filter({ hasText: "viewer" });
    await expect(grantedRow.first()).toBeVisible();
    await expect(grantedRow.first().getByText("direct")).toBeVisible();

    // Revoke it, wait for the worker, re-inspect — the row is gone.
    await grantedRow.first().getByRole("button", { name: "Revoke" }).click();
    await waitForWorker(page);
    await page.getByRole("button", { name: "Inspect" }).click();
    await waitForWorker(page);
    await expect(
      page.locator("tr", { hasText: SEED.ownedDoc }).filter({
        hasText: "viewer",
      }),
    ).toHaveCount(0);
  });
});
