import { test, expect } from "@playwright/test";
import { ADMIN, USER, login } from "./helpers";

test.describe("admin auth", () => {
  test("admin logs in and reaches the dashboard", async ({ page }) => {
    await login(page, ADMIN, "/admin");
    // The admin nav renders once authenticated + admin-scoped.
    await expect(
      page.getByRole("link", { name: "Permissions" }),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Dashboard" })).toBeVisible();
  });

  test("non-admin is shown the access-required gate", async ({ page }) => {
    // smoke-alice authenticates fine but lacks the admin scope, so the
    // SPA renders the friendly gate instead of the admin tools. This is
    // also the consent-loop regression's happy path: login must COMPLETE
    // (no infinite consent bounce) for the gate to ever render.
    await login(page, USER, "/admin");
    await expect(page.getByText("Admin access required")).toBeVisible();
    // The permission tools must NOT be present.
    await expect(
      page.getByRole("link", { name: "Permissions" }),
    ).toHaveCount(0);
  });
});
