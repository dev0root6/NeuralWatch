import { test, expect } from "@playwright/test";
import { API, ISOLATED, openDashboard } from "./helpers";

// Arming panel / kill switch. Runtime state persists in the DB, so this is
// isolated-only, and it never accepts the "turn off dry run" confirm.
test.describe("arming panel", () => {
  test.skip(!ISOLATED, "flips runtime state; isolated mode only");

  test("arm to dry run, refuse live fire, then disarm", async ({ page, request }) => {
    await openDashboard(page);
    const headline = page.locator(".arming-headline");
    const panel = page.locator(".arming");
    await expect(headline).toContainText("Safe — autonomy off");

    await panel.getByRole("button", { name: /^Autonomy off$/ }).click();
    await expect(headline).toContainText("mode is manual");

    await panel.getByRole("button", { name: /^manual$/ }).click();
    await expect(headline).toContainText("Armed · dry run");
    await expect(panel).toHaveClass(/armed/);

    // Dismissing the confirm must leave dry run on.
    let dialogText = "";
    page.once("dialog", (d) => {
      dialogText = d.message();
      void d.dismiss();
    });
    await panel.getByRole("button", { name: "Dry run" }).click();
    expect(dialogText).toContain("Turn OFF dry run?");
    await expect(panel.getByRole("button", { name: "Dry run" })).toBeVisible();
    expect((await (await request.get(`${API}/api/control`)).json()).dry_run).toBe(true);

    await panel.getByRole("button", { name: "Disarm" }).click();
    await expect(headline).toContainText("Safe — autonomy off");
    const control = await (await request.get(`${API}/api/control`)).json();
    expect(control).toMatchObject({ autonomy_enabled: false, mode: "manual", dry_run: true });
  });
});
