import { test, expect } from "@playwright/test";
import { API, POLL_WINDOW, openDashboard, tileNumber, trackErrors } from "./helpers";

test.describe("dashboard render", () => {
  test("loads, links to the agent and throws no errors @readonly", async ({ page }) => {
    const errors = trackErrors(page);
    await openDashboard(page);
    await expect(page.locator(".reactor")).not.toHaveClass(/offline/);
    // Stay through two poll cycles so errors from re-renders are caught too.
    await page.waitForTimeout(9_000);
    expect(errors).toEqual([]);
  });

  test("Wazuh pill and banner match /api/health @readonly", async ({ page, request }) => {
    const health = await (await request.get(`${API}/api/health`)).json();
    await openDashboard(page);
    const pill = page.locator(".header-readout .pill").first();
    if (health.wazuh_connected) {
      await expect(pill).toHaveText("Wazuh linked");
      await expect(page.locator(".banner")).toHaveCount(0);
    } else {
      await expect(pill).toHaveText("Wazuh unreachable");
      await expect(page.locator(".banner")).toContainText("Wazuh unreachable");
    }
  });

  test("tiles show the same numbers as /api/stats @readonly", async ({ page, request }) => {
    await openDashboard(page);
    // Live data can move between the two reads, so retry until they agree.
    await expect(async () => {
      const stats = await (await request.get(`${API}/api/stats`)).json();
      expect(await tileNumber(page, "Ingested 24h")).toBe(stats.alerts_today);
      expect(await tileNumber(page, "Awaiting human")).toBe(stats.pending_approval);
      expect(await tileNumber(page, "Agent actions")).toBe(stats.ai_actions_today);
    }).toPass({ timeout: POLL_WINDOW * 2 });
  });

  test("pending queue shows at most 8 cards and a backlog note @readonly", async ({ page, request }) => {
    const pending = await (await request.get(`${API}/api/pending`)).json();
    await openDashboard(page);
    const cards = page.locator(".approval");
    await expect(cards).toHaveCount(Math.min(pending.length, 8), { timeout: POLL_WINDOW });
    if (pending.length > 8) {
      await expect(page.getByText(`showing 8 oldest of ${pending.length}`)).toBeVisible();
    } else if (pending.length === 0) {
      await expect(page.getByText("Queue clear")).toBeVisible();
    }
  });

  test("docs page is served @readonly", async ({ page }) => {
    const res = await page.goto("/docs.html");
    expect(res?.status()).toBe(200);
  });

  test("footer flips to LINK DOWN when the agent stops answering @readonly", async ({ page }) => {
    await openDashboard(page);
    // Simulate an outage in the browser only; the agent itself is untouched.
    await page.route("**/api/**", (r) => r.abort());
    await expect(page.locator(".foot")).toContainText("LINK DOWN", { timeout: POLL_WINDOW });
    await expect(page.locator(".reactor")).toHaveClass(/offline/);
    await page.unroute("**/api/**");
    await expect(page.locator(".foot")).toContainText("LINK OK", { timeout: POLL_WINDOW });
  });
});
