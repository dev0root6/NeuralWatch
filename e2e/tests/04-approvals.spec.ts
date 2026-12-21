import { test, expect } from "@playwright/test";
import { API, ISOLATED, POLL_WINDOW, openDashboard, seed, tileNumber } from "./helpers";

// Drives the human-in-the-loop gate through the UI, against rows seed.py put
// in the throwaway DB. The stack runs with dry run forced on and Wazuh pointed
// at a dead address, so "Approve · execute" can never fire a real block.
test.describe("approval gate", () => {
  test.skip(!ISOLATED, "mutates the queue; isolated mode only");

  test("Deny removes the card and logs a human refusal", async ({ page, request }) => {
    const { deny } = seed();
    await openDashboard(page);
    const pendingBefore = await tileNumber(page, "Awaiting human");

    const card = page.locator(".approval", { hasText: deny.desc });
    await expect(card).toBeVisible();
    await expect(card.locator(".badge.action")).toHaveText("block_ip");
    await expect(card.locator(".badge.target")).toHaveText("203.0.113.10");

    await card.getByRole("button", { name: "Deny" }).click();

    await expect(card).toHaveCount(0, { timeout: POLL_WINDOW });
    await expect.poll(() => tileNumber(page, "Awaiting human"), { timeout: POLL_WINDOW }).toBe(pendingBefore - 1);
    const ledgerRow = page.locator(".ledger-row", { hasText: `#${deny.id}` });
    await expect(ledgerRow).toContainText("denied by human review");
    await expect(ledgerRow.locator(".badge.actor")).toHaveText("human");

    const ev = (await (await request.get(`${API}/api/alerts?limit=100`)).json()).find(
      (e: { id: number }) => e.id === deny.id,
    );
    expect(ev.human_decision).toBe("denied");
  });

  // With the Wazuh inventory unknown (Wazuh is unreachable in the isolated
  // stack), block_ip must fail closed: the agent can't rule out that the
  // target is one of your own hosts. The UI has to say so, not pretend it ran.
  test("Approve of a block is refused by the rails and the UI says so", async ({ page, request }) => {
    const { approve } = seed();
    await openDashboard(page);
    await expect(page.locator(".arming-headline")).toContainText("Safe");

    const card = page.locator(".approval", { hasText: approve.desc });
    await card.getByRole("button", { name: "Approve · execute" }).click();

    await expect(page.locator(".notice")).toContainText(`Approved #${approve.id} but NOT executed`);
    await expect(card).toHaveCount(0, { timeout: POLL_WINDOW });
    const ledgerRow = page.locator(".ledger-row", { hasText: `#${approve.id}` });
    await expect(ledgerRow.locator(".badge.status-refused")).toBeVisible();
    await expect(ledgerRow.locator(".badge.actor")).toHaveText("human");
    await expect(ledgerRow).toContainText("203.0.113.20");

    // Nothing may land in the block ledger for a refused action.
    const blocks = await (await request.get(`${API}/api/blocks`)).json();
    expect(blocks.map((b: { ip: string }) => b.ip)).not.toContain("203.0.113.20");

    await page.locator(".notice").click();
    await expect(page.locator(".notice")).toHaveCount(0);
  });

  test("a decided event cannot be decided twice", async ({ request }) => {
    const { deny, approve } = seed();
    for (const id of [deny.id, approve.id]) {
      const res = await request.post(`${API}/api/approve/${id}`);
      expect(res.status(), `event ${id}`).toBe(409);
    }
  });

  test("Release clears a contained IP from the ledger", async ({ page, request }) => {
    const { block_ip } = seed();
    await openDashboard(page);
    const block = page.locator(".ledger-row", { hasText: block_ip }).filter({ has: page.getByRole("button", { name: "Release" }) });
    await expect(block).toBeVisible();
    await expect(block.locator(".badge.status-dry_run")).toBeVisible();
    await expect(page.locator(".tile", { hasText: "IPs contained" }).locator(".tile-value")).toHaveText("1");

    page.once("dialog", (d) => void d.accept()); // "Release <ip> from the block ledger?"
    await block.getByRole("button", { name: "Release" }).click();
    await expect(block).toHaveCount(0, { timeout: POLL_WINDOW });
    await expect(page.locator(".notice")).toContainText("expires via its own AR timeout");
    const blocks = await (await request.get(`${API}/api/blocks`)).json();
    expect(blocks).toEqual([]);
  });
});
