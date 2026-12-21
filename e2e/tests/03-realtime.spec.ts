import { test, expect } from "@playwright/test";
import { API, ISOLATED, POLL_WINDOW, RUN_ID, VERDICT_TIMEOUT, openDashboard, tileNumber } from "./helpers";

// Pushes a synthetic alert through the REAL pipeline (/api/test-alert) and
// watches the open dashboard pick it up live, with no reload: first the raw
// row, then the model's verdict when it lands. Isolated mode only, since it
// writes an event row.
test.describe("real-time triage", () => {
  test.skip(!ISOLATED, "writes events; isolated mode only");

  test("an injected alert appears in the feed, then gets a verdict", async ({ page, request }) => {
    test.setTimeout(VERDICT_TIMEOUT + 60_000);
    const desc = `E2E realtime probe ${RUN_ID}`;

    await openDashboard(page);
    const before = await tileNumber(page, "Ingested 24h");

    // /api/test-alert only returns once triage has finished (up to minutes on
    // CPU), so fire it without awaiting and assert on the UI meanwhile.
    const injected = request.post(`${API}/api/test-alert`, {
      data: {
        rule_id: `98${Date.now() % 10000}`, // unique, so suppression never kicks in
        rule_level: 6,
        description: desc,
        groups: ["e2e", "authentication_failed"],
        agent_name: "e2e-host",
        full_log: "sshd[1234]: Failed password for invalid user admin from 203.0.113.77 port 52211 ssh2",
      },
      timeout: VERDICT_TIMEOUT,
    });

    const row = page.locator(".feed-row", { hasText: desc });
    await expect(row, "row should show up within one poll cycle").toBeVisible({ timeout: POLL_WINDOW });
    await expect.poll(() => tileNumber(page, "Ingested 24h"), { timeout: POLL_WINDOW }).toBe(before + 1);

    // Verdict: a severity badge, or the explicit "failed" badge when the model
    // is unavailable (--no-model). Either way the row must leave the "—" state.
    const verdictBadge = row.locator(".badge.triage-failed, [class*='badge sev-']");
    await expect(verdictBadge).toBeVisible({ timeout: VERDICT_TIMEOUT });

    const res = await injected;
    expect(res.status()).toBe(200);
    const body = await res.json();
    expect(body.event.compact_input).toContain(desc);
    expect(["auto_execute", "pending_approval", "triage_failed", "suppressed", null]).toContain(
      body.event.gate_decision,
    );
    test.info().annotations.push({
      type: "verdict",
      description: `${body.event.severity ?? "-"} / ${body.event.action ?? "-"} / gate=${body.event.gate_decision}`,
    });
  });
});
