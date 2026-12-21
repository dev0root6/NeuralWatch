import { test, expect } from "@playwright/test";
import { API, BASE } from "./helpers";

const GET_ROUTES = [
  "/api/health",
  "/api/alerts?limit=5",
  "/api/pending",
  "/api/stats",
  "/api/top-noisy",
  "/api/wazuh-agents",
  "/api/host-status-events",
  "/api/actions?limit=5",
  "/api/blocks",
  "/api/control",
  "/api/export-feedback",
];

test.describe("agent API", () => {
  for (const route of GET_ROUTES) {
    test(`GET ${route} answers 200 @readonly`, async ({ request }) => {
      const res = await request.get(API + route);
      expect(res.status(), await res.text()).toBe(200);
    });
  }

  test("health and stats carry the fields the dashboard reads @readonly", async ({ request }) => {
    const health = await (await request.get(`${API}/api/health`)).json();
    expect(health.status).toBe("ok");
    expect(typeof health.wazuh_connected).toBe("boolean");
    expect(health.control).toHaveProperty("mode");

    const stats = await (await request.get(`${API}/api/stats`)).json();
    for (const k of ["alerts_today", "pending_approval", "auto_executed", "dry_run", "autonomy_enabled"]) {
      expect(stats, `stats.${k}`).toHaveProperty(k);
    }
  });

  test("dashboard proxies /api to the agent @readonly", async ({ request }) => {
    const res = await request.get(`${BASE}/api/health`);
    expect(res.status()).toBe(200);
    expect((await res.json()).status).toBe("ok");
  });

  // CSRF hardening: a POST carrying a foreign Origin must be refused before
  // it reaches the handler. Uses a nonexistent id so nothing can execute even
  // if the guard were broken (that would surface as 409, not 403).
  test("cross-origin POST is rejected with 403 @readonly", async ({ request }) => {
    const res = await request.post(`${API}/api/deny/999999999`, {
      headers: { Origin: "https://evil.example" },
    });
    expect(res.status()).toBe(403);
  });

  test("approve/deny of an unknown event is a 409, not a silent success @readonly", async ({ request }) => {
    for (const verb of ["approve", "deny"]) {
      const res = await request.post(`${API}/api/${verb}/999999999`);
      expect(res.status(), verb).toBe(409);
    }
  });

  test("control rejects an invalid mode with 400 @readonly", async ({ request }) => {
    const res = await request.post(`${API}/api/control`, { data: { mode: "yolo" } });
    expect(res.status()).toBe(400);
  });
});
