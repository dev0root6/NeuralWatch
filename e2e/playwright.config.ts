import { defineConfig, devices } from "@playwright/test";

/**
 * Normally launched through ../scripts/e2e.sh, which boots an isolated stack
 * and exports these variables. Running `npx playwright test` directly works
 * too, as long as a stack is already up at NW_BASE_URL / NW_API_URL.
 *
 *   NW_BASE_URL          dashboard origin           (default http://localhost:5173)
 *   NW_API_URL           agent origin               (default http://localhost:8000)
 *   NW_MODE              isolated | live            (default live, i.e. read-only)
 *   NW_VERDICT_TIMEOUT   ms to wait for a model verdict (default 300000)
 */
const baseURL = process.env.NW_BASE_URL ?? "http://localhost:5173";
const isolated = process.env.NW_MODE === "isolated";

export default defineConfig({
  testDir: "./tests",
  // Every spec reads and writes the same agent DB, so run them one at a time
  // in a fixed order. Parallel workers would race on queue counts.
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  retries: 0,
  // Live mode must never mutate the real stack: only @readonly tests run.
  grep: isolated ? undefined : /@readonly/,
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],
  outputDir: "test-results",
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1440, height: 900 },
        launchOptions: process.env.NW_CHROMIUM ? { executablePath: process.env.NW_CHROMIUM } : {},
      },
    },
  ],
});
