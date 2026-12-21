import { expect, type Page, type Locator } from "@playwright/test";

export const API = process.env.NW_API_URL ?? "http://localhost:8000";
export const BASE = process.env.NW_BASE_URL ?? "http://localhost:5173";
export const ISOLATED = process.env.NW_MODE === "isolated";
export const VERDICT_TIMEOUT = Number(process.env.NW_VERDICT_TIMEOUT ?? 300_000);
export const RUN_ID = process.env.NW_RUN_ID ?? `local-${Date.now()}`;

export interface SeedManifest {
  deny: { id: number; desc: string };
  approve: { id: number; desc: string };
  spare: { id: number; desc: string };
  block_ip: string;
}

export function seed(): SeedManifest {
  const raw = process.env.NW_SEED;
  if (!raw) throw new Error("NW_SEED not set: run through scripts/e2e.sh (isolated mode)");
  return JSON.parse(raw);
}

/** The dashboard polls every 4s; give UI assertions two cycles plus slack. */
export const POLL_WINDOW = 10_000;

export function tile(page: Page, label: string): Locator {
  return page.locator(".tile", { has: page.locator(".tile-label", { hasText: label }) }).locator(".tile-value");
}

export async function tileNumber(page: Page, label: string): Promise<number> {
  const t = tile(page, label);
  await expect(t).toHaveText(/^\d+$/);
  return Number(await t.textContent());
}

/** Open the dashboard and wait until the first poll has landed. */
export async function openDashboard(page: Page) {
  await page.goto("/");
  await expect(page.locator("h1")).toHaveText("NEURALWATCH");
  await expect(page.locator(".foot")).toContainText("LINK OK", { timeout: POLL_WINDOW });
  await expect(tile(page, "Ingested 24h")).toHaveText(/^\d+$/);
}

/** Collect console errors and uncaught exceptions for the life of the page. */
export function trackErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  return errors;
}
