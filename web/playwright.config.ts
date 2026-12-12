import { defineConfig, devices } from "@playwright/test";

// Rendered accessibility suite (issue #287). It runs against the static mock-mode export (synthetic data, no backend,
// no keys): `NEXT_PUBLIC_MOCK=1 npm run build:static` first. Chromium is the primary profile and the only one that owns
// baselines; Firefox is a compatibility profile (see docs/ux-accessibility-baseline.md).
const port = Number(process.env.E2E_PORT ?? 4173);

export default defineConfig({
  testDir: "./e2e",
  testMatch: /.*\.spec\.ts/,
  outputDir: "./test-results",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: process.env.CI ? 2 : undefined,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: "retain-on-failure",
  },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
  ],
  webServer: {
    command: "node e2e/static-server.mjs",
    url: `http://127.0.0.1:${port}/dashboard/`,
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
    env: { E2E_PORT: String(port) },
  },
});
