import { defineConfig, devices } from "@playwright/test";

// Real-backend ASM browser scenario (#513, #514): opt-in, never part of `npm run e2e:a11y` (whose testDir is ./e2e).
// e2e-real/global-setup.ts starts an isolated PostgreSQL container, builds and starts the Go fixture server
// (server/asm_real_backend_e2e_test.go: the real server.Server handler under /api/ plus the non-mock static export in
// out-fixture on one loopback origin), and removes both at the end. Run it with:
//
//   npm run build:fixture && ARTEX_E2E_REAL_BACKEND=1 npx playwright test -c playwright.real-backend.config.ts
//
// The base URL is known only after global setup, so the spec sets it itself (test.use).
export default defineConfig({
  testDir: "./e2e-real",
  testMatch: /.*\.spec\.ts/,
  outputDir: "./test-results/real-backend",
  globalSetup: "./e2e-real/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 15_000 },
  reporter: [["list"]],
  use: { trace: "retain-on-failure" },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
  ],
});
