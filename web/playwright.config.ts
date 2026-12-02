// End-to-end tests against a real `blackbox up` serving synthetic fixtures.
// Browsers aren't downloadable in the dev container (firewall), so these run
// in CI (`e2e` job). Locally: `pnpm exec playwright install chromium`, build
// the binary with the UI embedded, then `pnpm e2e`.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  testMatch: "*.e2e.ts",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"], ["html", { outputFolder: "playwright-report", open: "never" }]],
  use: {
    trace: "retain-on-failure",
    acceptDownloads: true,
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
