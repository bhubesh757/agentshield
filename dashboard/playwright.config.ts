/**
 * E2E specs for the AgentShield dashboard.
 *
 * THESE NEED THE REAL STACK RUNNING (API with APP_ENV=development + seeded DB +
 * mock-mcp, and the dashboard). They do not mock the API.
 *   - Local:   backend run_dev on :8000, then `npm run dev` (Vite proxies /v1 and /health).
 *   - Compose: E2E_BASE_URL=http://127.0.0.1:5173 (nginx bundle).
 * Env: E2E_BASE_URL (default http://127.0.0.1:5173), E2E_PASSWORD (default agentshield-dev).
 * Browsers: `npx playwright install chromium` once (not done automatically; disk is tight).
 */
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'http://127.0.0.1:5173',
    // Traces/screenshots may capture redacted payloads only, but they are still included in the canary grep (P0-004).
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    colorScheme: 'dark',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
