/**
 * NEEDS THE REAL STACK RUNNING (for login); then the network is cut in the browser.
 * Failure 2 (P0-004): the live stream drops or the API goes away. The UI must show a
 * degraded state ("Live paused", "API unreachable") and never stale "all clear" numbers.
 */
import { expect, test } from '@playwright/test';
import { uiLogin, USERS } from './helpers';

test('stream refused -> "Live paused" badge and polling fallback', async ({ page }) => {
  await page.route('**/v1/events/stream', (route) => route.fulfill({ status: 503, body: '' }));
  await uiLogin(page, USERS.analyst);
  await expect(page.getByTestId('live-badge')).toHaveAttribute('data-status', 'paused');
  await expect(page.getByTestId('live-badge')).toContainText('Live paused');
  // Fallback: the overview is re-requested on the 10 s poll.
  const poll = page.waitForRequest((r) => r.url().includes('/v1/stats/overview'), { timeout: 15_000 });
  await poll;
});

test('API down -> "API unreachable" banner, no numbers presented as current', async ({ page }) => {
  await uiLogin(page, USERS.analyst);
  await page.route('**/health', (route) => route.abort('connectionrefused'));
  await page.route('**/v1/**', (route) => route.abort('connectionrefused'));
  await page.goto('/audit');
  await expect(page.getByRole('alert').filter({ hasText: 'API unreachable' }).first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText('No audit events yet')).toHaveCount(0); // must not pretend the log is empty
});
