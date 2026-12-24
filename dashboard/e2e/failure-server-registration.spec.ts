/**
 * NEEDS THE REAL STACK RUNNING (see playwright.config.ts). D-024: MCP server registration is admin + step-up,
 * and only URLs under an operator-allowed upstream are accepted (400 UPSTREAM_NOT_ALLOWED, never contacted).
 * Leaves one server row named e2e-reg-<n> in the dev DB (unique per run).
 */
import { expect, test } from '@playwright/test';
import { apiLogin, PASSWORD, uiLogin, USERS } from './helpers';

test('register server: no step-up -> 403; wrong password; metadata URL refused; allowed upstream accepted', async ({ page, request }) => {
  const admin = await apiLogin(request, USERS.admin);
  const direct = await request.post('/v1/mcp-servers', {
    data: { name: `e2e-nostep-${Date.now() % 100000}`, url: 'http://127.0.0.1:9101/workspace/mcp' },
    headers: { Authorization: `Bearer ${admin}` },
  });
  expect(direct.status()).toBe(403);
  expect((await direct.json()).error.code).toBe('STEP_UP_REQUIRED');

  await uiLogin(page, USERS.admin);
  await page.goto('/tools');
  await page.getByRole('button', { name: 'Register server' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name').fill(`e2e-reg-${Date.now() % 100000}`);
  await dialog.getByLabel('URL').fill('http://169.254.169.254/latest/meta-data');

  // Wrong password: step-up fails, user stays signed in.
  await dialog.getByLabel(/Re-enter your password/).fill('not-the-password');
  await dialog.getByRole('button', { name: 'Register' }).click();
  await expect(dialog.getByRole('alert')).toContainText('Password incorrect');

  // Correct password, but the URL is not under an allowed upstream.
  await dialog.getByLabel(/Re-enter your password/).fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Register' }).click();
  await expect(dialog.getByRole('alert')).toContainText('UPSTREAM_NOT_ALLOWED');
  await expect(dialog.getByRole('alert')).toContainText('not contacted');

  // The step-up token is reused (memory only); an allowed upstream URL is accepted.
  await expect(dialog.getByLabel(/Re-enter your password/)).toHaveCount(0);
  await dialog.getByLabel('URL').fill('http://127.0.0.1:9101/workspace/mcp');
  await dialog.getByRole('button', { name: 'Register' }).click();
  await expect(dialog.getByRole('status')).toContainText('Registered');
  await expect(dialog.getByRole('status')).toContainText('mock');
  const stored = await page.evaluate(() => JSON.stringify({ ...sessionStorage }) + JSON.stringify({ ...localStorage }));
  expect(stored).not.toContain('step_up');
});
