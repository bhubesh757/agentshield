/**
 * NEEDS THE REAL STACK RUNNING.
 * Failure 3 (P0-004): RBAC mismatch. A viewer must never get working approve controls,
 * and the API must answer 403 if they try anyway.
 */
import { expect, test } from '@playwright/test';
import { apiLogin, createPendingApproval, stepUp, uiLogin, USERS } from './helpers';

test('analyst can view an approval but cannot decide it (UI and API)', async ({ page, request }) => {
  const { approvalId, actionHash } = await createPendingApproval(request);
  await uiLogin(page, USERS.analyst);
  await page.goto(`/approvals/${approvalId}`);
  await expect(page.getByRole('heading', { name: 'deployment.apply' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve once' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Reject' })).toBeDisabled();
  await expect(page.getByTestId('approval-why')).toContainText('Only users with the approver role');

  const t = await apiLogin(request, USERS.analyst);
  const s = await stepUp(request, t);
  const r = await request.post(`/v1/approvals/${approvalId}/decision`, { data: { decision: 'approve', action_hash: actionHash, note: 'rbac probe' }, headers: { Authorization: `Bearer ${s}` } });
  expect(r.status()).toBe(403);
});

test('approver cannot open admin/analyst-only pages; nav hides them', async ({ page }) => {
  await uiLogin(page, USERS.approver);
  const nav = page.getByRole('navigation', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Audit Explorer' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Policies' })).toHaveCount(0);
  await page.goto('/audit');
  await expect(page.getByText('Your role cannot open this page')).toBeVisible();
});

test('approve without step-up token is refused (STEP_UP_REQUIRED)', async ({ request }) => {
  const { approvalId, actionHash } = await createPendingApproval(request);
  const t = await apiLogin(request, USERS.approver);
  const r = await request.post(`/v1/approvals/${approvalId}/decision`, { data: { decision: 'approve', action_hash: actionHash, note: 'no step-up' }, headers: { Authorization: `Bearer ${t}` } });
  expect(r.status()).toBe(403);
  expect((await r.json()).error.code).toBe('STEP_UP_REQUIRED');
});
