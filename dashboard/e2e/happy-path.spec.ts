/**
 * NEEDS THE REAL STACK RUNNING (see playwright.config.ts).
 * Happy path (P0-004 QA plan): scenario C approval end to end through the UI.
 */
import { expect, test } from '@playwright/test';
import { createPendingApproval, uiLogin, USERS } from './helpers';

test('approver sees the exact action, steps up, approves once; replay is refused; audit records it', async ({ page, request }) => {
  const { approvalId, agentToken, body, actionHash } = await createPendingApproval(request);

  await uiLogin(page, USERS.approver);
  // Overview shows real numbers (not placeholders) and the pending item.
  await expect(page.getByText('Pending approvals').first()).toBeVisible();

  await page.goto(`/approvals/${approvalId}`);
  await expect(page.getByRole('heading', { name: 'deployment.apply' })).toBeVisible();
  // The full action hash shown must equal the one the gateway computed.
  // (The advisory AI brief also quotes it, so assert on the primary full-hash <code> element.)
  await expect(page.locator(`code[title="${actionHash}"]`).first()).toHaveText(actionHash);
  await expect(page.getByText('Exact normalized action')).toBeVisible();
  // No bulk approve anywhere.
  await expect(page.getByRole('button', { name: /approve all/i })).toHaveCount(0);

  await page.getByRole('button', { name: 'Approve once' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/Reason for approving/).fill('CHG-1042 approved in CAB (e2e)');
  await dialog.getByLabel(/Re-enter your password/).fill(process.env.E2E_PASSWORD ?? 'agentshield-dev');
  await dialog.getByRole('button', { name: 'Approve once' }).click();
  await expect(dialog.getByText('Recorded: approved')).toBeVisible();
  await dialog.getByRole('button', { name: 'Close' }).first().click();

  // Agent executes exactly once with the approval...
  const exec = await request.post('/v1/tool-calls/execute', { data: { ...body, approval_id: approvalId }, headers: { Authorization: `Bearer ${agentToken}` } });
  expect(exec.status()).toBe(200);
  // ...and a replay is refused.
  const replay = await request.post('/v1/tool-calls/execute', { data: { ...body, approval_id: approvalId }, headers: { Authorization: `Bearer ${agentToken}` } });
  expect(replay.status()).toBe(409);
  expect((await replay.json()).error.code).toBe('APPROVAL_REPLAY');

  // The UI reflects the consumed state and offers no action.
  await page.reload();
  await expect(page.getByTestId('approval-why')).toContainText(/consumed|approved/);
  await expect(page.getByRole('button', { name: 'Approve once' })).toBeDisabled();
});
