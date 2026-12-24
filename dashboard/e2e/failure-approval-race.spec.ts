/**
 * NEEDS THE REAL STACK RUNNING.
 * Failure 1 (P0-004): the approval is decided by someone else while the page is open.
 * The UI must surface the server's 409 and disable actions, never show a silent success.
 */
import { expect, test } from '@playwright/test';
import { apiLogin, createPendingApproval, stepUp, uiLogin, USERS, PASSWORD } from './helpers';

test('stale approval: second approver gets NOT_PENDING and controls disable', async ({ page, request }) => {
  const { approvalId, actionHash } = await createPendingApproval(request);

  await uiLogin(page, USERS.approver);
  await page.goto(`/approvals/${approvalId}`);
  await expect(page.getByRole('button', { name: 'Approve once' })).toBeEnabled();

  // approver2 rejects it via the API while approver 1 has the page open.
  const t2 = await apiLogin(request, USERS.approver2);
  const s2 = await stepUp(request, t2);
  const r = await request.post(`/v1/approvals/${approvalId}/decision`, { data: { decision: 'reject', action_hash: actionHash, note: 'e2e race' }, headers: { Authorization: `Bearer ${s2}` } });
  expect(r.status()).toBe(200);

  await page.getByRole('button', { name: 'Approve once' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/Reason for approving/).fill('late approval attempt');
  await dialog.getByLabel(/Re-enter your password/).fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Approve once' }).click();
  await expect(dialog.getByRole('alert')).toContainText(/NOT_PENDING|already decided/);
  await expect(dialog.getByText(/Recorded: approved/)).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', { name: 'Approve once' })).toBeDisabled();
  await expect(page.getByTestId('approval-why')).toContainText('rejected');
});

test('hash echo: a decision with a different hash is rejected by the server (HASH_MISMATCH)', async ({ request }) => {
  const { approvalId } = await createPendingApproval(request);
  const t = await apiLogin(request, USERS.approver);
  const s = await stepUp(request, t);
  const r = await request.post(`/v1/approvals/${approvalId}/decision`, {
    data: { decision: 'approve', action_hash: `sha256:${'0'.repeat(64)}`, note: 'wrong hash' },
    headers: { Authorization: `Bearer ${s}` },
  });
  expect(r.status()).toBe(409);
  expect((await r.json()).error.code).toBe('HASH_MISMATCH');
});
