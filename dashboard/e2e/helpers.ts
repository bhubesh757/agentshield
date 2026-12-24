import { expect, type APIRequestContext, type Page } from '@playwright/test';

export const PASSWORD = process.env.E2E_PASSWORD ?? 'agentshield-dev';
export const USERS = {
  admin: 'admin@acme.example',
  approver: 'approver@acme.example',
  approver2: 'approver2@acme.example',
  analyst: 'analyst@acme.example',
} as const;

export async function apiLogin(request: APIRequestContext, email: string): Promise<string> {
  const r = await request.post('/v1/auth/login', { data: { email, password: PASSWORD } });
  expect(r.status(), `login ${email}`).toBe(200);
  return (await r.json()).access_token as string;
}

export async function stepUp(request: APIRequestContext, token: string): Promise<string> {
  const r = await request.post('/v1/auth/step-up', { data: { password: PASSWORD }, headers: { Authorization: `Bearer ${token}` } });
  expect(r.status()).toBe(200);
  return (await r.json()).access_token as string;
}

/** Scenario C: deployment_agent asks to deploy to production -> REQUIRE_APPROVAL. Returns approval id + the call body. */
export async function createPendingApproval(request: APIRequestContext) {
  const admin = await apiLogin(request, USERS.admin);
  const agents = await (await request.get('/v1/agents?limit=100', { headers: { Authorization: `Bearer ${admin}` } })).json();
  const dep = (agents.items as { id: string; name: string }[]).find((a) => a.name === 'deployment_agent');
  expect(dep, 'seeded deployment_agent').toBeTruthy();
  const at = await request.post('/v1/auth/agent-token', { data: { agent_id: dep!.id }, headers: { Authorization: `Bearer ${admin}` } });
  expect(at.status()).toBe(200);
  const agentToken = (await at.json()).access_token as string;
  // Unique version per run so each run creates a fresh approval (different action hash).
  const patch = `${Date.now() % 1000}`;
  const body = {
    tool_name: 'deployment.apply',
    environment: 'production',
    arguments: { service: 'billing-api', version: `2.4.${patch}`, environment: 'production', change_ticket: 'CHG-1042' },
  };
  const r = await request.post('/v1/tool-calls/execute', { data: body, headers: { Authorization: `Bearer ${agentToken}` } });
  const j = await r.json();
  const decision = j.decision?.decision ?? j.decision;
  expect(decision).toBe('REQUIRE_APPROVAL');
  const approvalId = (j.approval_id ?? j.decision?.approval_id) as string;
  expect(approvalId).toBeTruthy();
  return { approvalId, agentToken, body, actionHash: (j.decision?.action_hash ?? j.action_hash) as string };
}

export async function uiLogin(page: Page, email: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}
