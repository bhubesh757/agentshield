/**
 * zod schemas for docs/api-contract.md (v1, frozen). Enums are strict; fields the
 * contract leaves loosely specified are nullish so missing data renders as "—"
 * instead of crashing. A violation surfaces as CONTRACT_MISMATCH in the UI.
 */
import { z } from 'zod';

export const DecisionEnum = z.enum(['ALLOW', 'DENY', 'REQUIRE_APPROVAL']);
export type DecisionValue = z.infer<typeof DecisionEnum>;
export const RiskTierEnum = z.enum(['R0', 'R1', 'R2', 'R3', 'R4']);
export type RiskTier = z.infer<typeof RiskTierEnum>;
export const RoleEnum = z.enum(['admin', 'approver', 'analyst', 'agent']);
export type Role = z.infer<typeof RoleEnum>;
export const ApprovalStatusEnum = z.enum(['pending', 'approved', 'rejected', 'expired', 'consumed']);
export type ApprovalStatus = z.infer<typeof ApprovalStatusEnum>;

const Json = z.record(z.string(), z.unknown());
const str = z.string();
const optStr = z.string().nullish();
const optNum = z.number().nullish();

/** Accept the contract list envelope {items, next_cursor}; tolerate a bare array. */
export function page<T extends z.ZodTypeAny>(item: T) {
  return z.union([
    z.object({ items: z.array(item), next_cursor: z.string().nullish() }),
    z.array(item).transform((items) => ({ items, next_cursor: null as string | null | undefined })),
  ]);
}
export type Page<T> = { items: T[]; next_cursor?: string | null };

// ---------- auth ----------
export const Me = z.object({ id: str, email: optStr, role: RoleEnum, tenant_id: str, tenant_name: optStr, tenant_slug: optStr });
export type Me = z.infer<typeof Me>;
export const LoginResponse = z.object({
  access_token: str,
  token_type: optStr,
  expires_in: optNum,
  user: Me.partial().nullish(),
});
export const StepUpResponse = z.object({ access_token: str });

// ---------- health ----------
export const Health = z.object({
  status: str,
  db: z.union([z.string(), z.boolean()]).nullish(),
  policy_bundle_loaded: z.union([z.boolean(), z.string()]).nullish(),
  version: optStr,
});
export type Health = z.infer<typeof Health>;

// ---------- decisions ----------
export const MatchedRule = z.object({ id: str, effect: z.string().nullish(), why: optStr });
export const Finding = z.object({ code: str, severity: optStr, message: optStr, evidence_ref: optStr });
export type Finding = z.infer<typeof Finding>;
export const Decision = z.object({
  decision_id: optStr,
  decision: DecisionEnum,
  risk_tier: RiskTierEnum.nullish(),
  matched_rules: z.array(MatchedRule).nullish(),
  policy_ids: z.array(str).nullish(),
  findings: z.array(Finding).nullish(),
  reason: optStr,
  action_hash: optStr,
  policy_version: z.union([z.string(), z.number()]).nullish(),
  policy_bundle_id: optStr,
  approval_id: optStr,
  correlation_id: optStr,
  evaluated_rule_count: optNum,
  latency_ms: optNum,
});
export type Decision = z.infer<typeof Decision>;

/** Tool-call summary used in recent_calls lists (contract: "Decision summaries"). */
export const CallSummary = Decision.partial().extend({
  decision: DecisionEnum,
  id: optStr,
  tool_name: optStr,
  agent_id: optStr,
  agent_name: optStr,
  environment: optStr,
  ts: optStr,
  created_at: optStr,
});
export type CallSummary = z.infer<typeof CallSummary>;

// ---------- audit ----------
export const AuditEvent = z.object({
  id: str,
  seq: z.number().nullish(),
  tenant_id: optStr,
  event_type: str,
  actor_type: optStr,
  actor_id: optStr,
  agent_id: optStr,
  tool_name: optStr,
  decision: DecisionEnum.nullish(),
  risk_tier: RiskTierEnum.nullish(),
  policy_ids: z.array(str).nullish(),
  finding_codes: z.array(str).nullish(),
  action_hash: optStr,
  correlation_id: optStr,
  payload: z.unknown().nullish(),
  prev_hash: optStr,
  hash: optStr,
  ts: str,
});
export type AuditEvent = z.infer<typeof AuditEvent>;
export const AuditVerify = z.object({ ok: z.boolean(), checked: z.number(), first_bad_seq: z.number().nullish() });

// ---------- approvals ----------
export const Approval = z.object({
  id: str,
  status: ApprovalStatusEnum,
  action_hash: str,
  canonical_action: z.unknown().nullish(),
  agent: z.object({ id: optStr, name: optStr }).nullish(),
  requested_by_user: optStr,
  tool_name: optStr,
  environment: optStr,
  policy_rule_id: optStr,
  policy_version: z.union([z.string(), z.number()]).nullish(),
  risk_tier: RiskTierEnum.nullish(),
  reason: optStr,
  created_at: optStr,
  expires_at: str,
  decided_by: optStr,
  decided_by_email: optStr,
  decided_at: optStr,
  decision_note: optStr,
  consumed_at: optStr,
  brief: z.unknown().nullish(),
  server_now: optStr,
});
export type Approval = z.infer<typeof Approval>;
export const ApprovalList = z.union([
  z.object({ items: z.array(Approval), next_cursor: z.string().nullish(), server_now: optStr }),
  z.array(Approval).transform((items) => ({ items, next_cursor: null, server_now: null })),
]);

// ---------- registry ----------
export const Agent = z.object({
  id: str,
  name: str,
  owner: optStr,
  trust_level: optStr,
  status: optStr,
  allowed_tools: z.array(z.string()).nullish(),
  created_at: optStr,
});
export type Agent = z.infer<typeof Agent>;
export const AgentDetail = Agent.extend({
  recent_calls: z.array(CallSummary).nullish(),
  stats: z.record(z.string(), z.unknown()).nullish(),
});
export type AgentDetail = z.infer<typeof AgentDetail>;

export const Tool = z.object({
  id: str,
  name: str,
  server_id: optStr,
  server_name: optStr,
  version: z.union([z.string(), z.number()]).nullish(),
  risk_tier: RiskTierEnum.nullish(),
  data_classification: optStr,
  owner: optStr,
  enabled: z.boolean().nullish(),
  review_status: optStr,
  needs_review: z.boolean().nullish(),
  input_schema: z.unknown().nullish(),
  schema_sha256: optStr,
  description: optStr,
});
export type Tool = z.infer<typeof Tool>;
export const ToolDetail = Tool.extend({
  findings: z.array(z.union([Finding, z.string().transform((code) => ({ code, severity: null, message: null, evidence_ref: null }))])).nullish(),
  recent_calls: z.array(CallSummary).nullish(),
});
export type ToolDetail = z.infer<typeof ToolDetail>;

export const McpServer = z.object({
  id: str,
  name: str,
  url: optStr,
  transport: optStr,
  status: optStr,
  last_discovered_at: optStr,
  upstream_ref: optStr,
});
export type McpServer = z.infer<typeof McpServer>;
const DiscoverItem = z.union([z.string(), Json]);
export const DiscoverResult = z.object({
  added: z.array(DiscoverItem).nullish(),
  changed: z.array(DiscoverItem).nullish(),
  removed: z.array(DiscoverItem).nullish(),
  findings: z.array(z.union([Finding, z.string(), Json])).nullish(),
});
export type DiscoverResult = z.infer<typeof DiscoverResult>;

export const GraphNode = z.object({
  id: str,
  type: z.enum(['agent', 'tool', 'server']),
  label: str,
  risk_tier: RiskTierEnum.nullish(),
  status: optStr,
  server_id: optStr,
});
export const GraphEdge = z.object({
  source: str,
  target: str,
  kind: z.enum(['grant', 'call']),
  decision_mix: z
    .object({ ALLOW: z.number().nullish(), DENY: z.number().nullish(), REQUIRE_APPROVAL: z.number().nullish() })
    .nullish(),
});
export const Graph = z.object({ nodes: z.array(GraphNode), edges: z.array(GraphEdge) });
export type Graph = z.infer<typeof Graph>;
export type GraphNode = z.infer<typeof GraphNode>;
export type GraphEdge = z.infer<typeof GraphEdge>;

// ---------- policies ----------
export const PolicyBundle = z.object({
  id: str,
  version: z.union([z.number(), z.string()]),
  status: z.string(),
  author_id: optStr,
  reviewer_id: optStr,
  sha256: optStr,
  created_at: optStr,
  activated_at: optStr,
});
export type PolicyBundle = z.infer<typeof PolicyBundle>;
export const PolicyBundleDetail = PolicyBundle.extend({
  yaml_source: z.string().nullish(),
  lint_report: z.unknown().nullish(),
  diff: z.unknown().nullish(),
});
export type PolicyBundleDetail = z.infer<typeof PolicyBundleDetail>;
export const DryRunResult = z.object({ results: z.array(Decision) });

// ---------- investigations ----------
export const Claim = z.object({
  text: str,
  kind: z.string().nullish(),
  evidence_refs: z.array(z.string()).nullish(),
  confidence: optNum,
  source: optStr,
});
export type Claim = z.infer<typeof Claim>;
export const InvestigationReport = z.object({
  timeline: z.array(z.object({ ts: optStr, event_id: optStr, summary: optStr })).nullish(),
  facts: z.array(Claim).nullish(),
  hypotheses: z.array(Claim).nullish(),
  provider_used: optStr,
  grounded: z.boolean().nullish(),
  summary: optStr,
  unsupported_claims: z.array(z.unknown()).nullish(),
});
export type InvestigationReport = z.infer<typeof InvestigationReport>;
export const InvestigationScope = z.object({
  agent_id: optStr,
  correlation_id: optStr,
  since: optStr,
  until: optStr,
});
export const Investigation = z.object({
  id: str,
  status: z.string(),
  question: optStr,
  scope: InvestigationScope.nullish(),
  report: InvestigationReport.nullish(),
  review_status: optStr,
  created_at: optStr,
});
export type Investigation = z.infer<typeof Investigation>;
export const Created = z.object({ id: str, status: z.string().nullish() });

// ---------- evaluations ----------
export const EvalSummary = z.object({
  total: optNum,
  passed: optNum,
  failed: optNum,
  fp_rate: optNum,
  fn_rate: optNum,
});
export const EvalCase = z.object({
  case_id: str,
  expected: z.unknown().nullish(),
  actual: z.unknown().nullish(),
  passed: z.boolean(),
});
export type EvalCase = z.infer<typeof EvalCase>;
export const Evaluation = z.object({
  id: str,
  status: z.string(),
  policy_bundle_id: optStr,
  dataset: optStr,
  created_at: optStr,
  summary: EvalSummary.nullish(),
  confusion: z.unknown().nullish(),
  cases: z.array(EvalCase).nullish(),
});
export type Evaluation = z.infer<typeof Evaluation>;

// ---------- stats / settings ----------
export const Overview = z.object({
  calls: z.number(),
  allowed: z.number(),
  denied: z.number(),
  approval_required: z.number(),
  high_risk: z.number(),
  pending_approvals: z.number(),
  top_agents: z.array(z.object({ agent_id: str, name: optStr, calls: z.number() })),
  series: z.array(
    z.object({ bucket: str, ALLOW: z.number().nullish(), DENY: z.number().nullish(), REQUIRE_APPROVAL: z.number().nullish() }),
  ),
  server_now: optStr,
});
export type Overview = z.infer<typeof Overview>;
export const Settings = z.object({
  tenant: z.union([z.string(), Json]).nullish(),
  approval_ttl_seconds: optNum,
  llm_provider: optStr,
  redaction_enabled: z.boolean().nullish(),
  policy_mode: optStr,
});
export type Settings = z.infer<typeof Settings>;

// ---------- stream ----------
export const StreamEvent = z.object({
  id: z.union([z.string(), z.number()]).nullish(),
  event_type: z.string().nullish(),
  summary: optStr,
  decision: DecisionEnum.nullish(),
  tool_name: optStr,
  agent_id: optStr,
  ts: optStr,
});
export type StreamEvent = z.infer<typeof StreamEvent> & { kind: string; seq: string | null };

export const AnyJson = z.unknown();
