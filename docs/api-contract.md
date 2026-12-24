# AgentShield API contract v1 (frozen for Phase 1 — changes go through Head)

Source: Meera P0-001 + Leo P0-004, approved in decision D-014 (`team_logs/discussions.log`, P0-006).

## Conventions
- Base URL `http://localhost:8000`. All business routes under `/v1`, JSON, `snake_case`.
- Auth: `Authorization: Bearer <JWT>` (HS256). Claims: `sub`, `tenant_id`, `role` (`admin|approver|analyst|agent`), `agent_id` (role=agent only), `iat`, `exp`, `jti`, optional `step_up: true`.
- **Tenant and agent identity come from the token only.** A body/query `tenant_id` or `agent_id` that differs from the token → `403` + audit event `CROSS_TENANT_ACCESS_ATTEMPT` / `IDENTITY_MISMATCH`.
- Errors: `{"error": {"code": "STRING_CODE", "message": "...", "correlation_id": "..."}}`.
- `X-Request-ID` honoured or generated; echoed back as `X-Correlation-ID`.
- Lists: `?limit=<=100&cursor=<opaque>` → `{"items": [...], "next_cursor": "..."|null}`.
- Every response that drives a timer includes `server_now` (ISO-8601 UTC).
- Enums: `decision ∈ {ALLOW, DENY, REQUIRE_APPROVAL}`; `risk_tier ∈ {R0..R4}`; approval `status ∈ {pending, approved, rejected, expired, consumed}`.
- Redaction marker in any string: `[REDACTED:<detector>]` e.g. `[REDACTED:aws_access_key]`. Raw secrets never leave the gateway.

## Ports / services (compose)
api `8000` · dashboard `5173` (nginx, built bundle) · mock-mcp `9100` (internal network only) · postgres `5432` (internal only) · prometheus `9090`, grafana `3000` (profile `observability`) · ollama `11434` (profile `ollama`).

## Core shapes
```jsonc
// Decision
{ "decision_id": "uuid", "decision": "REQUIRE_APPROVAL", "risk_tier": "R3",
  "matched_rules": [{"id": "POL-002", "effect": "REQUIRE_APPROVAL", "why": "tool=deployment.apply, environment=production"}],
  "policy_ids": ["POL-002"],
  "findings": [{"code": "PRODUCTION_WRITE", "severity": "high", "message": "...", "evidence_ref": "args.environment"}],
  "reason": "POL-002: production deploys require human approval.",
  "action_hash": "sha256:<64 hex>", "policy_version": "v1", "policy_bundle_id": "uuid",
  "approval_id": "uuid|null", "correlation_id": "...", "evaluated_rule_count": 10, "latency_ms": 3.1 }

// AuditEvent
{ "id": "uuid", "seq": 42, "tenant_id": "...", "event_type": "tool_call.decision|tool_call.executed|approval.created|approval.decided|approval.consumed|security.cross_tenant|policy.draft_created|policy.activated|registry.changed|investigation.completed|evaluation.completed|...",
  "actor_type": "agent|user|system", "actor_id": "...", "agent_id": "...|null", "tool_name": "...|null",
  "decision": "DENY|null", "risk_tier": "R4|null", "policy_ids": [], "finding_codes": [], "action_hash": "...|null",
  "correlation_id": "...", "payload": { /* redacted */ }, "prev_hash": "...", "hash": "...", "ts": "ISO" }

// Approval
{ "id": "uuid", "status": "pending", "action_hash": "sha256:...", "canonical_action": { /* redacted normalized action */ },
  "agent": {"id": "...", "name": "deployment_agent"}, "requested_by_user": "...", "tool_name": "deployment.apply",
  "environment": "production", "policy_rule_id": "POL-002", "policy_version": "v1", "risk_tier": "R3", "reason": "...",
  "created_at": "ISO", "expires_at": "ISO", "decided_by": null, "decided_at": null, "decision_note": null,
  "consumed_at": null, "brief": { /* optional advisory ApprovalBrief, labelled advisory */ }, "server_now": "ISO" }
```

## Endpoints
| Method | Path | Roles | Request → Response |
|---|---|---|---|
| GET | `/health` | none | `{status, db, policy_bundle_loaded, version}` |
| GET | `/ready` | none | 200 when DB + migrations + active bundle OK, else 503 |
| GET | `/metrics` | none (internal network) | Prometheus text |
| POST | `/v1/auth/login` | none, **APP_ENV=development only** | `{email, password}` → `{access_token, token_type, expires_in, user}` |
| POST | `/v1/auth/step-up` | any user | `{password}` → `{access_token}` (5 min, `step_up: true`) |
| POST | `/v1/auth/agent-token` | admin | `{agent_id}` → `{access_token}` (role=agent, 60 min) |
| GET | `/v1/me` | any | `{id, email, role, tenant_id, tenant_name}` |
| POST | `/v1/tool-calls/evaluate` | agent | `{tool_name, arguments, environment, session_id?, task_id?, user_id?}` → Decision |
| POST | `/v1/tool-calls/execute` | agent | same + `approval_id?` → `{decision: Decision, result: {content, is_error, redacted: bool}|null, approval_id|null}`; 409 codes `APPROVAL_REPLAY`, `ACTION_MODIFIED`, `APPROVAL_EXPIRED`, `APPROVAL_NOT_APPROVED` |
| GET | `/v1/tool-calls` | admin, analyst | `?agent_id&decision&tool_name&since` → list of Decision summaries |
| GET | `/v1/approvals` | approver, admin, analyst | `?status` → list of Approval |
| GET | `/v1/approvals/{id}` | approver, admin, analyst | Approval |
| POST | `/v1/approvals/{id}/decision` | approver (step-up token) | `{decision: approve|reject, action_hash, note}` → Approval; 409 `HASH_MISMATCH`, `NOT_PENDING`, `EXPIRED`; 403 `SELF_APPROVAL`, `STEP_UP_REQUIRED` |
| GET | `/v1/audit-events` | admin, analyst | `?event_type&agent_id&tool_name&decision&policy_id&correlation_id&since&until&limit&cursor` |
| GET | `/v1/audit-events/{id}` | admin, analyst | AuditEvent |
| GET | `/v1/audit-events/verify` | admin | `{ok, checked, first_bad_seq|null}` |
| GET/POST | `/v1/agents` | read: admin, analyst, approver · write: admin | `{name, owner, trust_level, allowed_tools[]}` |
| GET/PATCH | `/v1/agents/{id}` | same | detail adds `recent_calls[]`, `stats`; PATCH `{status?, allowed_tools?, trust_level?}` |
| GET/POST | `/v1/tools` | read: admin, analyst, approver · write: admin | `{name, server_id, input_schema, risk_tier, data_classification, owner, version}` |
| GET/PATCH | `/v1/tools/{id}` | same | detail adds `findings[]` (SCHEMA_MISSING, SCHEMA_TOO_BROAD...), `recent_calls[]`; PATCH `{enabled?, risk_tier?, review_status?}` |
| GET/POST | `/v1/mcp-servers` | admin (GET also analyst) | `{name, url, transport: "http"}` |
| POST | `/v1/mcp-servers/{id}/discover` | admin | → `{added[], changed[], removed[], findings[]}` |
| GET | `/v1/graph` | admin, analyst, approver | `{nodes:[{id,type:agent|tool|server,label,risk_tier?,status}], edges:[{source,target,kind:grant|call,decision_mix:{ALLOW,DENY,REQUIRE_APPROVAL}}]}` |
| GET | `/v1/policies` | admin, analyst | list of bundles `{id, version, status, author_id, reviewer_id, sha256, created_at, activated_at}` |
| GET | `/v1/policies/{id}` | admin, analyst | bundle + `yaml_source`, `lint_report`, `?diff_to=<id>` adds `diff` |
| POST | `/v1/policies/drafts` | admin, analyst | `{yaml_source}` → bundle (status draft) + `lint_report` (400 on parse error) |
| POST | `/v1/policies/{id}/dry-run` | admin, analyst | `{calls:[envelope]}` → `{results:[Decision]}` (no side effects, no audit of decisions except one `policy.dry_run` event) |
| POST | `/v1/policies/{id}/activate` | admin | → bundle; 403 `SAME_AS_AUTHOR`, 409 `NO_PASSING_EVALUATION` |
| GET/POST | `/v1/investigations` | admin, analyst | POST `{question, scope:{agent_id?, correlation_id?, since?, until?}}` → `{id, status}` |
| GET | `/v1/investigations/{id}` | admin, analyst | `{id, status, question, scope, report: InvestigationReport|null, review_status, created_at}` |
| POST | `/v1/investigations/{id}/review` | admin, analyst | `{review_status: accepted|rejected, note}` |
| GET/POST | `/v1/evaluations` | admin, analyst | POST `{policy_bundle_id, dataset: "tool_call_cases"|"prompt_injection_cases"}` → `{id, status}` |
| GET | `/v1/evaluations/{id}` | admin, analyst | `{id, status, summary:{total, passed, failed, fp_rate, fn_rate}, confusion, cases:[{case_id, expected, actual, passed}]}` |
| GET | `/v1/stats/overview` | admin, analyst, approver | `?window=24h` → `{calls, allowed, denied, approval_required, high_risk, pending_approvals, top_agents:[{agent_id,name,calls}], series:[{bucket, ALLOW, DENY, REQUIRE_APPROVAL}], server_now}` |
| GET | `/v1/events/stream` | admin, analyst, approver | SSE (`text/event-stream`), tenant-filtered, `event: decision|approval|audit`, `id: <audit seq>`, `data: {id, event_type, summary, decision?, tool_name?, agent_id?, ts}`; heartbeat comment every 15 s; honours `Last-Event-ID` |
| GET | `/v1/settings` | admin | `{tenant, approval_ttl_seconds, llm_provider, redaction_enabled, policy_mode}` |

## Demo identities (seed, development only)
Tenant `acme` users: `admin@acme.example`, `approver@acme.example`, `approver2@acme.example`, `analyst@acme.example`. Tenant `globex`: `admin@globex.example`. Dev password for all: value of `DEV_SEED_PASSWORD` in `.env` (default `agentshield-dev`). Agents per Arjun P0-005.
