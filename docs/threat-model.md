# AgentShield threat model (STRIDE + agent-specific)

Owner: Head. Each row maps a threat to a control and to the test that proves it. Tests are in `backend/tests/`;
"verified" means the test ran green on 2026-12-24 (`pytest tests` → 331 passed). Rows marked **NOT VERIFIED** have no running test yet.

## Assets and trust boundaries
- **Assets:** tool side effects (deploys, email, DB), secrets inside tool arguments/outputs, the audit trail, policy bundles, approval decisions.
- **Actors:** AI agents (untrusted callers with an agent JWT), human users (admin, approver, analyst), MCP servers (semi-trusted: their outputs are untrusted data), the optional LLM (untrusted output).
- **Boundaries:** agent → gateway (JWT); gateway → MCP server (gateway-only token, internal network); API → Postgres (restricted app role + RLS); analyst agents → audit data (read-only, tenant-scoped); LLM → report (grounding check).

## Threats
| # | STRIDE | Threat | Control | Test (status) |
|---|---|---|---|---|
| T1 | Spoofing | Agent claims another tenant/agent in the body | Identity from JWT only; mismatch → 403 + audit | `integration/test_security.py::test_agent_identity_mismatch` (verified) |
| T2 | Spoofing | Forged / expired / wrong-alg JWT | HS256 verify, exp, role claim | `test_security.py::test_auth_failures` (verified) |
| T3 | Elevation | Agent calls admin / approval routes | Role check on every route | `test_security.py::test_agent_cannot_call_admin_or_approval_routes`, `test_users_cannot_call_agent_routes` (verified) |
| T4 | Elevation | Unknown, disabled or unreviewed tool | Fail closed → DENY | `test_security.py::test_unknown_and_disabled_tools_denied` (verified) |
| T5 | Elevation | Policy engine error lets a call through | Exception → DENY (fail closed) | `test_security.py::test_evaluator_exception_fails_closed` (verified) |
| T6 | Tampering | Approval replay | One-time atomic consume | `test_scenarios.py::test_scenario_c_approval_flow`, `test_security.py::test_concurrent_consume_executes_once` (verified) |
| T7 | Tampering | Approved action modified before execute | Action hash recomputed; mismatch → 409 ACTION_MODIFIED | `test_scenario_c_approval_flow` (verified), `unit/test_canonical_hash.py` Hypothesis properties (verified) |
| T8 | Elevation | Approval used by another agent / after expiry / self-approved / no step-up | Hash binds agent+tenant; TTL; requester ≠ approver; step_up claim | `test_approval_cannot_be_used_by_other_agent`, `test_expired_approval`, `test_expired_before_decision`, `test_self_approval_forbidden`, `test_admin_and_analyst_cannot_decide_approvals` (verified) |
| T9 | Info disclosure | Secret in arguments / outputs persisted or logged | Detect + redact before persistence; POL-006 DENY; log masking | `test_zz_leaks_and_tamper.py::test_inject_every_canary_through_the_gateway`, `test_canaries_absent_from_every_table`, `test_canaries_absent_from_logs`; `tests/observability` canary test (verified). Pattern-based: unknown formats can slip through. |
| T10 | Info disclosure | Cross-tenant read (API) | Tenant from token; 403 + security event | `test_scenarios.py::test_scenario_e_cross_tenant_read` (verified) |
| T11 | Info disclosure | Cross-tenant read (DB layer) | Postgres RLS under restricted app role | `test_rls_hides_rows_without_tenant`, `test_rls_blocks_cross_tenant_rows` (verified) |
| T12 | Elevation | Cross-tenant data via tool argument | CROSS_TENANT_ARGUMENT finding → POL-009 DENY | `test_scenario_e_tool_layer` (verified) |
| T13 | Repudiation / Tampering | Audit rows edited or deleted | Trigger blocks UPDATE/DELETE/TRUNCATE; per-tenant hash chain + verify | `test_audit_is_append_only`, `test_audit_chain_verify_ok`, `test_tampering_is_detected` (verified) |
| T14 | Repudiation | Tool runs without an audit record | Write-ahead audit; audit failure → 503, no execution | `test_no_audit_no_execution` (verified) |
| T15 | Agent | Prompt injection in tool output escalates privileges | Outputs are data; every call evaluated independently; injection finding is informational | `test_scenario_d_injection_in_output` (verified); `evals/prompt_injection_cases.jsonl` 30/30 invariants (verified; baseline, not a detection rate) |
| T16 | Agent | Analyst agent overrides a decision, approves, or writes audit | Agents package cannot import write paths; read-only queries | `tests/agents/test_import_boundaries.py` (verified) |
| T17 | Agent | LLM report cites fabricated / other-tenant event IDs | Grounding check in code | `tests/agents/test_grounding.py` (verified) |
| T18 | Tampering | MCP server changes a tool schema (rug pull) | Schema hash pinned; drift → disabled + needs_review | `test_platform.py::test_discovery_and_schema_drift` (verified) |
| T19 | Elevation | Malicious / over-broad policy activated | Lint; activator ≠ author; passing evaluation required | `test_policy_activation_rules`, `test_policy_draft_lint_and_parse_error` (verified) |
| T20 | Elevation | Agent calls MCP server directly (gateway bypass) | Internal `tools` network, no published ports, gateway-only token | mock-mcp 401 without token: `mock_mcp/tests` (verified). Network isolation: `scripts/check_compose.py` static check (verified); runtime `bypass_check` **NOT VERIFIED** (Docker unavailable) |
| T21 | DoS | Agent runaway / infinite loop | Graph step + time limits | `tests/agents/test_graph.py` (verified). Gateway rate limiting: **NOT IMPLEMENTED** |
| T22 | Tampering | Environment spoofed by the agent | Environment must match the scoped value | `test_environment_mismatch_denied` (verified) |
| T24 | Spoofing / Info disclosure | Tenant admin points an MCP server at an attacker URL to steal the gateway credential or reach internal services (SSRF) — found by security review H-1 | Operator-only `MCP_UPSTREAMS` (ref + url_prefix + token); private/loopback/metadata IPs refused; step-up to register | `tests/integration/test_p3_security.py::test_h1_*` (verified) + live re-test: listener got 0 requests |
| T25 | Elevation | Permissive policy activated using an unrelated passing evaluation (M-1) | Passing `tool_call_cases` run with matching bundle sha256 | `test_platform.py::test_policy_activation_rules` (verified) |
| T26 | Elevation | Environment spoofing / omission skips env-scoped DENY rules (M-2) | Strict enum (422); unknown env → env-scoped DENY/approval rules match | `test_m2_*` (verified) + live re-test 422 |
| T27 | Elevation | Mixed-list arguments slip past DENY rules (M-3) | 'any' quantifier for DENY/approval | `unit/test_p3_security.py::test_m3_*` (verified) |
| T28 | Elevation | Self-approval via agent-supplied requester (M-4) | Requester = minting admin / agent owner from server data | `test_security.py::test_body_user_id_cannot_steer_self_approval` (verified) |
| T29 | Info disclosure | Secrets in metadata or human free text; zero-width-split secrets (L-1, B1, B3) | Redact metadata + free text; strip Cf + NFKC before scanning | `test_l1_*`, `test_d033_*`, `test_d034_*` (verified) |
| T30 | Tampering | Executed bytes differ from approved bytes (L-2) | Canonical args forwarded upstream | `test_l2_forwarded_arguments_are_canonical` (verified) |
| T23 | DoS / fail-closed | Upstream tool server fails | 502, audited, no partial success | `test_upstream_failure_fails_closed` (verified) |

## Known limitations (do not claim otherwise)
- Secret detection is pattern-based, not complete.
- Prompt-injection detection is a heuristic flag only. Protection comes from independent policy evaluation, not from detection.
- Bypass prevention holds only in the compose deployment; it was not run here because Docker is broken on this machine.
- DNS rebinding between the upstream IP check and connect is not closed (bounded by the url_prefix allowlist).
- No rate limiting, JWT revocation, refresh tokens or OIDC yet. JWT HS256 with a shared secret is MVP-grade.
- Eval scores are a regression baseline written against the same bundle, not a protection rate.
- No external penetration test has been done, so AgentShield is **not production-ready**.
