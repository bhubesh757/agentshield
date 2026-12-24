# Decisions (owner: Head of Teamio)

Full reasoning for each decision is in `discussions.log`, task P0-006. Every decision cites the reviews it came from.

| ID | Decision | Source | Status |
|---|---|---|---|
| D-001 | Single Python package `backend/agentshield` | Meera P0-001 | Approved |
| D-002 | Pure-Python deterministic policy engine; OPA deferred; no Rego claim | Meera, Kenji | Approved |
| D-003 | No Redis/Celery/OPA in MVP; in-process async + Postgres status rows | Meera, Kenji | Approved |
| D-004 | SECRET_DETECTED escalates to ≥ REQUIRE_APPROVAL in engine; seed policy POL-006 DENYs it | Meera vs Arjun → merged | Approved |
| D-005 | JWT bearer everywhere; fetch-based SSE; dev login; step-up token for approvals | Meera vs Leo → Meera | Approved |
| D-006 | Approval state machine; atomic consume; echo action_hash; no self-approval; re-evaluate at execute | Meera, Leo | Approved |
| D-007 | Policy activation: activator ≠ author and a passing evaluation run | Meera, Leo | Approved |
| D-008 | Slice order A→E→C→B→D→discovery/dashboard→agents; slice 1 uses real JSON-RPC | Arjun | Approved |
| D-009 | One mock-mcp service with 3 servers, internal network, gateway token | Arjun, Kenji | Approved |
| D-010 | Analyst roles = deterministic LangGraph analyzers + one optional narrate node; LLM default none | Sara | Approved |
| D-011 | Postgres-only DB tests; no SQLite stand-in for security tests | Kenji | Approved |
| D-012 | Positioning: open-source, self-hosted, laptop demo in 5 minutes | Arjun | Approved |
| D-013 | Dashboard stack (Vite/React/TS/Tailwind/Radix/React Flow/Recharts/CodeMirror) | Leo | Approved |
| D-014 | API contract frozen in docs/api-contract.md | Meera + Leo | Approved |
| D-015 | Local real Postgres via pgserver while Docker is broken | Head | Approved |
| D-016 | Approved execute returns ALLOW naming the approval | Arjun Q → Head | Approved |
| D-017 | Execute check order: tenant → hash (ACTION_MODIFIED) → replay → expiry → not approved → consume | Arjun Q → Head | Approved |
| D-018 | Cross-tenant query param → 403 + security.cross_tenant event | Arjun Q → Head | Approved |
| D-019 | Detector names + tool target_field from seed | Arjun | Approved |
| D-020 | No Docker purge/reset without the user's approval | Kenji → Head | Approved |
| D-021 | Trivy scan to CI backlog | Kenji | Backlog |
| D-022 | Dry-run call objects carry agent_name | Leo Q → Head | Approved |
| D-023 | Step-up token as Bearer on approval decision only | Leo Q → Head | Approved |
| D-024 | MCP upstreams are operator config (ref + url_prefix + token); no global token to tenant URLs; private IP block; step-up for registration | Security review H-1 | Approved |
| D-025 | Activation needs passing tool_call_cases run for the same bundle sha256 | Security review M-1 | Approved |
| D-026 | Environment is a strict enum; unknown → env-scoped DENY/approval rules match | Security review M-2 | Approved |
| D-027 | DENY/approval rules use 'any' list quantifier by default | Security review M-3 | Approved |
| D-028 | Requester identity from server data, not body | Security review M-4 | Approved |
| D-029..D-032 | Metadata redaction, canonical args upstream, response/body caps, safer dev defaults | Security review L-1..L-4 | Approved |
| D-033..D-035 | Redact human free text; detector strips zero-width + NFKC; cross-tenant investigation scope → 403 | Leo QA B1,B3,B4 | Approved |
| D-036 | Production bootstrap CLI (first tenant/admin/policy outside dev) | Kenji gap | Approved |
| D-037 | Per-process pgserver dir in tests | Kenji | Approved |
