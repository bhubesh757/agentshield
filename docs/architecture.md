# AgentShield architecture

Decisions referenced as D-xxx live in `team_logs/decisions.md`; the reasoning is in `team_logs/discussions.log`.

## Principle
Agents may reason about security; the gateway, identity layer and deterministic policy engine enforce it.
No LLM output is ever an input to ALLOW / DENY / REQUIRE_APPROVAL (D-002, D-010).

## Components
```mermaid
flowchart LR
  subgraph edge[edge network]
    AG[AI agent / demo-agent] -->|Bearer agent JWT| API
    UI[Dashboard - nginx] -->|Bearer user JWT, /v1| API
  end
  subgraph core[AgentShield API - backend/agentshield]
    API[FastAPI routes] --> AUTH[auth: JWT, roles, step-up]
    API --> GW[gateway: normalize, action hash, schema, allowlist]
    GW --> DET[detectors: secrets, injection]
    GW --> POL[policy engine: pure, default deny]
    GW --> APR[approvals: one-time, expiring, hash-bound]
    GW --> MCPC[MCP client: JSON-RPC tools/call]
    API --> AUD[audit writer: append-only, hash chain]
    AUD --> BUS[in-process SSE bus]
    API --> AGT[analyst agents - LangGraph, read-only, advisory]
  end
  subgraph data[data network - internal]
    PG[(PostgreSQL 16)]
  end
  subgraph tools[tools network - internal, no published ports]
    MCP[mock-mcp: projects / infra / workspace]
  end
  AUD --> PG
  APR --> PG
  AGT -->|tenant-scoped SELECT only| PG
  MCPC -->|gateway-only token| MCP
```

## Tool-call lifecycle (POST /v1/tool-calls/execute)
1. Authenticate the agent JWT; tenant and agent come from the token only (D-005).
2. Resolve agent and tool from the tenant's registry; unknown / disabled / unreviewed tool → finding → DENY.
3. Validate arguments against the tool's JSON schema; compute the canonical action hash over the pre-redaction action.
4. Detectors add findings (SECRET_DETECTED, CROSS_TENANT_ARGUMENT, PRODUCTION_WRITE, TOOL_NOT_ALLOWED...).
5. Policy engine: DENY > R4 > REQUIRE_APPROVAL > ALLOW > default DENY. Findings can only escalate (D-004).
6. Write-ahead audit (redacted). No audit row → no execution.
7. REQUIRE_APPROVAL → approval row (pending, expiring). Approver steps up, echoes the hash; the call is re-submitted with `approval_id`, the hash is recomputed and the approval consumed atomically (D-006).
8. ALLOW → JSON-RPC `tools/call` to the MCP server with the gateway-only token; output scanned, redacted and audited.

## Agent team (advisory)
LangGraph graphs whose analyst roles are deterministic analyzers with one optional narrate node (Ollama or none).
A grounding check in code rejects any claim citing an event ID outside the tenant's evidence set (D-010).

## Deployment
See `docs/deployment.md` (Kenji). Postgres and mock-mcp have no published ports; only the API sits on both the edge and the tools network, so the gateway is the only route to protected tools in the compose deployment.
