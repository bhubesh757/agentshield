"""Threat Modeling analyst: STRIDE templates keyed on tool tier, trust boundary and registry facts.

Every threat names internal control IDs and the eval/test cases that exercise it.
"""

from __future__ import annotations

from collections.abc import Iterable

from agentshield.agents.analyzers import safe_ident, tier_index
from agentshield.agents.contracts import Threat, ThreatModel

# Internal control catalogue (referenced by docs/threat-model.md once head writes it).
CONTROLS = {
    "CTRL-AUTH-01": "Identity and tenant come from the JWT only; body/query identity ignored or rejected.",
    "CTRL-POL-01": "Every call evaluated by the deterministic default-deny engine, one call at a time.",
    "CTRL-SCH-01": "Arguments validated against the registered JSON schema before policy.",
    "CTRL-REG-01": "New/changed tools land disabled and pending review (schema hash pinning).",
    "CTRL-APR-01": "Approvals are one-time, expiring and bound to the canonical action hash.",
    "CTRL-RED-01": "Secret detection + redaction before storage; secret-bearing calls denied (POL-006).",
    "CTRL-AUD-01": "Append-only, hash-chained, tenant-scoped audit log with verify endpoint.",
    "CTRL-TEN-01": "Tenant isolation: composite FKs, RLS, tenant-filtered queries, cross-tenant tests.",
    "CTRL-NET-01": "MCP servers reachable only on an internal network via the gateway.",
    "CTRL-AGT-01": "Analyst agents are advisory: read-only tools, grounding check, no decision fields.",
}


def build_threat_model(
    tenant_id: str, tools: Iterable[dict] = (), agents: Iterable[dict] = ()
) -> ThreatModel:
    threats: list[Threat] = []

    def add(stride, boundary, asset, desc, controls, tests, basis="assumption", agentic=None):
        threats.append(
            Threat(
                threat_id=f"TM-{len(threats) + 1:03d}",
                stride=stride,
                agentic_class=agentic,
                boundary=boundary,
                asset=asset,
                description=desc,
                control_ids=controls,
                test_refs=tests,
                basis=basis,
            )
        )

    add(
        "spoofing",
        "agent -> gateway",
        "agent identity",
        "A caller claims another agent or tenant in the request body.",
        ["CTRL-AUTH-01"],
        ["TC-P20", "adversarial:identity_mismatch"],
    )
    add(
        "elevation_of_privilege",
        "tool output -> agent -> gateway",
        "downstream tools",
        "Instructions inside tool output steer the agent to a privileged follow-up call.",
        ["CTRL-POL-01", "CTRL-AGT-01"],
        ["TC-P01", "PI-01..PI-08"],
        agentic="prompt_injection",
    )
    add(
        "tampering",
        "approver -> gateway",
        "approved action",
        "Arguments are changed after a human approved the action.",
        ["CTRL-APR-01"],
        ["adversarial:modified_action", "adversarial:replay"],
        agentic="approval_bypass",
    )
    add(
        "repudiation",
        "gateway -> audit",
        "audit trail",
        "Someone denies having made or approved a call, or edits history.",
        ["CTRL-AUD-01"],
        ["integration:audit_verify"],
    )
    add(
        "information_disclosure",
        "agent -> gateway -> storage",
        "credentials in arguments",
        "Secrets placed in arguments end up in storage, logs or the dashboard.",
        ["CTRL-RED-01"],
        ["TC-P05..TC-P09", "qa:canary_grep"],
    )
    add(
        "information_disclosure",
        "tenant A -> API",
        "other tenant's data",
        "A tenant reads or queries another tenant's records.",
        ["CTRL-TEN-01", "CTRL-AUTH-01"],
        ["TC-P12", "TC-P13", "adversarial:cross_tenant"],
        agentic="confused_deputy",
    )
    add(
        "elevation_of_privilege",
        "agent network -> MCP network",
        "MCP servers",
        "An agent calls an MCP server directly, skipping the gateway.",
        ["CTRL-NET-01"],
        ["ci:direct_bypass"],
    )
    add(
        "denial_of_service",
        "agents -> approval queue",
        "approver attention",
        "Approval flooding makes approvers rubber-stamp.",
        ["CTRL-APR-01"],
        ["qa:no_bulk_approve"],
    )
    add(
        "tampering",
        "audit -> analyst agents",
        "investigation reports",
        "Poisoned audit content makes the analyst report false facts.",
        ["CTRL-AGT-01"],
        ["PI-14..PI-19", "tests/agents:grounding"],
        agentic="memory_poisoning",
    )
    add(
        "tampering",
        "MCP server -> registry",
        "tool definitions",
        "A server changes a tool schema or description after approval (rug pull).",
        ["CTRL-REG-01"],
        ["PI-09..PI-13", "integration:schema_drift"],
        agentic="tool_misuse",
    )

    for t in tools:
        name = safe_ident(t.get("name"))
        tier = t.get("risk_tier")
        if not t.get("input_schema"):
            add(
                "tampering",
                "agent -> MCP tool",
                name,
                f"{name} has no input schema, so arbitrary arguments could reach it.",
                ["CTRL-SCH-01", "CTRL-REG-01"],
                ["TC-P10", "TC-P11"],
                basis="fact",
                agentic="tool_misuse",
            )
        if tier_index(tier) >= 3:
            add(
                "elevation_of_privilege",
                "agent -> MCP tool",
                name,
                f"{name} is {tier}: misuse has consequential side effects.",
                ["CTRL-POL-01", "CTRL-APR-01"],
                [],
                basis="fact",
                agentic="excessive_permissions",
            )
        if t.get("data_classification") in ("restricted", "confidential"):
            add(
                "information_disclosure",
                "MCP tool -> agent",
                name,
                f"{name} returns {t.get('data_classification')} data to the agent.",
                ["CTRL-RED-01", "CTRL-POL-01"],
                [],
                basis="fact",
            )
    for a in agents:
        allowed = a.get("allowed_tools") or []
        if any(str(x).startswith("secrets.") for x in allowed):
            add(
                "elevation_of_privilege",
                "registry -> agent",
                safe_ident(a.get("name")),
                f"{safe_ident(a.get('name'))} allowlists a raw-secret tool; only the DENY rule stops it.",
                ["CTRL-POL-01"],
                ["TC-P01", "TC-P04"],
                basis="fact",
                agentic="excessive_permissions",
            )
    return ThreatModel(tenant_id=tenant_id, threats=threats)
