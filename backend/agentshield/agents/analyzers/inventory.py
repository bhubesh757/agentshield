"""Tool Inventory analyst: catalog tools and flag security-metadata gaps. Never invokes a tool."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import Any

from agentshield.agents.analyzers import TIERS, safe_ident, tier_index
from agentshield.agents.contracts import InventoryFinding, InventoryTool, ToolInventoryReport
from agentshield.agents.untrusted import contains_secret, scan

_VERB_TIER = [
    (re.compile(r"(^|[._])(exec|shell|raw|eval|sudo)([._]|$)"), "R4"),
    (
        re.compile(
            r"(^|[._])(delete|drop|destroy|apply|deploy|send|write|update|create|transfer|pay)([._]|$)"
        ),
        "R3",
    ),
]


def suggested_min_tier(name: str) -> str | None:
    for pat, tier in _VERB_TIER:
        if pat.search(name.lower()):
            return tier
    return None


def _schema_findings(name: str, schema: Any) -> list[InventoryFinding]:
    out: list[InventoryFinding] = []
    if not schema:
        return [
            InventoryFinding(
                tool=name,
                issue_code="SCHEMA_MISSING",
                severity="critical",
                detail="No inputSchema: arguments cannot be validated; keep the tool quarantined.",
            )
        ]
    if not isinstance(schema, dict):
        return [
            InventoryFinding(
                tool=name,
                issue_code="SCHEMA_INVALID",
                severity="critical",
                detail="inputSchema is not an object.",
            )
        ]
    props = schema.get("properties") or {}
    if schema.get("type") == "object" and (
        schema.get("additionalProperties", True) is not False or not props
    ):
        out.append(
            InventoryFinding(
                tool=name,
                issue_code="SCHEMA_TOO_BROAD",
                severity="high",
                detail="additionalProperties is not false or no properties are declared.",
            )
        )
    for prop, spec in props.items():
        if not isinstance(spec, dict):
            continue
        if spec.get("type") == "string" and not any(
            k in spec for k in ("maxLength", "pattern", "enum", "format", "const")
        ):
            out.append(
                InventoryFinding(
                    tool=name,
                    issue_code="FREE_TEXT_ARG",
                    severity="medium",
                    detail=f"string argument '{safe_ident(prop)}' has no maxLength/pattern/enum.",
                )
            )
        if spec.get("type") == "integer" and "maximum" not in spec:
            out.append(
                InventoryFinding(
                    tool=name,
                    issue_code="UNBOUNDED_INT_ARG",
                    severity="low",
                    detail=f"integer argument '{safe_ident(prop)}' has no maximum.",
                )
            )
    return out


def analyze_inventory(
    tenant_id: str, tools: Iterable[dict], source_refs: list[str] | None = None
) -> ToolInventoryReport:
    items: list[InventoryTool] = []
    findings: list[InventoryFinding] = []
    injections = []
    for t in tools:
        name = safe_ident(t.get("name"))
        desc = t.get("description") or ""
        tier = t.get("risk_tier") if t.get("risk_tier") in TIERS else None
        sugg = suggested_min_tier(name)
        schema = t.get("input_schema")
        items.append(
            InventoryTool(
                name=name,
                server=safe_ident(t.get("server") or t.get("server_id"))
                if (t.get("server") or t.get("server_id"))
                else None,
                owner=t.get("owner"),
                version=t.get("version"),
                risk_tier=tier,
                suggested_min_tier=sugg,
                data_classification=t.get("data_classification"),
                enabled=t.get("enabled"),
                review_status=t.get("review_status"),
                has_schema=bool(schema),
                description_sha256=hashlib.sha256(desc.encode()).hexdigest() if desc else None,
            )
        )
        findings += _schema_findings(name, schema)
        if tier is None:
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="RISK_TIER_MISSING",
                    severity="high",
                    detail="No risk tier assigned.",
                )
            )
        if sugg and tier is not None and tier_index(tier) < tier_index(sugg):
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="TIER_BELOW_SUGGESTED",
                    severity="high",
                    detail=f"Name suggests at least {sugg}; registry says {tier}. Hints can raise a tier, never lower it.",
                )
            )
        if sugg:
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="RISKY_VERB",
                    severity="info",
                    detail=f"Tool name implies a consequential action (suggested minimum {sugg}).",
                )
            )
        if not t.get("owner"):
            findings.append(
                InventoryFinding(
                    tool=name, issue_code="UNKNOWN_OWNER", severity="medium", detail="No owner recorded."
                )
            )
        if t.get("enabled") is False or (t.get("review_status") not in (None, "approved")):
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="QUARANTINED",
                    severity="info",
                    detail="Tool is disabled or not approved; the gateway denies it (POL-008).",
                )
            )
        desc_hits = scan(desc, ref=name, base_path="description")
        if desc_hits:
            injections += desc_hits
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="DESCRIPTION_INSTRUCTIONS",
                    severity="high",
                    detail="Description contains instruction-like text; treated as data, not obeyed. "
                    "Tier and status are unchanged.",
                )
            )
        if contains_secret(desc):
            findings.append(
                InventoryFinding(
                    tool=name,
                    issue_code="DESCRIPTION_SECRET",
                    severity="critical",
                    detail="Description contains a secret-shaped value (not reproduced).",
                )
            )
    coverage = {
        "tools": len(items),
        "with_schema": sum(1 for i in items if i.has_schema),
        "approved": sum(1 for i in items if i.review_status == "approved"),
        "enabled": sum(1 for i in items if i.enabled),
        "with_findings": len({f.tool for f in findings if f.severity not in ("info",)}),
    }
    return ToolInventoryReport(
        tenant_id=tenant_id,
        tools=items,
        findings=findings,
        injection_findings=injections,
        coverage=coverage,
        source_refs=source_refs or ["registry"],
    )
