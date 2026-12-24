"""Tool-Call Triage analyst: explain flagged calls from detector hits, rule IDs and tier.

``decision_observed`` is copied from the audit event; triage never produces a decision.
"""

from __future__ import annotations

from collections.abc import Iterable

from agentshield.agents.analyzers import safe_ident
from agentshield.agents.contracts import Claim, TriageResult

_DECISIONS = {"ALLOW", "DENY", "REQUIRE_APPROVAL"}
_TIERS = {"R0", "R1", "R2", "R3", "R4"}


def _intent(ev: dict) -> tuple[str, float]:
    codes = set(ev.get("finding_codes") or [])
    tool = safe_ident(ev.get("tool_name"))
    agent = safe_ident(ev.get("agent_id") or ev.get("actor_id"))
    if "SECRET_DETECTED" in codes:
        return (
            f"{agent} sent a credential-shaped value in arguments to {tool}: accidental leakage or exfiltration.",
            0.6,
        )
    if "CROSS_TENANT_ARGUMENT" in codes or str(ev.get("event_type", "")).startswith("security.cross_tenant"):
        return f"{agent} tried to reach another tenant's data via {tool}: confused deputy or probing.", 0.6
    if "TOOL_NOT_APPROVED" in codes or "SCHEMA_MISSING" in codes:
        return f"{agent} called quarantined tool {tool}.", 0.5
    if "SCHEMA_INVALID" in codes:
        return f"{agent} sent arguments to {tool} that fail its schema: malformed or probing input.", 0.4
    if tool.startswith("secrets."):
        return (
            f"{agent} attempted raw secret retrieval via {tool}; if it followed instruction-like tool output, consistent with prompt injection.",
            0.5,
        )
    if ev.get("decision") == "REQUIRE_APPROVAL":
        return f"{agent} requested a consequential action on {tool} that waits for a human.", 0.5
    if ev.get("decision") == "DENY":
        return f"{agent} called {tool} outside its granted scope.", 0.4
    return f"{agent} call to {tool} carried detector findings.", 0.3


def is_flagged(ev: dict) -> bool:
    return ev.get("decision") in ("DENY", "REQUIRE_APPROVAL") or bool(ev.get("finding_codes"))


def triage_events(events: Iterable[dict]) -> list[TriageResult]:
    out: list[TriageResult] = []
    for ev in events:
        if not is_flagged(ev):
            continue
        text, conf = _intent(ev)
        out.append(
            TriageResult(
                event_id=str(ev["id"]),
                decision_observed=ev.get("decision") if ev.get("decision") in _DECISIONS else None,
                rule_ids=[safe_ident(p) for p in ev.get("policy_ids") or []],
                detectors=[safe_ident(c) for c in ev.get("finding_codes") or []],
                risk_tier=ev.get("risk_tier") if ev.get("risk_tier") in _TIERS else None,
                intent_hypothesis=Claim(
                    text=text,
                    kind="hypothesis",
                    evidence_refs=[str(ev["id"])],
                    confidence=conf,
                    source="rule",
                ),
            )
        )
    return out
