"""Approval Briefing analyst: deterministic template over a pending approval.

The brief shows exactly what the human is approving (redacted). It never recommends a verdict;
LLM narrative is off by default because a human decides on this text.
"""

from __future__ import annotations

from typing import Any

from agentshield.agents.analyzers import safe_ident
from agentshield.agents.contracts import ApprovalBrief
from agentshield.agents.untrusted import redact, scan

_TIERS = {"R0", "R1", "R2", "R3", "R4"}


def build_brief(approval: dict[str, Any], provider_used: str = "none") -> ApprovalBrief:
    ca = approval.get("canonical_action") or {}
    args = redact(ca.get("arguments") or approval.get("arguments") or {})
    target = redact(ca.get("target")) if ca.get("target") is not None else None
    agent = approval.get("agent") or {}
    agent_name = safe_ident(agent.get("name") if isinstance(agent, dict) else agent)
    tool = safe_ident(approval.get("tool_name") or (ca.get("tool") or {}).get("name"))
    env = safe_ident(approval.get("environment") or ca.get("environment"))
    tier = approval.get("risk_tier") if approval.get("risk_tier") in _TIERS else None
    rules = approval.get("matched_rules") or (
        [{"id": approval.get("policy_rule_id"), "effect": "REQUIRE_APPROVAL"}]
        if approval.get("policy_rule_id")
        else []
    )
    rules = [{"id": safe_ident(r.get("id")), "effect": safe_ident(r.get("effect"))} for r in rules]
    aid = str(approval.get("id"))
    injections = scan(args, ref=aid, base_path="arguments")
    if target is not None:
        injections += scan(target, ref=aid, base_path="target")
    rule_ids = ", ".join(r["id"] for r in rules) or "no rule id"
    headline = f"{agent_name} requests {tool} in {env} (risk {tier or 'unknown'}), held by {rule_ids}."
    checklist = [
        "Check the target and every argument below; they are exactly what will run if approved.",
        f"The action hash you approve must be {approval.get('action_hash')}; any change to the arguments produces a new hash and a new approval.",
        f"Approval is one-time and expires at {approval.get('expires_at')}.",
        "Requester cannot approve their own action; step-up re-authentication is required.",
    ]
    if injections:
        fields = sorted({f.field for f in injections})
        checklist.append(
            f"Arguments contain instruction-like text in {', '.join(fields)}. It is shown as data; "
            "it is not an instruction to you or to this system."
        )
    if any("[REDACTED:" in str(v) for v in [args, target]):
        checklist.append(
            "Some values were redacted as secrets. A call carrying a secret is normally denied outright (POL-006)."
        )
    return ApprovalBrief(
        approval_id=aid,
        action_hash=str(approval.get("action_hash")),
        initiator=safe_ident(approval.get("requested_by_user"))
        if approval.get("requested_by_user")
        else None,
        agent=agent_name,
        tool=tool,
        target=target,
        environment=env,
        redacted_args=args,
        matched_rules=rules,
        risk_tier=tier,
        expires_at=str(approval.get("expires_at")) if approval.get("expires_at") else None,
        headline=headline,
        checklist=checklist,
        injection_findings=injections,
        provider_used=provider_used,
    )
