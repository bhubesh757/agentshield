"""Offline decision API for evaluation runs (Sara). Same pipeline as the live gateway, no DB.

    decide_offline(bundle, *, agent, tool, envelope, caller_tenant) -> dict

bundle:   PolicyBundle from agentshield.policy.engine.load_bundle (or None -> DENY)
agent:    {"name", "allowed_tools": [...], "status": "active", "id"?} or None (unknown agent)
tool:     {"name", "input_schema", "risk_tier", "enabled", "review_status", "version"?, "target_field"?}
          or None (unknown tool)
envelope: {"tool_name", "arguments": {...}, "environment"}
caller_tenant: tenant slug/name/id string, or {"id","slug","name"} dict

Returns a Decision-like dict: decision, risk_tier, matched_rules[{id,effect,why}], policy_ids,
findings[{code,severity,message,evidence_ref,detector?}], finding_codes, reason, action_hash,
canonical_action (redacted), evaluated_rule_count, winning_rule_id, approval_ttl_seconds.
"""

from __future__ import annotations

from typing import Any

from agentshield.gateway.pipeline import decide
from agentshield.policy.models import PolicyBundle


def decide_offline(
    bundle: PolicyBundle | None,
    *,
    agent: dict[str, Any] | None,
    tool: dict[str, Any] | None,
    envelope: dict[str, Any],
    caller_tenant: str | dict[str, Any],
) -> dict[str, Any]:
    return decide(bundle, agent=agent, tool=tool, envelope=envelope, tenant=caller_tenant)


__all__ = ["decide_offline"]
