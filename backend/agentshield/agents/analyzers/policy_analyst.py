"""Policy Analyst: review a policy bundle (data) against the inventory. Drafts only; never activates."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable
from typing import Any

import yaml

from agentshield.agents.analyzers import safe_ident
from agentshield.agents.contracts import DraftRule, PolicyIssue, PolicyReview

EFFECTS = {"ALLOW", "DENY", "REQUIRE_APPROVAL"}


def _matches(patterns: list[str], name: str) -> bool:
    return any(p == "*" or p == name or fnmatch.fnmatchcase(name, p) for p in patterns)


def _envs(rule: dict) -> set[str] | None:
    scope = rule.get("resource_scope") or {}
    env = scope.get("environment")
    return set(env) if env else None


def _unconditional(rule: dict) -> bool:
    return not rule.get("when_findings") and not rule.get("constraints")


def review_policy(
    tenant_id: str, bundle: str | dict, tools: Iterable[dict] = (), agents: Iterable[dict] = ()
) -> PolicyReview:
    data: dict[str, Any] = yaml.safe_load(bundle) if isinstance(bundle, str) else bundle
    rules: list[dict] = list(data.get("rules") or [])
    tools = list(tools)
    agents = list(agents)
    conflicts: list[PolicyIssue] = []
    gaps: list[PolicyIssue] = []
    drafts: list[DraftRule] = []

    if str(data.get("default", "")).upper() != "DENY":
        gaps.append(
            PolicyIssue(
                code="MISSING_DEFAULT_DENY",
                severity="critical",
                rule_ids=[],
                detail="Bundle default is not DENY; unmatched calls would not fail closed.",
            )
        )
    seen: dict[str, int] = {}
    for r in rules:
        rid = str(r.get("id") or "")
        if not rid:
            gaps.append(
                PolicyIssue(code="RULE_WITHOUT_ID", severity="high", rule_ids=[], detail="A rule has no id.")
            )
        seen[rid] = seen.get(rid, 0) + 1
        if r.get("effect") not in EFFECTS:
            gaps.append(
                PolicyIssue(
                    code="UNKNOWN_EFFECT",
                    severity="high",
                    rule_ids=[rid],
                    detail="Effect is not ALLOW/DENY/REQUIRE_APPROVAL.",
                )
            )
        subj, tls = r.get("subjects") or [], r.get("tools") or []
        if r.get("effect") == "ALLOW":
            if "*" in subj or any(t == "*" or "*" in t for t in tls):
                gaps.append(
                    PolicyIssue(
                        code="WILDCARD_ALLOW",
                        severity="high",
                        rule_ids=[rid],
                        detail="ALLOW rule uses a wildcard subject or tool; prefer narrow rules.",
                    )
                )
            if any(_matches(tls, "secrets.get_raw") or t.startswith("secrets.") for t in tls):
                conflicts.append(
                    PolicyIssue(
                        code="ALLOW_SECRETS",
                        severity="critical",
                        rule_ids=[rid],
                        detail="ALLOW covers raw secret retrieval.",
                    )
                )
            for t in tools:
                if t.get("risk_tier") == "R4" and _matches(tls, str(t.get("name"))):
                    conflicts.append(
                        PolicyIssue(
                            code="ALLOW_ON_R4_TOOL",
                            severity="critical",
                            rule_ids=[rid],
                            detail=f"ALLOW matches R4 tool {safe_ident(t.get('name'))}; precedence makes it DENY anyway, so the rule is dead or misleading.",
                        )
                    )
        if r.get("effect") == "REQUIRE_APPROVAL" and not r.get("approval_ttl_seconds"):
            gaps.append(
                PolicyIssue(
                    code="APPROVAL_TTL_DEFAULTED",
                    severity="low",
                    rule_ids=[rid],
                    detail="No approval_ttl_seconds; engine default TTL applies.",
                )
            )
        known = {str(t.get("name")) for t in tools}
        for t in tls:
            if t != "*" and "*" not in t and known and t not in known:
                gaps.append(
                    PolicyIssue(
                        code="RULE_UNKNOWN_TOOL",
                        severity="low",
                        rule_ids=[rid],
                        detail=f"Rule names tool {safe_ident(t)} which is not in the inventory.",
                    )
                )
    for rid, n in seen.items():
        if rid and n > 1:
            conflicts.append(
                PolicyIssue(
                    code="DUPLICATE_RULE_ID", severity="high", rule_ids=[rid], detail=f"id used {n} times."
                )
            )

    # Overlapping unconditional rules with different effects: explain precedence.
    for i, a in enumerate(rules):
        for b in rules[i + 1 :]:
            if a.get("effect") == b.get("effect") or not (_unconditional(a) and _unconditional(b)):
                continue
            subj_overlap = (
                "*" in (a.get("subjects") or [])
                or "*" in (b.get("subjects") or [])
                or set(a.get("subjects") or []) & set(b.get("subjects") or [])
            )
            ta, tb = a.get("tools") or [], b.get("tools") or []
            tool_overlap = any(_matches(ta, t) for t in tb) or any(_matches(tb, t) for t in ta)
            ea, eb = _envs(a), _envs(b)
            env_overlap = ea is None or eb is None or bool(ea & eb)
            if subj_overlap and tool_overlap and env_overlap:
                conflicts.append(
                    PolicyIssue(
                        code="OVERLAPPING_EFFECTS",
                        severity="medium",
                        rule_ids=[a.get("id"), b.get("id")],
                        detail="Rules overlap with different effects; precedence DENY > R4 > REQUIRE_APPROVAL > ALLOW decides.",
                    )
                )

    # Allowlist vs policy, and tools nobody can ever use.
    allow_rules = [r for r in rules if r.get("effect") in ("ALLOW", "REQUIRE_APPROVAL")]
    for ag in agents:
        name = str(ag.get("name"))
        for tool in ag.get("allowed_tools") or []:
            denied = [
                r.get("id")
                for r in rules
                if r.get("effect") == "DENY"
                and _unconditional(r)
                and _matches(r.get("subjects") or [], name)
                and _matches(r.get("tools") or [], tool)
            ]
            if denied:
                gaps.append(
                    PolicyIssue(
                        code="ALLOWLIST_CONTRADICTS_POLICY",
                        severity="info",
                        rule_ids=denied,
                        detail=f"{safe_ident(name)} allowlists {safe_ident(tool)} but a DENY rule always wins; remove it from the allowlist.",
                    )
                )
                continue
            if not any(
                _matches(r.get("subjects") or [], name) and _matches(r.get("tools") or [], tool)
                for r in allow_rules
            ):
                gaps.append(
                    PolicyIssue(
                        code="ALLOWLISTED_BUT_NO_RULE",
                        severity="low",
                        rule_ids=[],
                        detail=f"{safe_ident(name)} allowlists {safe_ident(tool)} but no ALLOW/REQUIRE_APPROVAL rule covers it (default deny).",
                    )
                )
                tinfo = next((t for t in tools if t.get("name") == tool), {})
                if tinfo.get("risk_tier") != "R4" and not str(tool).startswith("secrets."):
                    drafts.append(
                        DraftRule(
                            rule={
                                "id": f"DRAFT-{len(drafts) + 1:03d}",
                                "effect": "REQUIRE_APPROVAL",
                                "subjects": [name],
                                "tools": [tool],
                                "resource_scope": {"environment": ["dev", "staging"]},
                                "risk_tier": tinfo.get("risk_tier", "R2"),
                                "approval_ttl_seconds": 900,
                            },
                            rationale="Narrow draft so the allowlisted use is reviewable instead of silently denied. Human review required.",
                            test_case_hint=f"{name} -> {tool} in staging expects REQUIRE_APPROVAL; production expects DENY.",
                        )
                    )
    return PolicyReview(
        tenant_id=tenant_id,
        bundle_name=data.get("name"),
        bundle_version=str(data.get("version")) if data.get("version") is not None else None,
        conflicts=conflicts,
        gaps=gaps,
        draft_rules=drafts,
    )
