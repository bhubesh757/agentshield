"""Policy data types. Stable public API (Sara's evaluation runner imports these)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

DECISIONS = ("ALLOW", "DENY", "REQUIRE_APPROVAL")
RISK_TIERS = ("R0", "R1", "R2", "R3", "R4")
ENVIRONMENTS = ("dev", "staging", "production")

# Constraint operators. `match: all|any` is a modifier for list-valued arguments (default all).
OPERATORS = frozenset(
    {
        "eq", "ne", "in", "not_in", "prefix", "not_prefix", "suffix", "not_suffix",
        "regex", "not_regex", "max", "min", "max_len", "min_len", "exists",
    }
)
MODIFIERS = frozenset({"match"})
RULE_FIELDS = frozenset(
    {
        "id", "description", "effect", "subjects", "tools", "resource_scope", "when_findings",
        "constraints", "risk_tier", "approval_ttl_seconds",
    }
)
RESOURCE_SCOPE_KEYS = frozenset({"environment"})

# Findings that force DENY whatever the rules say (fail closed). Risk/findings only escalate.
HARD_DENY_FINDINGS = frozenset(
    {
        "UNKNOWN_AGENT", "AGENT_DISABLED", "UNKNOWN_TOOL", "TOOL_NOT_APPROVED", "SCHEMA_MISSING",
        "SCHEMA_INVALID", "TOOL_NOT_ALLOWED", "CROSS_TENANT_ARGUMENT", "ENVIRONMENT_MISMATCH",
        "NO_ACTIVE_POLICY", "ENGINE_ERROR", "CANONICALIZATION_FAILED",
    }
)
# Findings that turn an ALLOW into at least REQUIRE_APPROVAL (D-004).
ESCALATE_TO_APPROVAL_FINDINGS = frozenset({"SECRET_DETECTED", "PRODUCTION_WRITE"})


class PolicyLoadError(ValueError):
    pass


def tier_rank(tier: str | None) -> int:
    return RISK_TIERS.index(tier) if tier in RISK_TIERS else -1


def max_tier(*tiers: str | None) -> str | None:
    known = [t for t in tiers if t in RISK_TIERS]
    return max(known, key=tier_rank) if known else None


@dataclass(frozen=True)
class Rule:
    id: str
    effect: str
    subjects: tuple[str, ...]
    tools: tuple[str, ...]
    description: str = ""
    environments: tuple[str, ...] | None = None
    when_findings: tuple[str, ...] = ()
    constraints: dict[str, dict[str, Any]] = field(default_factory=dict)
    risk_tier: str | None = None
    approval_ttl_seconds: int | None = None
    unknown_fields: tuple[str, ...] = ()
    unknown_scope_keys: tuple[str, ...] = ()
    compiled_regex: dict[str, re.Pattern[str] | None] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class PolicyBundle:
    version: Any
    name: str | None
    default: str | None  # as written; the engine always defaults to DENY
    rules: tuple[Rule, ...]
    sha256: str
    source: str = field(repr=False, default="")

    @property
    def rule_ids(self) -> list[str]:
        return [r.id for r in self.rules]


@dataclass(frozen=True)
class PolicyContext:
    agent_name: str | None
    tool_name: str | None
    tool_risk_tier: str | None
    environment: str | None
    arguments: dict[str, Any] = field(default_factory=dict)
    finding_codes: frozenset[str] | tuple[str, ...] = ()


@dataclass(frozen=True)
class MatchedRule:
    id: str
    effect: str
    why: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "effect": self.effect, "why": self.why}


@dataclass(frozen=True)
class PolicyResult:
    decision: str
    risk_tier: str
    matched_rules: tuple[MatchedRule, ...]
    policy_ids: tuple[str, ...]
    reason: str
    evaluated_rule_count: int
    winning_rule_id: str | None = None
    approval_ttl_seconds: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "risk_tier": self.risk_tier,
            "matched_rules": [m.to_dict() for m in self.matched_rules],
            "policy_ids": list(self.policy_ids),
            "reason": self.reason,
            "evaluated_rule_count": self.evaluated_rule_count,
            "winning_rule_id": self.winning_rule_id,
            "approval_ttl_seconds": self.approval_ttl_seconds,
        }


@dataclass(frozen=True)
class LintFinding:
    code: str
    severity: str  # error | warning
    message: str
    rule_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity, "message": self.message, "rule_id": self.rule_id}
