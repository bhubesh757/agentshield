"""Deterministic policy engine. Pure functions, no I/O, no LLM.

Public API (stable; imported by agentshield.agents for evaluation runs):
    load_bundle(yaml_source: str) -> PolicyBundle          raises PolicyLoadError
    evaluate(bundle, ctx: PolicyContext) -> PolicyResult    never raises (fails closed to DENY)

Precedence: explicit DENY rule > R4 (tool tier or matched rule tier) > hard-deny finding >
REQUIRE_APPROVAL > ALLOW > default DENY. Findings/risk only escalate: SECRET_DETECTED and
PRODUCTION_WRITE turn an ALLOW into REQUIRE_APPROVAL (D-004); hard-deny findings
(models.HARD_DENY_FINDINGS) force DENY.

Rule matching: subjects ("*" or exact agent name), tools ("*", exact, or "ns.*"),
resource_scope.environment (list), when_findings (any listed code present), constraints
(every operator must pass). Constraint failure modes are fail-closed: an unknown operator,
bad regex or type error makes an ALLOW rule NOT match and a DENY/REQUIRE_APPROVAL rule match.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

import yaml

from agentshield.policy.models import (
    DECISIONS,
    ENVIRONMENTS,
    ESCALATE_TO_APPROVAL_FINDINGS,
    HARD_DENY_FINDINGS,
    MODIFIERS,
    OPERATORS,
    RESOURCE_SCOPE_KEYS,
    RISK_TIERS,
    RULE_FIELDS,
    MatchedRule,
    PolicyBundle,
    PolicyContext,
    PolicyLoadError,
    PolicyResult,
    Rule,
    max_tier,
)

__all__ = [
    "PolicyBundle",
    "PolicyContext",
    "PolicyLoadError",
    "PolicyResult",
    "evaluate",
    "load_bundle",
]

MAX_SOURCE_BYTES = 256 * 1024
MAX_RULES = 1000
MAX_REGEX_INPUT = 10_000
_MISSING = object()


# --------------------------------------------------------------------------- loading
def _reject_aliases(source: str) -> None:
    try:
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise PolicyLoadError("YAML aliases are not allowed in policy bundles")
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"invalid YAML: {exc}") from None


def _str_list(value: Any, field_name: str, rule_id: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise PolicyLoadError(f"rule {rule_id}: '{field_name}' must be a non-empty list of strings")
    return tuple(value)


def _load_rule(raw: Any, index: int) -> Rule:
    if not isinstance(raw, dict):
        raise PolicyLoadError(f"rule #{index} must be a mapping")
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise PolicyLoadError(f"rule #{index}: 'id' is required")
    effect = raw.get("effect")
    if effect not in DECISIONS:
        raise PolicyLoadError(f"rule {rule_id}: effect must be one of {', '.join(DECISIONS)}")
    subjects = _str_list(raw.get("subjects"), "subjects", rule_id)
    tools = _str_list(raw.get("tools"), "tools", rule_id)

    environments: tuple[str, ...] | None = None
    unknown_scope: list[str] = []
    scope = raw.get("resource_scope")
    if scope is not None:
        if not isinstance(scope, dict):
            raise PolicyLoadError(f"rule {rule_id}: resource_scope must be a mapping")
        for k in scope:
            if k not in RESOURCE_SCOPE_KEYS:
                unknown_scope.append(str(k))
        if "environment" in scope:
            environments = _str_list(scope["environment"], "resource_scope.environment", rule_id)

    when = raw.get("when_findings")
    when_findings: tuple[str, ...] = () if when is None else _str_list(when, "when_findings", rule_id)

    constraints_raw = raw.get("constraints") or {}
    if not isinstance(constraints_raw, dict):
        raise PolicyLoadError(f"rule {rule_id}: constraints must be a mapping of argument path -> operators")
    constraints: dict[str, dict[str, Any]] = {}
    compiled: dict[str, re.Pattern[str] | None] = {}
    for path, ops in constraints_raw.items():
        if not isinstance(path, str) or not isinstance(ops, dict) or not ops:
            raise PolicyLoadError(f"rule {rule_id}: constraint '{path}' must map to a non-empty operator mapping")
        constraints[path] = dict(ops)
        for op in ("regex", "not_regex"):
            if op in ops:
                key = f"{path}:{op}"
                try:
                    compiled[key] = re.compile(str(ops[op]))
                except re.error:
                    compiled[key] = None  # lint reports INVALID_REGEX; evaluation fails closed

    tier = raw.get("risk_tier")
    if tier is not None and tier not in RISK_TIERS:
        raise PolicyLoadError(f"rule {rule_id}: risk_tier must be one of {', '.join(RISK_TIERS)}")
    ttl = raw.get("approval_ttl_seconds")
    if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool) or not 30 <= ttl <= 86400):
        raise PolicyLoadError(f"rule {rule_id}: approval_ttl_seconds must be an integer in [30, 86400]")
    description = raw.get("description") or ""
    return Rule(
        id=rule_id.strip(),
        effect=effect,
        subjects=subjects,
        tools=tools,
        description=str(description),
        environments=environments,
        when_findings=when_findings,
        constraints=constraints,
        risk_tier=tier,
        approval_ttl_seconds=ttl,
        unknown_fields=tuple(sorted(str(k) for k in raw if k not in RULE_FIELDS)),
        unknown_scope_keys=tuple(unknown_scope),
        compiled_regex=compiled,
    )


def load_bundle(yaml_source: str) -> PolicyBundle:
    if not isinstance(yaml_source, str) or not yaml_source.strip():
        raise PolicyLoadError("policy source is empty")
    if len(yaml_source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise PolicyLoadError("policy source exceeds 256 KiB")
    _reject_aliases(yaml_source)
    try:
        doc = yaml.safe_load(yaml_source)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"invalid YAML: {exc}") from None
    if not isinstance(doc, dict):
        raise PolicyLoadError("policy bundle must be a mapping")
    rules_raw = doc.get("rules")
    if rules_raw is None:
        rules_raw = []
    if not isinstance(rules_raw, list):
        raise PolicyLoadError("'rules' must be a list")
    if len(rules_raw) > MAX_RULES:
        raise PolicyLoadError(f"too many rules (max {MAX_RULES})")
    default = doc.get("default")
    if default is not None and not isinstance(default, str):
        raise PolicyLoadError("'default' must be a string")
    rules = tuple(_load_rule(r, i) for i, r in enumerate(rules_raw))
    name = doc.get("name")
    return PolicyBundle(
        version=doc.get("version"),
        name=str(name) if name is not None else None,
        default=default,
        rules=rules,
        sha256="sha256:" + hashlib.sha256(yaml_source.encode("utf-8")).hexdigest(),
        source=yaml_source,
    )


# --------------------------------------------------------------------------- matching
def _tool_matches(pattern: str, tool: str | None) -> bool:
    if tool is None:
        return pattern == "*"
    if pattern == "*" or pattern == tool:
        return True
    return pattern.endswith(".*") and tool.startswith(pattern[:-1])


def _resolve(arguments: Any, path: str) -> Any:
    for prefix in ("args.", "arguments."):
        if path.startswith(prefix):
            path = path[len(prefix):]
            break
    cur = arguments
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


class _Unsupported(Exception):
    """Operator could not be evaluated (unknown op, type error, bad regex)."""


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _scalar_op(op: str, expected: Any, value: Any, regex: re.Pattern[str] | None) -> bool:
    if op == "eq":
        return bool(value == expected)
    if op == "ne":
        return bool(value != expected)
    if op in ("in", "not_in"):
        if not isinstance(expected, list):
            raise _Unsupported(op)
        return (value in expected) if op == "in" else (value not in expected)
    if op in ("prefix", "not_prefix", "suffix", "not_suffix"):
        if not isinstance(value, str) or not isinstance(expected, str):
            raise _Unsupported(op)
        hit = value.startswith(expected) if "prefix" in op else value.endswith(expected)
        return hit if not op.startswith("not_") else not hit
    if op in ("regex", "not_regex"):
        if regex is None or not isinstance(value, str) or len(value) > MAX_REGEX_INPUT:
            raise _Unsupported(op)
        hit = regex.search(value) is not None
        return hit if op == "regex" else not hit
    if op in ("max", "min"):
        if not _is_num(value) or not _is_num(expected):
            raise _Unsupported(op)
        return value <= expected if op == "max" else value >= expected
    raise _Unsupported(op)


def _constraint_holds(rule: Rule, path: str, ops: dict[str, Any], arguments: dict[str, Any]) -> bool:
    """True if every operator passes. Raises _Unsupported when it cannot be decided."""
    value = _resolve(arguments, path)
    # D-027: over a list, DENY / REQUIRE_APPROVAL match if ANY element hits; ALLOW needs ALL of them.
    quantifier = ops.get("match", "all" if rule.effect == "ALLOW" else "any")
    if quantifier not in ("all", "any"):
        raise _Unsupported("match")
    for op, expected in ops.items():
        if op in MODIFIERS:
            continue
        if op not in OPERATORS:
            raise _Unsupported(op)
        if op == "exists":
            if not isinstance(expected, bool):
                raise _Unsupported(op)
            if (value is not _MISSING) != expected:
                return False
            continue
        if value is _MISSING:
            return False
        if op in ("max_len", "min_len"):
            if not isinstance(value, (str, list)) or not _is_num(expected):
                raise _Unsupported(op)
            ok = len(value) <= expected if op == "max_len" else len(value) >= expected
            if not ok:
                return False
            continue
        regex = rule.compiled_regex.get(f"{path}:{op}")
        if isinstance(value, list) and op not in ("eq", "ne"):
            if not value:
                return False
            results = [_scalar_op(op, expected, v, regex) for v in value]
            ok = all(results) if quantifier == "all" else any(results)
        else:
            ok = _scalar_op(op, expected, value, regex)
        if not ok:
            return False
    return True


def _describe_constraint(path: str, ops: dict[str, Any]) -> str:
    parts = [f"{path} {op} {ops[op]!r}" for op in ops if op not in MODIFIERS]
    return ", ".join(parts)


def _match(rule: Rule, ctx: PolicyContext) -> str | None:
    """Return a 'why' string if the rule matches, else None."""
    if "*" not in rule.subjects and ctx.agent_name not in rule.subjects:
        return None
    if not any(_tool_matches(p, ctx.tool_name) for p in rule.tools):
        return None
    why = [f"tool={ctx.tool_name}"]
    if "*" not in rule.subjects:
        why.append(f"agent={ctx.agent_name}")
    if rule.environments is not None:
        if ctx.environment in ENVIRONMENTS:
            if ctx.environment not in rule.environments:
                return None
            why.append(f"environment={ctx.environment}")
        else:
            # D-026: a missing/unknown environment cannot prove the call is outside the rule's scope:
            # env-scoped DENY / REQUIRE_APPROVAL rules match (fail closed), env-scoped ALLOW rules do not.
            if rule.effect == "ALLOW":
                return None
            why.append("environment missing or unknown (fail closed)")
    if rule.unknown_scope_keys:
        # Unknown scope cannot be evaluated: ALLOW does not match, DENY/APPROVAL does.
        if rule.effect == "ALLOW":
            return None
        why.append("unrecognised resource_scope (fail closed)")
    if rule.when_findings:
        present = [c for c in rule.when_findings if c in ctx.finding_codes]
        if not present:
            return None
        why.append("finding=" + ",".join(present))
    args = ctx.arguments if isinstance(ctx.arguments, dict) else {}
    for path, ops in rule.constraints.items():
        try:
            if not _constraint_holds(rule, path, ops, args):
                return None
            why.append(_describe_constraint(path, ops))
        except _Unsupported:
            if rule.effect == "ALLOW":
                return None
            why.append(f"constraint on {path} could not be evaluated (fail closed)")
    return ", ".join(why)


# --------------------------------------------------------------------------- evaluation
def _deny(reason: str, count: int, tier: str = "R4", error: str | None = None) -> PolicyResult:
    return PolicyResult(
        decision="DENY",
        risk_tier=tier,
        matched_rules=(),
        policy_ids=(),
        reason=reason,
        evaluated_rule_count=count,
        error=error,
    )


def _rule_reason(rule: Rule) -> str:
    return f"{rule.id}: {rule.description}" if rule.description else f"{rule.id} ({rule.effect})"


def _evaluate(bundle: PolicyBundle, ctx: PolicyContext) -> PolicyResult:
    findings = frozenset(ctx.finding_codes or ())
    matched: list[tuple[Rule, str]] = []
    for rule in bundle.rules:
        why = _match(rule, ctx)
        if why is not None:
            matched.append((rule, why))
    count = len(bundle.rules)
    matched_out = tuple(MatchedRule(r.id, r.effect, w) for r, w in matched)
    tool_tier = ctx.tool_risk_tier if ctx.tool_risk_tier in RISK_TIERS else None

    deny = [r for r, _ in matched if r.effect == "DENY"]
    r4 = [r for r, _ in matched if r.risk_tier == "R4" and r.effect != "DENY"]
    approval = [r for r, _ in matched if r.effect == "REQUIRE_APPROVAL"]
    allow = [r for r, _ in matched if r.effect == "ALLOW"]
    hard = sorted(findings & HARD_DENY_FINDINGS)
    all_tiers = [r.risk_tier for r, _ in matched]

    def result(decision: str, winner: Rule | None, reason: str, tier: str | None, same_effect: list[Rule]) -> PolicyResult:
        ids: list[str] = []
        if winner is not None:
            ids.append(winner.id)
            ids.extend(r.id for r in same_effect if r.id != winner.id)
        return PolicyResult(
            decision=decision,
            risk_tier=tier or "R4",
            matched_rules=matched_out,
            policy_ids=tuple(ids),
            reason=reason,
            evaluated_rule_count=count,
            winning_rule_id=winner.id if winner else None,
            approval_ttl_seconds=winner.approval_ttl_seconds if winner and decision == "REQUIRE_APPROVAL" else None,
        )

    if deny:
        w = deny[0]
        return result("DENY", w, _rule_reason(w), max_tier(tool_tier, *[r.risk_tier for r in deny]) or tool_tier, deny)
    if tool_tier == "R4":
        return result("DENY", None, f"Tool {ctx.tool_name} is risk tier R4 (prohibited); denied regardless of rules.", "R4", [])
    if r4:
        w = r4[0]
        return result("DENY", w, f"{w.id} carries risk tier R4 (prohibited); denied regardless of its effect.", "R4", r4)
    if hard:
        return result("DENY", None, "Blocked by finding " + ", ".join(hard) + " (fail closed).", max_tier(tool_tier, *all_tiers) or "R4", [])
    if approval:
        w = approval[0]
        return result("REQUIRE_APPROVAL", w, _rule_reason(w), max_tier(tool_tier, *[r.risk_tier for r in approval]), approval)
    if allow:
        w = allow[0]
        escalators = sorted(findings & ESCALATE_TO_APPROVAL_FINDINGS)
        tier = max_tier(tool_tier, *[r.risk_tier for r in allow])
        if escalators:
            res = result(
                "REQUIRE_APPROVAL", w,
                f"{w.id} would allow, but finding {', '.join(escalators)} escalates to human approval.",
                max_tier(tier, "R3"), allow,
            )
            return res
        return result("ALLOW", w, _rule_reason(w), tier, allow)
    return result("DENY", None, "No rule matched; default deny.", tool_tier or "R4", [])


def evaluate(bundle: PolicyBundle | None, ctx: PolicyContext) -> PolicyResult:
    """Evaluate a call. Never raises: any internal error yields DENY (fail closed)."""
    if bundle is None:
        return _deny("No active policy bundle; default deny.", 0, error="NO_ACTIVE_POLICY")
    try:
        return _evaluate(bundle, ctx)
    except Exception as exc:  # noqa: BLE001 - fail closed on any evaluator bug
        return _deny("Policy engine error; failing closed.", len(getattr(bundle, "rules", ()) or ()),
                     error=f"ENGINE_ERROR:{type(exc).__name__}")
