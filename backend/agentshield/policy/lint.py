"""Policy linter. Any finding with severity "error" blocks activation.

lint_bundle(bundle, tools=None) -> list[LintFinding]
`tools` is an optional {tool_name: risk_tier} map used to flag ALLOW on R4 tools.
"""

from __future__ import annotations

from collections import Counter

from agentshield.policy.engine import _tool_matches
from agentshield.policy.models import ENVIRONMENTS, MODIFIERS, OPERATORS, LintFinding, PolicyBundle


def lint_bundle(bundle: PolicyBundle, tools: dict[str, str] | None = None) -> list[LintFinding]:
    out: list[LintFinding] = []
    if bundle.default is None:
        out.append(LintFinding("MISSING_DEFAULT", "warning", "No 'default' set; the engine treats it as DENY. Write 'default: DENY'."))
    elif bundle.default != "DENY":
        out.append(LintFinding("DEFAULT_NOT_DENY", "error", f"default is {bundle.default!r}; only DENY is allowed (default deny)."))
    if not bundle.rules:
        out.append(LintFinding("EMPTY_BUNDLE", "warning", "Bundle has no rules; every call will be denied."))

    for rule_id, n in Counter(r.id for r in bundle.rules).items():
        if n > 1:
            out.append(LintFinding("DUPLICATE_RULE_ID", "error", f"Rule id {rule_id} is used {n} times.", rule_id))

    for r in bundle.rules:
        if r.effect == "ALLOW":
            if "*" in r.subjects:
                out.append(LintFinding("WILDCARD_ALLOW", "error", "ALLOW rule applies to every agent (subjects '*').", r.id))
            if "*" in r.tools:
                out.append(LintFinding("WILDCARD_ALLOW", "error", "ALLOW rule applies to every tool (tools '*').", r.id))
            elif any(t.endswith(".*") for t in r.tools):
                out.append(LintFinding("WILDCARD_TOOL_ALLOW", "warning", "ALLOW rule uses a namespace wildcard; new tools in it are allowed automatically.", r.id))
            if r.risk_tier == "R4":
                out.append(LintFinding("ALLOW_ON_R4", "error", "ALLOW rule declares risk tier R4 (prohibited).", r.id))
            if tools:
                r4 = sorted(name for name, tier in tools.items() if tier == "R4" and any(_tool_matches(p, name) for p in r.tools))
                if r4:
                    out.append(LintFinding("ALLOW_ON_R4", "error", f"ALLOW rule covers R4 tool(s): {', '.join(r4)}.", r.id))
            if r.when_findings:
                out.append(LintFinding("ALLOW_ON_FINDING", "warning", "ALLOW rule keyed on findings; findings should only escalate.", r.id))
        for f in r.unknown_fields:
            out.append(LintFinding("UNKNOWN_FIELD", "warning", f"Unknown rule field '{f}' is ignored.", r.id))
        for k in r.unknown_scope_keys:
            out.append(LintFinding("UNKNOWN_RESOURCE_SCOPE", "error", f"Unknown resource_scope key '{k}' (fails closed at evaluation).", r.id))
        for env in r.environments or ():
            if env not in ENVIRONMENTS:
                out.append(LintFinding("UNKNOWN_ENVIRONMENT", "warning", f"Environment '{env}' is not one of {', '.join(ENVIRONMENTS)}.", r.id))
        for path, ops in r.constraints.items():
            for op in ops:
                if op not in OPERATORS and op not in MODIFIERS:
                    out.append(LintFinding("UNKNOWN_OPERATOR", "error", f"Constraint '{path}' uses unknown operator '{op}'.", r.id))
            if ops.get("match", "all") not in ("all", "any"):
                out.append(LintFinding("UNKNOWN_OPERATOR", "error", f"Constraint '{path}': match must be all|any.", r.id))
            elif ops.get("match") == "all" and r.effect != "ALLOW":
                # D-027: 'all' on a DENY/REQUIRE_APPROVAL rule lets one benign list element hide a bad one.
                out.append(LintFinding("MATCH_ALL_ON_DENY", "warning",
                                       f"Constraint '{path}': match: all on a {r.effect} rule misses mixed lists "
                                       "(default for this effect is 'any').", r.id))
            for op in ("regex", "not_regex"):
                if op in ops and r.compiled_regex.get(f"{path}:{op}") is None:
                    out.append(LintFinding("INVALID_REGEX", "error", f"Constraint '{path}' has an invalid {op}.", r.id))
        if r.effect == "REQUIRE_APPROVAL" and r.approval_ttl_seconds is None:
            out.append(LintFinding("APPROVAL_TTL_DEFAULT", "warning", "No approval_ttl_seconds; the server default TTL applies.", r.id))
    return out


def has_errors(findings: list[LintFinding]) -> bool:
    return any(f.severity == "error" for f in findings)
