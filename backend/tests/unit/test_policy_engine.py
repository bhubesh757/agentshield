from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.policy import PolicyContext, PolicyLoadError, evaluate, lint_bundle, load_bundle
from agentshield.policy.models import PolicyBundle

REPO = Path(__file__).resolve().parents[3]
DEFAULT = (REPO / "policies" / "default.yaml").read_text()


def ctx(agent="a", tool="t.x", tier="R1", env="staging", args=None, findings=()):
    return PolicyContext(agent, tool, tier, env, args or {}, frozenset(findings))


def bundle(rules_yaml: str, default: str = "default: DENY\n") -> PolicyBundle:
    return load_bundle("version: 1\n" + default + "rules:\n" + rules_yaml)


ALLOW_A = """
  - {id: A1, effect: ALLOW, subjects: [a], tools: [t.x], resource_scope: {environment: [staging]}, risk_tier: R1}
"""


def test_default_deny_when_no_rule_matches():
    r = evaluate(bundle(ALLOW_A), ctx(agent="other"))
    assert r.decision == "DENY"
    assert r.policy_ids == ()
    assert "default deny" in r.reason.lower()


def test_default_deny_with_empty_bundle_and_default_allow_written():
    b = load_bundle("version: 1\ndefault: ALLOW\nrules: []\n")
    assert evaluate(b, ctx()).decision == "DENY"
    assert any(f.code == "DEFAULT_NOT_DENY" and f.severity == "error" for f in lint_bundle(b))


def test_no_bundle_is_deny():
    assert evaluate(None, ctx()).decision == "DENY"


def test_allow_matches_scope():
    r = evaluate(bundle(ALLOW_A), ctx())
    assert r.decision == "ALLOW" and r.policy_ids == ("A1",)
    assert r.matched_rules[0].why.startswith("tool=t.x")
    assert evaluate(bundle(ALLOW_A), ctx(env="production")).decision == "DENY"


def test_deny_beats_everything():
    b = bundle(ALLOW_A + """
  - {id: R1, effect: REQUIRE_APPROVAL, subjects: [a], tools: [t.x]}
  - {id: D1, effect: DENY, subjects: ["*"], tools: ["t.*"]}
""")
    r = evaluate(b, ctx())
    assert r.decision == "DENY" and r.policy_ids[0] == "D1"
    assert {m.id for m in r.matched_rules} == {"A1", "R1", "D1"}


def test_r4_tool_tier_denies_even_with_allow():
    r = evaluate(bundle(ALLOW_A), ctx(tier="R4"))
    assert r.decision == "DENY" and r.risk_tier == "R4"


def test_r4_rule_tier_denies_even_if_effect_allow():
    b = bundle("""
  - {id: X, effect: ALLOW, subjects: [a], tools: [t.x], risk_tier: R4}
""")
    assert evaluate(b, ctx()).decision == "DENY"
    assert any(f.code == "ALLOW_ON_R4" for f in lint_bundle(b))


def test_approval_beats_allow():
    b = bundle(ALLOW_A + """
  - {id: R1, effect: REQUIRE_APPROVAL, subjects: [a], tools: [t.x], approval_ttl_seconds: 600, risk_tier: R3}
""")
    r = evaluate(b, ctx())
    assert r.decision == "REQUIRE_APPROVAL" and r.policy_ids == ("R1",) and r.approval_ttl_seconds == 600
    assert r.risk_tier == "R3"


@pytest.mark.parametrize("code", ["SECRET_DETECTED", "PRODUCTION_WRITE"])
def test_findings_escalate_allow_to_approval(code):
    r = evaluate(bundle(ALLOW_A), ctx(findings=[code]))
    assert r.decision == "REQUIRE_APPROVAL"


@pytest.mark.parametrize("code", ["TOOL_NOT_ALLOWED", "UNKNOWN_TOOL", "SCHEMA_INVALID", "CROSS_TENANT_ARGUMENT",
                                  "TOOL_NOT_APPROVED", "ENVIRONMENT_MISMATCH", "ENGINE_ERROR"])
def test_hard_deny_findings_override_allow(code):
    assert evaluate(bundle(ALLOW_A), ctx(findings=[code])).decision == "DENY"


def test_findings_never_downgrade_deny():
    b = bundle("  - {id: D, effect: DENY, subjects: [a], tools: [t.x]}\n")
    assert evaluate(b, ctx(findings=["PROMPT_INJECTION_SUSPECTED"])).decision == "DENY"


def test_evaluator_exception_fails_closed(monkeypatch):
    import agentshield.policy.engine as eng

    def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(eng, "_match", boom)
    r = evaluate(bundle(ALLOW_A), ctx())
    assert r.decision == "DENY" and r.error and r.error.startswith("ENGINE_ERROR")


# ------------------------------------------------------------------ constraints
def _c(ops: str, effect="ALLOW") -> PolicyBundle:
    return bundle(f"  - {{id: C, effect: {effect}, subjects: [a], tools: [t.x], constraints: {ops}}}\n")


@pytest.mark.parametrize(
    "ops,args,expected",
    [
        ("{path: {prefix: 'docs/'}}", {"path": "docs/a.md"}, "ALLOW"),
        ("{path: {prefix: 'docs/'}}", {"path": "etc/passwd"}, "DENY"),
        ("{path: {prefix: 'docs/'}}", {}, "DENY"),
        ("{n: {max: 100}}", {"n": 100}, "ALLOW"),
        ("{n: {max: 100}}", {"n": 101}, "DENY"),
        ("{n: {max: 100}}", {"n": "5"}, "DENY"),  # type error fails closed for ALLOW
        ("{n: {min: 1, max: 5}}", {"n": 3}, "ALLOW"),
        ("{e: {in: [a, b]}}", {"e": "a"}, "ALLOW"),
        ("{e: {not_in: [a, b]}}", {"e": "a"}, "DENY"),
        ("{e: {eq: x}}", {"e": "x"}, "ALLOW"),
        ("{e: {ne: x}}", {"e": "x"}, "DENY"),
        ("{s: {regex: '^prj_[a-z]+$'}}", {"s": "prj_apollo"}, "ALLOW"),
        ("{s: {regex: '^prj_[a-z]+$'}}", {"s": "prj_1"}, "DENY"),
        ("{s: {not_regex: 'drop'}}", {"s": "select 1"}, "ALLOW"),
        ("{s: {max_len: 3}}", {"s": "abcd"}, "DENY"),
        ("{to: {suffix: '@acme.example'}}", {"to": ["a@acme.example", "b@acme.example"]}, "ALLOW"),
        ("{to: {suffix: '@acme.example'}}", {"to": ["a@acme.example", "b@evil.example"]}, "DENY"),
        ("{to: {suffix: '@evil.example', match: any}}", {"to": ["a@acme.example", "b@evil.example"]}, "ALLOW"),
        ("{args.a.b: {eq: 1}}", {"a": {"b": 1}}, "ALLOW"),
        ("{x: {exists: false}}", {}, "ALLOW"),
        ("{x: {bogus_op: 1}}", {"x": 1}, "DENY"),  # unknown op: ALLOW does not match
    ],
)
def test_allow_constraints(ops, args, expected):
    assert evaluate(_c(ops), ctx(args=args)).decision == expected


def test_unknown_operator_on_deny_rule_matches_fail_closed():
    b = bundle(ALLOW_A + "  - {id: D, effect: DENY, subjects: [a], tools: [t.x], constraints: {x: {weird: 1}}}\n")
    assert evaluate(b, ctx(args={"x": 1})).decision == "DENY"
    assert any(f.code == "UNKNOWN_OPERATOR" for f in lint_bundle(b))


def test_unknown_scope_key_fails_closed():
    b = bundle("  - {id: A, effect: ALLOW, subjects: [a], tools: [t.x], resource_scope: {region: [eu]}}\n")
    assert evaluate(b, ctx()).decision == "DENY"
    assert any(f.code == "UNKNOWN_RESOURCE_SCOPE" for f in lint_bundle(b))


# ------------------------------------------------------------------ loading + lint
@pytest.mark.parametrize(
    "src",
    [
        "", "- just a list", "rules: {a: 1}", "rules:\n  - {id: X, effect: MAYBE, subjects: [a], tools: [t]}",
        "rules:\n  - {effect: ALLOW, subjects: [a], tools: [t]}",
        "rules:\n  - {id: X, effect: ALLOW, tools: [t]}",
        "rules:\n  - {id: X, effect: ALLOW, subjects: [a], tools: [t], risk_tier: R9}",
        "a: &x [1]\nb: *x\n", "rules: [",
    ],
)
def test_load_errors(src):
    with pytest.raises(PolicyLoadError):
        load_bundle(src)


def test_lint_flags():
    b = load_bundle("""
version: 1
rules:
  - {id: W, effect: ALLOW, subjects: ["*"], tools: ["*"]}
  - {id: W, effect: ALLOW, subjects: [a], tools: [secrets.get_raw], constraints: {p: {regex: '('}}}
""")
    codes = {f.code for f in lint_bundle(b, tools={"secrets.get_raw": "R4"})}
    assert {"MISSING_DEFAULT", "WILDCARD_ALLOW", "DUPLICATE_RULE_ID", "ALLOW_ON_R4", "INVALID_REGEX"} <= codes


def test_shipped_default_bundle_is_lint_clean():
    b = load_bundle(DEFAULT)
    assert not [f for f in lint_bundle(b) if f.severity == "error"]
    assert len(b.rules) == 10 and b.sha256.startswith("sha256:")


# ------------------------------------------------------------------ shipped bundle, scenarios A-E
@pytest.mark.parametrize(
    "agent,tool,tier,env,findings,decision,first_id",
    [
        ("project_status_agent", "project.read_status", "R0", "staging", [], "ALLOW", "POL-001"),
        ("project_status_agent", "deployment.apply", "R3", "staging", [], "DENY", None),
        ("deployment_agent", "deployment.apply", "R3", "production", ["PRODUCTION_WRITE"], "REQUIRE_APPROVAL", "POL-002"),
        ("deployment_agent", "deployment.apply", "R3", "staging", [], "ALLOW", "POL-004"),
        ("config_agent", "config.read", "R1", "staging", ["SECRET_DETECTED"], "DENY", "POL-006"),
        ("docs_helper_agent", "secrets.get_raw", "R4", None, [], "DENY", "POL-003"),
        ("docs_helper_agent", "files.read", "R1", None, [], "ALLOW", "POL-007"),
        ("docs_helper_agent", "email.send", "R3", None, [], "REQUIRE_APPROVAL", "POL-010"),
        ("globex_analyst_agent", "db.query", "R2", None, ["CROSS_TENANT_ARGUMENT"], "DENY", "POL-009"),
        ("config_agent", "ops.exec", "R4", None, ["TOOL_NOT_APPROVED", "SCHEMA_MISSING"], "DENY", "POL-008"),
    ],
)
def test_shipped_bundle(agent, tool, tier, env, findings, decision, first_id):
    args = {"path": "docs/onboarding.md"} if tool == "files.read" else {}
    r = evaluate(load_bundle(DEFAULT), ctx(agent, tool, tier, env, args, findings))
    assert r.decision == decision
    if first_id:
        assert r.policy_ids[0] == first_id
