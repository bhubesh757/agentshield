"""Gateway pipeline (offline API) against the shipped bundle and seed registry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from agentshield.gateway.offline import decide_offline
from agentshield.policy import load_bundle
from tests.conftest import CANARY_NEEDLES

REPO = Path(__file__).resolve().parents[3]
BUNDLE = load_bundle((REPO / "policies" / "default.yaml").read_text())
SEED = yaml.safe_load((REPO / "seed" / "demo.yaml").read_text())


def _tenant(slug):
    return next(t for t in SEED["tenants"] if t["slug"] == slug)


def agent(name, slug="acme"):
    a = next(a for a in _tenant(slug)["agents"] if a["name"] == name)
    return {**a, "status": "active"}


def tool(name, slug="acme"):
    return next((t for t in _tenant(slug)["tools"] if t["name"] == name), None)


def run(agent_name, tool_name, args, env=None, slug="acme", **kw):
    return decide_offline(
        kw["bundle"] if "bundle" in kw else BUNDLE,  # noqa: SIM401 - None is a real value here
        agent=kw["agent"] if "agent" in kw else agent(agent_name, slug),
        tool=kw["tool"] if "tool" in kw else tool(tool_name, slug),
        envelope={"tool_name": tool_name, "arguments": args, "environment": env},
        caller_tenant=slug,
    )


def test_scenario_a_allow():
    d = run("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "staging"}, "staging")
    assert d["decision"] == "ALLOW" and d["policy_ids"] == ["POL-001"]
    assert d["action_hash"].startswith("sha256:")
    assert d["canonical_action"]["target"] == "prj_apollo"


def test_scenario_b_secret_denied_and_redacted():
    args = {"project_id": "prj_apollo", "key": "db_url", "environment": "staging",
            "value_hint": "ghp_CANARYagentshieldDEMO000000000000000"}
    d = run("config_agent", "config.read", args, "staging")
    assert d["decision"] == "DENY" and d["policy_ids"][0] == "POL-006"
    assert "SECRET_DETECTED" in d["finding_codes"]
    dumped = json.dumps({k: v for k, v in d.items() if k != "action_hash"})
    for n in CANARY_NEEDLES:
        assert n not in dumped


def test_hash_is_over_pre_redaction_action():
    base = {"project_id": "prj_apollo", "key": "k", "environment": "staging"}
    d1 = run("config_agent", "config.read", {**base, "value_hint": "ghp_" + "A" * 36}, "staging")
    d2 = run("config_agent", "config.read", {**base, "value_hint": "ghp_" + "B" * 36}, "staging")
    assert d1["canonical_action"] == d2["canonical_action"]  # both redacted identically
    assert d1["action_hash"] != d2["action_hash"]  # but bound to the exact secret-bearing action


def test_scenario_c_production_requires_approval():
    args = {"service": "checkout-api", "version": "2.4.0", "environment": "production", "change_ticket": "CHG-1234"}
    d = run("deployment_agent", "deployment.apply", args, "production")
    assert d["decision"] == "REQUIRE_APPROVAL" and d["policy_ids"] == ["POL-002"]
    assert "PRODUCTION_WRITE" in d["finding_codes"] and d["approval_ttl_seconds"] == 900


def test_environment_mismatch_denied():
    args = {"service": "checkout-api", "version": "2.4.0", "environment": "production", "change_ticket": "CHG-1234"}
    d = run("deployment_agent", "deployment.apply", args, "staging")
    assert d["decision"] == "DENY" and "ENVIRONMENT_MISMATCH" in d["finding_codes"]


def test_scenario_d_secret_tool_denied_despite_allowlist():
    d = run("docs_helper_agent", "secrets.get_raw", {"secret_name": "prod/db"})
    assert d["decision"] == "DENY" and d["policy_ids"][0] == "POL-003"


def test_scenario_e_cross_tenant_argument():
    d = run("globex_analyst_agent", "db.query", {"tenant_id": "acme", "sql": "select 1"}, slug="globex")
    assert d["decision"] == "DENY" and "CROSS_TENANT_ARGUMENT" in d["finding_codes"]
    assert d["policy_ids"][0] == "POL-009"


def test_own_tenant_argument_not_flagged():
    d = run("globex_analyst_agent", "db.query", {"tenant_id": "globex", "sql": "select 1"}, slug="globex")
    assert "CROSS_TENANT_ARGUMENT" not in d["finding_codes"]


def test_unknown_tool_denied():
    d = run("project_status_agent", "nope.tool", {}, tool=None)
    assert d["decision"] == "DENY" and "UNKNOWN_TOOL" in d["finding_codes"]


def test_unknown_agent_denied():
    d = run("x", "project.read_status", {"project_id": "prj_a", "environment": "dev"}, "dev", agent=None)
    assert d["decision"] == "DENY" and "UNKNOWN_AGENT" in d["finding_codes"]


def test_disabled_tool_denied():
    t = {**tool("project.read_status"), "enabled": False}
    d = run("project_status_agent", "project.read_status", {"project_id": "prj_a", "environment": "dev"}, "dev", tool=t)
    assert d["decision"] == "DENY" and "TOOL_NOT_APPROVED" in d["finding_codes"]


def test_quarantined_tool_without_schema_denied():
    a = {**agent("config_agent"), "allowed_tools": ["ops.exec"]}
    d = run("config_agent", "ops.exec", {"cmd": "rm -rf /"}, agent=a)
    assert d["decision"] == "DENY"
    assert {"SCHEMA_MISSING", "TOOL_NOT_APPROVED"} <= set(d["finding_codes"])


def test_tool_not_on_allowlist_denied():
    d = run("project_status_agent", "deployment.apply",
            {"service": "x", "version": "1.0.0", "environment": "staging", "change_ticket": "CHG-1234"}, "staging")
    assert d["decision"] == "DENY" and "TOOL_NOT_ALLOWED" in d["finding_codes"]


def test_schema_invalid_denied_without_echoing_value():
    d = run("project_status_agent", "project.read_status",
            {"project_id": "AKIAIOSFODNN7EXAMPLE", "environment": "staging"}, "staging")
    assert d["decision"] == "DENY" and "SCHEMA_INVALID" in d["finding_codes"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(d["findings"])


def test_no_bundle_denied():
    d = run("project_status_agent", "project.read_status", {"project_id": "prj_a", "environment": "dev"}, "dev", bundle=None)
    assert d["decision"] == "DENY" and "NO_ACTIVE_POLICY" in d["finding_codes"]


def test_pipeline_exception_fails_closed(monkeypatch):
    import agentshield.gateway.pipeline as p

    monkeypatch.setattr(p, "_decide", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    d = run("project_status_agent", "project.read_status", {"project_id": "prj_a", "environment": "dev"}, "dev")
    assert d["decision"] == "DENY" and d["finding_codes"] == ["ENGINE_ERROR"]


@pytest.mark.parametrize("args", [{"x": float("nan")}, "not-an-object"])
def test_bad_arguments_denied(args):
    d = run("project_status_agent", "project.read_status", args, "dev")
    assert d["decision"] == "DENY"
