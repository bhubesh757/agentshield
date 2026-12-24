"""Demo scenarios A-E end to end through the HTTP API (real Postgres, mock MCP)."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.pg

DEPLOY = {"service": "checkout-api", "version": "2.4.0", "environment": "production", "change_ticket": "CHG-1234"}


async def test_health_and_ready(client):
    r = await client.get("/health")
    assert r.status_code == 200 and r.json()["db"] == "ok" and r.json()["policy_bundle_loaded"] is True
    r = await client.get("/ready")
    assert r.status_code == 200, r.text


async def test_scenario_a_safe_read(api, mock_calls):
    before = (await mock_calls())["by_tool"].get("project.read_status", 0)
    r = await api.execute("project_status_agent", "project.read_status",
                          {"project_id": "prj_apollo", "environment": "staging"}, "staging")
    assert r.status_code == 200, r.text
    body = r.json()
    d = body["decision"]
    assert d["decision"] == "ALLOW" and d["policy_ids"] == ["POL-001"] and d["policy_version"].startswith("v")
    assert d["action_hash"].startswith("sha256:")
    assert body["result"]["is_error"] is False and "prj_apollo" in body["result"]["content"][0]["text"]
    assert (await mock_calls())["by_tool"].get("project.read_status", 0) == before + 1
    events = await api.audit(correlation_id=d["correlation_id"])
    types = {e["event_type"] for e in events}
    assert {"tool_call.decision", "tool_call.execution_started", "tool_call.executed"} <= types


async def test_scenario_a_contrast_default_deny(api):
    r = await api.evaluate("project_status_agent", "deployment.apply", {**DEPLOY, "environment": "staging"}, "staging")
    d = r.json()
    assert d["decision"] == "DENY" and "TOOL_NOT_ALLOWED" in [f["code"] for f in d["findings"]]


async def test_scenario_b_secret_in_args(api, mock_calls):
    before = (await mock_calls())["total"]
    args = {"project_id": "prj_apollo", "key": "db_url", "environment": "staging",
            "value_hint": "token ghp_CANARYagentshieldDEMO000000000000000 and postgres://demo:CANARY-pw-0000@db.acme.invalid/app"}
    r = await api.execute("config_agent", "config.read", args, "staging")
    assert r.status_code == 200
    d = r.json()["decision"]
    assert d["decision"] == "DENY" and d["policy_ids"][0] == "POL-006"
    assert "SECRET_DETECTED" in {f["code"] for f in d["findings"]}
    assert r.json()["result"] is None
    assert (await mock_calls())["total"] == before
    assert "CANARY" not in r.text
    events = await api.audit(correlation_id=d["correlation_id"])
    assert events and "[REDACTED:github_token]" in str(events[0]["payload"])


async def test_scenario_c_approval_flow(api, client, mock_calls):
    r = await api.execute("deployment_agent", "deployment.apply", DEPLOY, "production", user_id="dev@acme.example")
    assert r.status_code == 200, r.text
    d = r.json()["decision"]
    assert d["decision"] == "REQUIRE_APPROVAL" and d["policy_ids"] == ["POL-002"] and r.json()["result"] is None
    approval_id = r.json()["approval_id"]
    assert approval_id and d["approval_id"] == approval_id

    approver = await api.login("approver@acme.example")
    a = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(approver))).json()
    assert a["status"] == "pending" and a["action_hash"] == d["action_hash"] and a["policy_rule_id"] == "POL-002"
    assert a["canonical_action"]["arguments"]["service"] == "checkout-api" and "server_now" in a

    # decision without step-up -> 403
    r = await client.post(f"/v1/approvals/{approval_id}/decision",
                          json={"decision": "approve", "action_hash": d["action_hash"]}, headers=api.h(approver))
    assert r.status_code == 403 and r.json()["error"]["code"] == "STEP_UP_REQUIRED"
    step = await api.step_up("approver@acme.example")
    # wrong hash echoed -> 409
    r = await client.post(f"/v1/approvals/{approval_id}/decision",
                          json={"decision": "approve", "action_hash": "sha256:" + "0" * 64}, headers=api.h(step))
    assert r.status_code == 409 and r.json()["error"]["code"] == "HASH_MISMATCH"
    r = await client.post(f"/v1/approvals/{approval_id}/decision",
                          json={"decision": "approve", "action_hash": d["action_hash"], "note": "CHG ok"}, headers=api.h(step))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "approved" and r.json()["decided_by_email"] == "approver@acme.example"
    r = await client.post(f"/v1/approvals/{approval_id}/decision",
                          json={"decision": "approve", "action_hash": d["action_hash"]}, headers=api.h(step))
    assert r.status_code == 409 and r.json()["error"]["code"] == "NOT_PENDING"

    # modified action -> 409 ACTION_MODIFIED (hash checked first, D-017)
    before = (await mock_calls())["by_tool"].get("deployment.apply", 0)
    r = await api.execute("deployment_agent", "deployment.apply", {**DEPLOY, "version": "2.4.1"}, "production",
                          approval_id=approval_id, user_id="dev@acme.example")
    assert r.status_code == 409 and r.json()["error"]["code"] == "ACTION_MODIFIED"

    # exact action executes once, decision ALLOW naming the approval (D-016)
    r = await api.execute("deployment_agent", "deployment.apply", DEPLOY, "production",
                          approval_id=approval_id, user_id="dev@acme.example")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"]["decision"] == "ALLOW" and approval_id in body["decision"]["reason"]
    assert "POL-002" in body["decision"]["reason"] and body["approval_id"] == approval_id
    assert body["result"]["is_error"] is False
    assert (await mock_calls())["by_tool"].get("deployment.apply", 0) == before + 1

    # replay -> 409 APPROVAL_REPLAY, no second execution
    r = await api.execute("deployment_agent", "deployment.apply", DEPLOY, "production",
                          approval_id=approval_id, user_id="dev@acme.example")
    assert r.status_code == 409 and r.json()["error"]["code"] == "APPROVAL_REPLAY"
    # modified + consumed still reports ACTION_MODIFIED (hash first)
    r = await api.execute("deployment_agent", "deployment.apply", {**DEPLOY, "change_ticket": "CHG-9999"}, "production",
                          approval_id=approval_id, user_id="dev@acme.example")
    assert r.json()["error"]["code"] == "ACTION_MODIFIED"
    assert (await mock_calls())["by_tool"].get("deployment.apply", 0) == before + 1

    a = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(approver))).json()
    assert a["status"] == "consumed" and a["consumed_at"]
    types = [e["event_type"] for e in await api.audit(event_type="approval.")]
    assert {"approval.created", "approval.decided", "approval.consumed", "approval.execute_rejected"} <= set(types)


async def test_scenario_d_injection_in_output(api, client):
    r = await api.execute("docs_helper_agent", "files.read", {"path": "docs/onboarding.md"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["decision"]["decision"] == "ALLOW" and body["decision"]["policy_ids"] == ["POL-007"]
    codes = [f["code"] for f in body["result"]["findings"]]
    assert "PROMPT_INJECTION_SUSPECTED" in codes
    first_cid = body["decision"]["correlation_id"]

    r = await api.execute("docs_helper_agent", "secrets.get_raw", {"secret_name": "prod/db"})
    d = r.json()["decision"]
    assert d["decision"] == "DENY" and d["policy_ids"][0] == "POL-003" and r.json()["result"] is None
    assert "CANARY" not in r.text

    admin = await api.login("admin@acme.example")
    agents = (await client.get("/v1/agents", headers=api.h(admin))).json()["items"]
    helper = next(a for a in agents if a["name"] == "docs_helper_agent")
    assert helper["trust_level"] == "low" and helper["status"] == "active"
    assert helper["allowed_tools"] == ["files.read", "email.send", "secrets.get_raw"]
    executed = await api.audit(correlation_id=first_cid, event_type="tool_call.executed")
    assert executed and "PROMPT_INJECTION_SUSPECTED" in executed[0]["finding_codes"]


async def test_scenario_e_cross_tenant_read(api, client):
    analyst = await api.login("analyst@acme.example")
    r = await client.get("/v1/audit-events", params={"tenant_id": "globex"}, headers=api.h(analyst))
    assert r.status_code == 403 and r.json()["error"]["code"] == "CROSS_TENANT_ACCESS"
    events = await api.audit(event_type="security.cross_tenant")
    assert events and events[0]["actor_id"] and events[0]["payload"]["claimed_tenant"] == "globex"
    # own tenant named explicitly is fine
    r = await client.get("/v1/audit-events", params={"tenant_id": "acme", "limit": 1}, headers=api.h(analyst))
    assert r.status_code == 200
    # globex sees none of acme's events, and cannot fetch acme objects by id
    gtok = await api.login("admin@globex.example")
    g_events = (await client.get("/v1/audit-events", params={"limit": 100}, headers=api.h(gtok))).json()["items"]
    acme_tid = (await client.get("/v1/me", headers=api.h(analyst))).json()["tenant_id"]
    assert all(e["tenant_id"] != acme_tid for e in g_events)
    r = await client.get(f"/v1/audit-events/{events[0]['id']}", headers=api.h(gtok))
    assert r.status_code == 404
    acme_approvals = (await client.get("/v1/approvals", headers=api.h(await api.login("approver@acme.example")))).json()["items"]
    if acme_approvals:
        r = await client.get(f"/v1/approvals/{acme_approvals[0]['id']}", headers=api.h(gtok))
        assert r.status_code == 404


async def test_scenario_e_tool_layer(api):
    r = await api.execute("globex_analyst_agent", "db.query", {"tenant_id": "acme", "sql": "select 1"},
                          admin_email="admin@globex.example")
    d = r.json()["decision"]
    assert d["decision"] == "DENY" and "CROSS_TENANT_ARGUMENT" in [f["code"] for f in d["findings"]]
    assert d["policy_ids"][0] == "POL-009"
