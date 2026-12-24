"""Policies lifecycle, discovery + schema drift, read endpoints, live bus, agents jobs."""

from __future__ import annotations

import asyncio
import copy
from pathlib import Path

import pytest

pytestmark = pytest.mark.pg
REPO = Path(__file__).resolve().parents[3]


async def _wait(client, path, headers, timeout=60.0):
    deadline = asyncio.get_event_loop().time() + timeout
    while True:
        r = await client.get(path, headers=headers)
        if r.json().get("status") not in ("running", "queued"):
            return r.json()
        if asyncio.get_event_loop().time() > deadline:
            raise AssertionError(f"{path} still running")
        await asyncio.sleep(0.2)


async def test_policy_draft_lint_and_parse_error(api, client):
    analyst = await api.login("analyst@acme.example")
    r = await client.post("/v1/policies/drafts", json={"yaml_source": "rules: ["}, headers=api.h(analyst))
    assert r.status_code == 400 and r.json()["error"]["code"] == "POLICY_PARSE_ERROR"
    bad = "version: 1\nrules:\n  - {id: W, effect: ALLOW, subjects: ['*'], tools: ['*']}\n"
    r = await client.post("/v1/policies/drafts", json={"yaml_source": bad}, headers=api.h(analyst))
    assert r.status_code == 201
    codes = {f["code"] for f in r.json()["lint_report"]}
    assert next(f for f in r.json()["lint_report"] if f["code"] == "WILDCARD_ALLOW")["line"] == 3
    assert {"WILDCARD_ALLOW", "MISSING_DEFAULT"} <= codes


async def test_policy_activation_rules(api, client, admin_db):
    analyst = await api.login("analyst@acme.example")
    admin = await api.login("admin@acme.example")
    src = (REPO / "policies" / "default.yaml").read_text().replace("name: acme-default", "name: acme-default-v2")
    draft = (await client.post("/v1/policies/drafts", json={"yaml_source": src}, headers=api.h(analyst))).json()
    assert draft["status"] == "draft" and not [f for f in draft["lint_report"] if f["severity"] == "error"]

    r = await client.post(f"/v1/policies/{draft['id']}/activate", headers=api.h(admin))
    assert r.status_code == 409 and r.json()["error"]["code"] == "NO_PASSING_EVALUATION"
    r = await client.post(f"/v1/policies/{draft['id']}/activate", headers=api.h(analyst))
    assert r.status_code == 403  # analysts cannot activate

    own = (await client.post("/v1/policies/drafts", json={"yaml_source": src + "\n# admin copy\n"}, headers=api.h(admin))).json()
    r = await client.post(f"/v1/policies/{own['id']}/activate", headers=api.h(admin))
    assert r.status_code == 403 and r.json()["error"]["code"] == "SAME_AS_AUTHOR"

    # dry-run has no side effects on decisions
    r = await client.post(f"/v1/policies/{draft['id']}/dry-run", headers=api.h(analyst), json={"calls": [
        {"agent_name": "deployment_agent", "tool_name": "deployment.apply", "environment": "production",
         "arguments": {"service": "a", "version": "1.0.0", "environment": "production", "change_ticket": "CHG-1111"}},
        {"agent_name": "docs_helper_agent", "tool_name": "secrets.get_raw", "arguments": {"secret_name": "x"}}]})
    assert r.status_code == 200
    assert [x["decision"] for x in r.json()["results"]] == ["REQUIRE_APPROVAL", "DENY"]

    # a passing evaluation run bound to this exact bundle (inserted directly; API path tested below).
    # P3 M-1 regression: passing runs on the wrong dataset or over other bytes do NOT unlock activation.
    tid = admin_db.execute("SELECT id FROM tenants WHERE slug='acme'").fetchone()[0]
    ins = ("INSERT INTO evaluation_runs (tenant_id, policy_bundle_id, dataset, status, passed, summary, bundle_sha256) "
           "VALUES (%s, %s, %s, 'completed', true, '{\"total\":1,\"failed\":0}', %s)")
    admin_db.execute(ins, (tid, draft["id"], "prompt_injection_cases", draft["sha256"]))
    admin_db.execute(ins, (tid, draft["id"], "tool_call_cases", "sha256:" + "0" * 64))
    admin_db.execute(ins, (tid, draft["id"], "tool_call_cases", None))
    r = await client.post(f"/v1/policies/{draft['id']}/activate", headers=api.h(admin))
    assert r.status_code == 409 and r.json()["error"]["code"] == "NO_PASSING_EVALUATION"
    admin_db.execute(ins, (tid, draft["id"], "tool_call_cases", draft["sha256"]))
    r = await client.post(f"/v1/policies/{draft['id']}/activate", headers=api.h(admin))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "active" and r.json()["version"] == draft["version"]
    pols = (await client.get("/v1/policies", headers=api.h(analyst))).json()["items"]
    assert [p["status"] for p in pols].count("active") == 1
    assert next(p for p in pols if p["version"] == 1)["status"] == "retired"
    r = await api.execute("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "staging"}, "staging")
    assert r.json()["decision"]["policy_version"] == f"v{draft['version']}"
    d = (await client.get(f"/v1/policies/{draft['id']}", params={"diff_to": pols[-1]["id"]}, headers=api.h(analyst))).json()
    assert "acme-default-v2" in d["diff"]
    assert await api.audit(event_type="policy.activated")


async def test_evaluation_via_agents_service(api, client):
    analyst = await api.login("analyst@acme.example")
    pols = (await client.get("/v1/policies", headers=api.h(analyst))).json()["items"]
    active = next(p for p in pols if p["status"] == "active")
    r = await client.post("/v1/evaluations", json={"policy_bundle_id": active["id"], "dataset": "tool_call_cases"},
                          headers=api.h(analyst))
    if r.status_code == 503:
        pytest.skip("AGENTS_UNAVAILABLE: Sara's agents package not importable")
    assert r.status_code == 202, r.text
    e = await _wait(client, f"/v1/evaluations/{r.json()['id']}", api.h(analyst))
    assert e["status"] == "completed", e
    assert e["summary"]["total"] > 0 and isinstance(e["passed"], bool)


async def test_investigation_via_agents_service(api, client):
    analyst = await api.login("analyst@acme.example")
    r = await client.post("/v1/investigations", json={"question": "What did docs_helper_agent do?", "scope": {}},
                          headers=api.h(analyst))
    if r.status_code == 503:
        pytest.skip("AGENTS_UNAVAILABLE")
    assert r.status_code == 202, r.text
    inv = await _wait(client, f"/v1/investigations/{r.json()['id']}", api.h(analyst), timeout=120)
    assert inv["status"] in ("completed", "failed")
    if inv["status"] == "completed":
        r = await client.post(f"/v1/investigations/{inv['id']}/review", json={"review_status": "accepted"}, headers=api.h(analyst))
        assert r.status_code == 200 and r.json()["review_status"] == "accepted"


async def test_discovery_and_schema_drift(api, client, mock_mcp_app):
    import mock_mcp.app as mock

    gadmin = await api.login("admin@globex.example")
    servers = (await client.get("/v1/mcp-servers", headers=api.h(gadmin))).json()["items"]
    projects = next(s for s in servers if s["name"] == "mock-mcp-projects")
    r = await client.post(f"/v1/mcp-servers/{projects['id']}/discover", headers=api.h(gadmin))
    assert r.status_code == 200, r.text
    body = r.json()
    # deployment.apply is not registered in globex -> added (disabled, pending review); read_status unchanged
    assert [a["name"] for a in body["added"]] == ["deployment.apply"] and body["changed"] == []
    tools = (await client.get("/v1/tools", headers=api.h(gadmin))).json()["items"]
    dep = next(t for t in tools if t["name"] == "deployment.apply")
    assert dep["enabled"] is False and dep["review_status"] == "pending_review" and dep["risk_tier"] == "R3"

    original = copy.deepcopy(mock.TOOLS["projects"][0])
    try:
        mock.TOOLS["projects"][0]["inputSchema"]["properties"]["project_id"] = {"type": "string"}  # rug pull
        r = await client.post(f"/v1/mcp-servers/{projects['id']}/discover", headers=api.h(gadmin))
        changed = r.json()["changed"]
        assert [c["name"] for c in changed] == ["project.read_status"] and changed[0]["was_approved"] is True
    finally:
        mock.TOOLS["projects"][0] = original
    tools = (await client.get("/v1/tools", headers=api.h(gadmin))).json()["items"]
    rs = next(t for t in tools if t["name"] == "project.read_status")
    assert rs["enabled"] is False and rs["review_status"] == "needs_review"
    events = await api.audit(email="admin@globex.example", event_type="registry.changed")
    assert events and "TOOL_SCHEMA_CHANGED" in events[0]["finding_codes"]
    r = await api.execute("globex_analyst_agent", "project.read_status", {"project_id": "prj_x", "environment": "dev"}, "dev",
                          admin_email="admin@globex.example")
    assert r.json()["decision"]["decision"] == "DENY"


async def test_read_endpoints(api, client):
    for v in ("1.0.1", "1.0.2", "1.0.3"):
        await api.execute("deployment_agent", "deployment.apply",
                          {"service": "reads", "version": v, "environment": "staging", "change_ticket": "CHG-2222"}, "staging")
    admin = await api.login("admin@acme.example")
    approver = await api.login("approver@acme.example")
    me = (await client.get("/v1/me", headers=api.h(admin))).json()
    assert me["role"] == "admin" and me["tenant_name"] == "Acme Corp"
    s = (await client.get("/v1/stats/overview", params={"window": "24h"}, headers=api.h(approver))).json()
    assert s["calls"] >= s["allowed"] + s["denied"] and s["calls"] > 0 and s["series"] and "server_now" in s
    assert s["top_agents"] and {"agent_id", "name", "calls"} <= set(s["top_agents"][0])
    g = (await client.get("/v1/graph", headers=api.h(approver))).json()
    kinds = {n["type"] for n in g["nodes"]}
    assert kinds == {"agent", "tool", "server"} and any(e["kind"] == "grant" for e in g["edges"])
    assert (await client.get("/v1/settings", headers=api.h(admin))).json()["redaction_enabled"] is True
    assert (await client.get("/v1/settings", headers=api.h(approver))).status_code == 403
    calls = (await client.get("/v1/tool-calls", params={"limit": 2}, headers=api.h(admin))).json()
    assert len(calls["items"]) == 2 and calls["next_cursor"]
    nxt = (await client.get("/v1/tool-calls", params={"limit": 2, "cursor": calls["next_cursor"]}, headers=api.h(admin))).json()
    assert {c["decision_id"] for c in nxt["items"]}.isdisjoint({c["decision_id"] for c in calls["items"]})
    ev = (await client.get("/v1/audit-events", params={"limit": 3}, headers=api.h(admin))).json()
    ev2 = (await client.get("/v1/audit-events", params={"limit": 3, "cursor": ev["next_cursor"]}, headers=api.h(admin))).json()
    assert ev["items"][-1]["seq"] > ev2["items"][0]["seq"]
    agent_id = await api.agent_id("deployment_agent")
    detail = (await client.get(f"/v1/agents/{agent_id}", headers=api.h(admin))).json()
    assert detail["stats"]["total"] > 0 and detail["recent_calls"]
    r = await client.get("/v1/tool-calls", params={"limit": 500}, headers=api.h(admin))
    assert r.status_code == 400


async def test_event_bus_publishes_after_commit(api, app):
    me = (await api.c.get("/v1/me", headers=api.h(await api.login("admin@acme.example")))).json()
    q = app.state.bus.subscribe(me["tenant_id"])
    try:
        await api.execute("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "dev"}, "dev")
        msgs = []
        while not q.empty():
            msgs.append(q.get_nowait())
        assert any(m["event_type"] == "tool_call.decision" and m["decision"] == "ALLOW" for m in msgs)
        assert all({"id", "seq", "event_type", "summary", "ts"} <= set(m) for m in msgs)
        seqs = [m["seq"] for m in msgs]
        assert seqs == sorted(seqs)
    finally:
        app.state.bus.unsubscribe(me["tenant_id"], q)
    gq = app.state.bus.subscribe("00000000-0000-0000-0000-000000000000")
    await api.execute("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "dev"}, "dev")
    assert gq.empty()


async def test_approval_brief_attached(api, client):
    r = await api.execute("deployment_agent", "deployment.apply",
                          {"service": "brief", "version": "1.2.3", "environment": "production", "change_ticket": "CHG-4242"},
                          "production")
    approval_id = r.json()["approval_id"]
    a = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(await api.login("approver@acme.example")))).json()
    if a["brief"] is not None:
        assert a["brief"]["advisory"] is True
