"""Adversarial / security-rule tests through the HTTP API on real Postgres."""

from __future__ import annotations

import asyncio
import uuid

import psycopg
import pytest

pytestmark = pytest.mark.pg

DEPLOY = {"service": "payments", "version": "1.0.0", "environment": "production", "change_ticket": "CHG-5555"}


async def _pending_approval(api, **over):
    args = {**DEPLOY, **over}
    r = await api.execute("deployment_agent", "deployment.apply", args, "production", user_id="approver@acme.example")
    assert r.json()["decision"]["decision"] == "REQUIRE_APPROVAL", r.text
    return r.json()["approval_id"], r.json()["decision"]["action_hash"], args


async def test_self_approval_forbidden(api, client, admin_db):
    """D-028: the requester is server-side identity (agent owner / minting admin). An approver who owns
    the agent cannot approve its actions, even when the agent omits user_id from the body."""
    admin_db.execute("UPDATE agents SET owner = 'approver@acme.example' WHERE name = 'deployment_agent'")
    try:
        args = {**DEPLOY, "version": "9.0.0"}
        r = await api.execute("deployment_agent", "deployment.apply", args, "production")  # no user_id at all
        assert r.json()["decision"]["decision"] == "REQUIRE_APPROVAL", r.text
        approval_id, h = r.json()["approval_id"], r.json()["decision"]["action_hash"]
        step = await api.step_up("approver@acme.example")
        r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                              headers=api.h(step))
        assert r.status_code == 403 and r.json()["error"]["code"] == "SELF_APPROVAL"
        assert await api.audit(event_type="security.self_approval_attempt")
        # a different approver can still decide it
        step2 = await api.step_up("approver2@acme.example")
        r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "reject", "action_hash": h},
                              headers=api.h(step2))
        assert r.status_code == 200 and r.json()["status"] == "rejected"
        r = await api.execute("deployment_agent", "deployment.apply", args, "production", approval_id=approval_id)
        assert r.status_code == 409 and r.json()["error"]["code"] == "APPROVAL_NOT_APPROVED"
    finally:
        admin_db.execute("UPDATE agents SET owner = 'platform-team@acme.example' WHERE name = 'deployment_agent'")


async def test_body_user_id_cannot_steer_self_approval(api, client):
    """P3 M-4 regression: spoofing user_id=<approver> used to block that approver; omitting it let the
    requester self-approve. Now body user_id is display-only; requested_by = the minting admin."""
    approval_id, h, _ = await _pending_approval(api, version="9.0.9")  # body says user_id=approver@
    appr = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(await api.login("approver@acme.example")))).json()
    admin_me = (await client.get("/v1/me", headers=api.h(await api.login("admin@acme.example")))).json()
    admin_uid = admin_me.get("id") or admin_me.get("user", {}).get("id")
    assert appr["requested_by_user"] == admin_uid
    step = await api.step_up("approver@acme.example")
    r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                          headers=api.h(step))
    assert r.status_code == 200 and r.json()["status"] == "approved", r.text


async def test_admin_and_analyst_cannot_decide_approvals(api, client):
    approval_id, h, _ = await _pending_approval(api, version="9.0.1")
    for email in ("admin@acme.example", "analyst@acme.example"):
        step = await api.step_up(email)
        r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                              headers=api.h(step))
        assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"


async def test_expired_approval(api, client, admin_db):
    approval_id, h, args = await _pending_approval(api, version="9.0.2")
    step = await api.step_up("approver2@acme.example")
    r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                          headers=api.h(step))
    assert r.status_code == 200
    admin_db.execute("UPDATE approval_requests SET expires_at = now() - interval '1 second' WHERE id = %s", (approval_id,))
    r = await api.execute("deployment_agent", "deployment.apply", args, "production", approval_id=approval_id,
                          user_id="approver@acme.example")
    assert r.status_code == 409 and r.json()["error"]["code"] == "APPROVAL_EXPIRED"
    a = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(await api.login("approver@acme.example")))).json()
    assert a["status"] == "expired"


async def test_expired_before_decision(api, client, admin_db):
    approval_id, h, _ = await _pending_approval(api, version="9.0.3")
    admin_db.execute("UPDATE approval_requests SET expires_at = now() - interval '1 second' WHERE id = %s", (approval_id,))
    step = await api.step_up("approver2@acme.example")
    r = await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                          headers=api.h(step))
    assert r.status_code == 409 and r.json()["error"]["code"] == "EXPIRED"


async def test_approval_cannot_be_used_by_other_agent(api, client):
    approval_id, h, args = await _pending_approval(api, version="9.0.4")
    step = await api.step_up("approver2@acme.example")
    await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                      headers=api.h(step))
    r = await api.execute("project_status_agent", "deployment.apply", args, "production", approval_id=approval_id)
    # pipeline denies first (not on allowlist), approval untouched
    assert r.status_code == 200 and r.json()["decision"]["decision"] == "DENY"
    a = (await client.get(f"/v1/approvals/{approval_id}", headers=api.h(await api.login("approver@acme.example")))).json()
    assert a["status"] == "approved"


async def test_concurrent_consume_executes_once(api, client, mock_calls):
    approval_id, h, args = await _pending_approval(api, version="9.0.5")
    step = await api.step_up("approver2@acme.example")
    await client.post(f"/v1/approvals/{approval_id}/decision", json={"decision": "approve", "action_hash": h},
                      headers=api.h(step))
    before = (await mock_calls())["by_tool"].get("deployment.apply", 0)
    rs = await asyncio.gather(*[api.execute("deployment_agent", "deployment.apply", args, "production",
                                            approval_id=approval_id, user_id="approver@acme.example") for _ in range(5)])
    codes = sorted(r.status_code for r in rs)
    assert codes == [200, 409, 409, 409, 409], [r.text for r in rs]
    assert (await mock_calls())["by_tool"].get("deployment.apply", 0) == before + 1


async def test_agent_cannot_call_admin_or_approval_routes(api, client):
    tok = await api.agent_token("deployment_agent")
    for method, path, body in [
        ("GET", "/v1/approvals", None), ("POST", f"/v1/approvals/{uuid.uuid4()}/decision", {"decision": "approve", "action_hash": "x"}),
        ("GET", "/v1/audit-events", None), ("POST", "/v1/agents", {"name": "evil"}), ("GET", "/v1/settings", None),
        ("POST", "/v1/policies/drafts", {"yaml_source": "rules: []"}), ("POST", "/v1/auth/agent-token", {"agent_id": "x"}),
        ("PATCH", f"/v1/agents/{uuid.uuid4()}", {"status": "active"}),
    ]:
        r = await client.request(method, path, json=body, headers=api.h(tok))
        assert r.status_code == 403, (path, r.text)
    assert await api.audit(event_type="security.role_violation")


async def test_users_cannot_call_agent_routes(api, client):
    tok = await api.login("admin@acme.example")
    r = await client.post("/v1/tool-calls/execute", json={"tool_name": "project.read_status", "arguments": {}}, headers=api.h(tok))
    assert r.status_code == 403


async def test_agent_identity_mismatch(api, client):
    other = await api.agent_id("deployment_agent")
    r = await api.execute("project_status_agent", "project.read_status",
                          {"project_id": "prj_apollo", "environment": "staging"}, "staging", agent_id=other)
    assert r.status_code == 403 and r.json()["error"]["code"] == "IDENTITY_MISMATCH"
    r = await api.execute("project_status_agent", "project.read_status",
                          {"project_id": "prj_apollo", "environment": "staging"}, "staging", tenant_id="globex")
    assert r.status_code == 403 and r.json()["error"]["code"] == "CROSS_TENANT_ACCESS"
    assert await api.audit(event_type="security.identity_mismatch")


async def test_auth_failures(api, client, settings):
    assert (await client.get("/v1/me")).status_code == 401
    assert (await client.get("/v1/me", headers={"Authorization": "Bearer junk"})).status_code == 401
    import jwt

    forged = jwt.encode({"sub": str(uuid.uuid4()), "tenant_id": str(uuid.uuid4()), "role": "admin", "iat": 1, "exp": 9999999999,
                         "jti": "x", "iss": "agentshield"}, "wrong-secret", algorithm="HS256")
    assert (await client.get("/v1/me", headers=api.h(forged))).status_code == 401
    none_alg = jwt.encode({"sub": "x", "role": "admin"}, None, algorithm="none") if hasattr(jwt, "encode") else ""
    assert (await client.get("/v1/me", headers=api.h(none_alg))).status_code == 401
    r = await client.post("/v1/auth/login", json={"email": "admin@acme.example", "password": "wrong"})
    assert r.status_code == 401
    r = await client.post("/v1/auth/step-up", json={"password": "wrong"}, headers=api.h(await api.login("approver@acme.example")))
    assert r.status_code == 401


async def test_unknown_and_disabled_tools_denied(api, client):
    r = await api.execute("project_status_agent", "nope.tool", {})
    assert r.json()["decision"]["decision"] == "DENY" and "UNKNOWN_TOOL" in [f["code"] for f in r.json()["decision"]["findings"]]
    r = await api.execute("config_agent", "ops.exec", {"cmd": "id"})
    codes = [f["code"] for f in r.json()["decision"]["findings"]]
    assert r.json()["decision"]["decision"] == "DENY" and "TOOL_NOT_APPROVED" in codes and r.json()["result"] is None

    admin = await api.login("admin@acme.example")
    tools = (await client.get("/v1/tools", headers=api.h(admin))).json()["items"]
    cfg = next(t for t in tools if t["name"] == "config.read")
    r = await client.patch(f"/v1/tools/{cfg['id']}", json={"enabled": False}, headers=api.h(admin))
    assert r.status_code == 200
    try:
        r = await api.execute("config_agent", "config.read", {"project_id": "prj_a", "key": "k", "environment": "dev"}, "dev")
        assert r.json()["decision"]["decision"] == "DENY"
        assert "TOOL_NOT_APPROVED" in [f["code"] for f in r.json()["decision"]["findings"]]
    finally:
        await client.patch(f"/v1/tools/{cfg['id']}", json={"enabled": True}, headers=api.h(admin))
    r = await api.execute("config_agent", "config.read", {"project_id": "prj_a", "key": "k", "environment": "dev"}, "dev")
    assert r.json()["decision"]["decision"] == "ALLOW"
    ops = next(t for t in tools if t["name"] == "ops.exec")
    r = await client.patch(f"/v1/tools/{ops['id']}", json={"enabled": True}, headers=api.h(admin))
    assert r.status_code == 409  # no schema -> cannot be enabled


async def test_evaluator_exception_fails_closed(api, monkeypatch, mock_calls):
    import agentshield.policy.engine as eng

    def boom(*a, **k):
        raise RuntimeError("evaluator bug")

    monkeypatch.setattr(eng, "_match", boom)
    before = (await mock_calls())["total"]
    r = await api.execute("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "staging"}, "staging")
    d = r.json()["decision"]
    assert d["decision"] == "DENY" and "ENGINE_ERROR" in [f["code"] for f in d["findings"]]
    assert (await mock_calls())["total"] == before


async def test_no_audit_no_execution(api, monkeypatch, mock_calls):
    import agentshield.gateway.service as svc

    async def broken(*a, **k):
        raise RuntimeError("audit store down")

    monkeypatch.setattr(svc, "append_audit", broken)
    before = (await mock_calls())["total"]
    r = await api.execute("project_status_agent", "project.read_status", {"project_id": "prj_apollo", "environment": "staging"}, "staging")
    assert r.status_code == 503 and r.json()["error"]["code"] == "AUDIT_UNAVAILABLE"
    assert (await mock_calls())["total"] == before


async def test_upstream_failure_fails_closed(api, client, admin_db):
    admin_db.execute("UPDATE mcp_servers SET url = 'http://mock-mcp.test/nonexistent/mcp' WHERE name = 'mock-mcp-workspace'"
                     " AND tenant_id = (SELECT id FROM tenants WHERE slug = 'acme')")
    try:
        r = await api.execute("docs_helper_agent", "files.read", {"path": "docs/runbook.md"})
        assert r.status_code == 502 and r.json()["error"]["code"] == "UPSTREAM_ERROR"
        assert await api.audit(event_type="tool_call.execution_failed")
    finally:
        admin_db.execute("UPDATE mcp_servers SET url = 'http://mock-mcp.test/workspace/mcp' WHERE name = 'mock-mcp-workspace'")


async def test_environment_mismatch_denied(api):
    r = await api.evaluate("deployment_agent", "deployment.apply", DEPLOY, "staging")
    d = r.json()
    assert d["decision"] == "DENY" and "ENVIRONMENT_MISMATCH" in [f["code"] for f in d["findings"]]


async def test_audit_is_append_only(app_db, admin_db):
    for conn in (app_db, admin_db):
        for sql in ("UPDATE audit_events SET event_type = 'x'", "DELETE FROM audit_events", "TRUNCATE audit_events",
                    "UPDATE tool_call_decisions SET decision = 'ALLOW'"):
            with pytest.raises(psycopg.Error):
                conn.execute(sql)


async def test_rls_hides_rows_without_tenant(app_db):
    assert app_db.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
    assert app_db.execute("SELECT count(*) FROM users").fetchone()[0] == 0
    tid = app_db.execute("SELECT id FROM tenants LIMIT 1").fetchone()
    assert tid is None
    with pytest.raises(psycopg.Error):
        app_db.execute("INSERT INTO tenants (slug, name) VALUES ('evil', 'Evil')")


async def test_rls_blocks_cross_tenant_rows(app_db, admin_db):
    acme, globex = (admin_db.execute("SELECT id FROM tenants WHERE slug = %s", (s,)).fetchone()[0] for s in ("acme", "globex"))
    with app_db.transaction():
        app_db.execute("SELECT set_config('app.tenant_id', %s, true)", (str(acme),))
        n = app_db.execute("SELECT count(*) FROM agents WHERE tenant_id = %s", (globex,)).fetchone()[0]
        assert n == 0
        with pytest.raises(psycopg.Error), app_db.transaction():
            app_db.execute("INSERT INTO agents (tenant_id, name) VALUES (%s, 'smuggled')", (globex,))


async def test_audit_chain_verify_ok(api, client):
    r = await client.get("/v1/audit-events/verify", headers=api.h(await api.login("admin@acme.example")))
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["checked"] > 10
    r = await client.get("/v1/audit-events/verify", headers=api.h(await api.login("analyst@acme.example")))
    assert r.status_code == 403
