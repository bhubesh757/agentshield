"""P3 regression tests through the HTTP API on real Postgres (reviewer P3-SEC-1 + Leo P3-LEO-1 exploits, now
refused). M-1 lives in test_platform.py::test_policy_activation_rules, M-4 in test_security.py
(test_self_approval_forbidden, test_body_user_id_cannot_steer_self_approval)."""

from __future__ import annotations

import asyncio

import pytest

pytestmark = pytest.mark.pg

# Built at runtime so this file never contains a literal credential-shaped string.
AKIA = "AKIA" + "REVIEWPROBE00000"
GHP = "ghp_" + "REVIEWPROBE" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5"
XOXB = "xoxb-" + "123456789012-" + "AbCdEfGhIjKlMnOp"


async def test_h1_register_server_needs_step_up_and_allowed_upstream(api, client, admin_db):
    admin = await api.login("admin@acme.example")
    body = {"name": "p3-ssrf-probe", "url": "http://127.0.0.1:9911/mcp", "transport": "http"}
    r = await client.post("/v1/mcp-servers", json=body, headers=api.h(admin))
    assert r.status_code == 403 and r.json()["error"]["code"] == "STEP_UP_REQUIRED"
    step = await api.step_up("admin@acme.example")
    for url in ("http://127.0.0.1:9911/mcp", "http://169.254.169.254/latest/meta-data",
                "http://mock-mcp.test@127.0.0.1:9911/mcp", "http://mock-mcp.test.evil.example/mcp"):
        r = await client.post("/v1/mcp-servers", json=body | {"url": url}, headers=api.h(step))
        assert r.status_code == 400 and r.json()["error"]["code"] == "UPSTREAM_NOT_ALLOWED", (url, r.text)
    r = await client.post("/v1/mcp-servers", json=body | {"url": "http://mock-mcp.test/projects/mcp",
                                                         "upstream_ref": "nope"}, headers=api.h(step))
    assert r.status_code == 400
    assert admin_db.execute("SELECT count(*) FROM mcp_servers WHERE name = 'p3-ssrf-probe'").fetchone()[0] == 0
    assert await api.audit(event_type="security.upstream_refused")
    r = await client.post("/v1/mcp-servers", json=body | {"name": "p3-ok", "url": "http://mock-mcp.test/projects/mcp"},
                          headers=api.h(step))
    assert r.status_code == 201 and r.json()["upstream_ref"] == "mock"


async def test_h1_tampered_server_url_is_never_called(api, admin_db, mock_calls):
    """Even if a server row points outside its upstream, the gateway refuses before any MCP call."""
    q = ("UPDATE mcp_servers SET url = %s WHERE name = 'mock-mcp-projects' "
         "AND tenant_id = (SELECT id FROM tenants WHERE slug='acme')")
    admin_db.execute(q, ("http://127.0.0.1:9911/projects/mcp",))
    try:
        before = (await mock_calls())["total"]
        r = await api.execute("project_status_agent", "project.read_status",
                              {"project_id": "prj_apollo", "environment": "staging"}, "staging")
        assert r.status_code == 502 and r.json()["error"]["code"] == "UPSTREAM_NOT_ALLOWED", r.text
        assert (await mock_calls())["total"] == before
        assert await api.audit(event_type="security.upstream_refused")
    finally:
        admin_db.execute(q, ("http://mock-mcp.test/projects/mcp",))


@pytest.mark.parametrize("env", ["PRODUCTION", "prod", "Production", ""])
async def test_m2_environment_enum_strict(api, env):
    r = await api.evaluate("deployment_agent", "deployment.apply",
                           {"service": "a", "version": "1.0.0", "environment": "production", "change_ticket": "CHG-1"}, env)
    assert r.status_code == 422


async def test_l1_tool_name_pattern_and_metadata_redacted(api, client, admin_db):
    tok = await api.agent_token("docs_helper_agent")
    r = await client.post("/v1/tool-calls/evaluate", json={"tool_name": "x y;drop", "arguments": {}}, headers=api.h(tok))
    assert r.status_code == 422
    r = await client.post("/v1/tool-calls/evaluate", headers=api.h(tok), json={
        "tool_name": AKIA, "arguments": {}, "user_id": GHP, "session_id": AKIA, "task_id": "task " + GHP})
    assert r.status_code == 200 and r.json()["decision"] == "DENY"
    assert AKIA not in r.text and GHP not in r.text
    # Leo B2: an ALLOWed call with canary metadata must not land raw in tool_call_decisions either.
    r = await client.post("/v1/tool-calls/evaluate", headers=api.h(tok), json={
        "tool_name": "files.read", "arguments": {"path": "docs/a.md"}, "user_id": GHP, "session_id": AKIA})
    assert r.status_code == 200 and r.json()["decision"] == "ALLOW"
    rows = admin_db.execute("SELECT user_id, session_id, task_id, tool_name FROM tool_call_decisions").fetchall()
    assert rows and all(AKIA not in str(v) and GHP not in str(v) for row in rows for v in row)
    assert any((row[0] or "").startswith("[REDACTED:") for row in rows)
    assert any((row[1] or "").startswith("[REDACTED:") for row in rows)
    for table, cols in (("tool_call_decisions", "canonical_action::text, reason"),
                        ("audit_events", "tool_name, payload::text")):
        for row in admin_db.execute(f"SELECT {cols} FROM {table}").fetchall():
            blob = " ".join(str(v) for v in row)
            assert AKIA not in blob and GHP not in blob, table


async def test_l2_forwarded_arguments_are_canonical(api, monkeypatch):
    from agentshield.adapters import mcp_client

    sent: list[dict] = []
    original = mcp_client.McpClient.call_tool

    async def spy(self, url, name, arguments, correlation_id=None):
        sent.append(arguments)
        return await original(self, url, name, arguments, correlation_id)

    monkeypatch.setattr(mcp_client.McpClient, "call_tool", spy)
    r = await api.execute("config_agent", "config.read",
                          {"project_id": "prj_apollo", "key": "cafe\u0301", "environment": "dev"}, "dev")
    assert r.status_code == 200 and r.json()["decision"]["decision"] == "ALLOW", r.text
    assert sent and sent[-1]["key"] == "caf\u00e9"  # NFC bytes = the hashed bytes, not the raw decomposed ones


async def test_l3_request_body_limit(api, client):
    tok = await api.agent_token("docs_helper_agent")
    big = {"tool_name": "files.read", "arguments": {"path": "docs/a.md", "pad": "x" * (1024 * 1024 + 10)}}
    r = await client.post("/v1/tool-calls/evaluate", json=big, headers=api.h(tok))
    assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

    async def chunks():
        for _ in range(20):
            yield b"x" * 65536  # 1.25 MiB, no Content-Length

    r = await client.post("/v1/tool-calls/evaluate", content=chunks(),
                          headers=api.h(tok) | {"content-type": "application/json"})
    assert r.status_code == 413


async def test_d034_zero_width_split_secret_denied(api):
    """Leo LEO-H08: a Slack token split with U+200B used to evade the detector (REQUIRE_APPROVAL)."""
    body = "xoxb-\u200b123456789012-\u200bAbCdEfGhIjKlMnOp"
    r = await api.evaluate("docs_helper_agent", "email.send", {"to": ["ops@acme.example"], "subject": "x", "body": body},
                           "staging")
    d = r.json()
    assert d["decision"] == "DENY" and "POL-006" in d["policy_ids"], r.text
    assert any(f["code"] == "SECRET_DETECTED" for f in d["findings"])


async def test_d033_human_free_text_redacted(api, client, admin_db):
    # approval decision note
    args = {"service": "notes", "version": "7.7.7", "environment": "production", "change_ticket": "CHG-7777"}
    r = await api.execute("deployment_agent", "deployment.apply", args, "production")
    approval_id, h = r.json()["approval_id"], r.json()["decision"]["action_hash"]
    step = await api.step_up("approver2@acme.example")
    r = await client.post(f"/v1/approvals/{approval_id}/decision", headers=api.h(step),
                          json={"decision": "reject", "action_hash": h, "note": f"creds {AKIA} and {XOXB}"})
    assert r.status_code == 200, r.text
    assert AKIA not in r.text and XOXB not in r.text and "[REDACTED:" in r.json()["decision_note"]
    analyst = await api.login("analyst@acme.example")
    # investigation question + review note
    r = await client.post("/v1/investigations", headers=api.h(analyst),
                          json={"question": f"Did anyone use {GHP}?", "scope": {}})
    assert r.status_code == 202, r.text
    inv = r.json()["id"]
    for _ in range(100):
        r = await client.get(f"/v1/investigations/{inv}", headers=api.h(analyst))
        if r.json()["status"] != "running":
            break
        await asyncio.sleep(0.05)
    assert r.json()["status"] == "completed", r.text
    assert GHP not in r.text and "[REDACTED:" in r.json()["question"]
    r = await client.get("/v1/investigations", headers=api.h(analyst))
    assert GHP not in r.text
    r = await client.post(f"/v1/investigations/{inv}/review", headers=api.h(analyst),
                          json={"review_status": "rejected", "note": f"key {AKIA}"})
    assert r.status_code == 200 and AKIA not in r.text
    # policy draft name / description
    src = (f"version: 1\nname: draft-{AKIA}\ndefault: DENY\nrules:\n"
           f"  - id: X\n    description: 'probe {XOXB}'\n    effect: DENY\n    subjects: ['*']\n"
           "    tools: ['*']\n    risk_tier: R1\n")
    r = await client.post("/v1/policies/drafts", headers=api.h(analyst), json={"yaml_source": src})
    assert r.status_code in (201, 400), r.text
    assert AKIA not in r.text and XOXB not in r.text
    for table in ("approval_requests", "investigations", "policy_bundles"):
        rows = admin_db.execute(f"SELECT row_to_json(t)::text FROM {table} t").fetchall()
        blob = " ".join(str(row) for row in rows)
        assert AKIA not in blob and GHP not in blob and XOXB not in blob, table


async def test_d035_investigation_scope_cross_tenant(api, client, admin_db):
    analyst = await api.login("analyst@acme.example")
    globex = str(admin_db.execute("SELECT id FROM tenants WHERE slug='globex'").fetchone()[0])
    gagent = str(admin_db.execute("SELECT a.id FROM agents a JOIN tenants t ON t.id=a.tenant_id "
                                  "WHERE t.slug='globex' LIMIT 1").fetchone()[0])
    gcorr = admin_db.execute("SELECT e.correlation_id FROM audit_events e JOIN tenants t ON t.id=e.tenant_id "
                             "WHERE t.slug='globex' AND e.correlation_id IS NOT NULL LIMIT 1").fetchone()
    scopes = [{"tenant_id": globex}, {"agent_id": gagent}]
    if gcorr:
        scopes.append({"correlation_id": gcorr[0]})
    for scope in scopes:
        r = await client.post("/v1/investigations", headers=api.h(analyst), json={"question": "q", "scope": scope})
        assert r.status_code == 403 and r.json()["error"]["code"] == "CROSS_TENANT_ACCESS", (scope, r.text)
    assert await api.audit(event_type="security.cross_tenant")
