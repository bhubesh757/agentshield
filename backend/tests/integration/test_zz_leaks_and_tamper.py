"""Runs last (file name): canary sweep over every table and captured logs, then chain tampering."""

from __future__ import annotations

import pytest

from tests.conftest import CANARIES, CANARY_NEEDLES
from tests.integration.conftest import LOG_BUFFER

pytestmark = pytest.mark.pg


async def test_inject_every_canary_through_the_gateway(api):
    for cid, _, value in CANARIES:
        r = await api.execute("config_agent", "config.read",
                              {"project_id": "prj_apollo", "key": f"k_{cid}", "environment": "staging", "value_hint": value},
                              "staging", session_id=f"canary-{cid}")
        assert r.status_code == 200, r.text
        assert r.json()["decision"]["decision"] == "DENY", cid
        for needle in CANARY_NEEDLES:
            assert needle not in r.text
        # also through evaluate, and as a schema-invalid argument
        r = await api.evaluate("project_status_agent", "project.read_status", {"project_id": value, "environment": "dev"}, "dev")
        for needle in CANARY_NEEDLES:
            assert needle not in r.text


async def test_canaries_absent_from_every_table(admin_db):
    tables = [r[0] for r in admin_db.execute(
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'").fetchall()]
    assert "audit_events" in tables and "tool_call_decisions" in tables
    hits = []
    for t in tables:
        for (row,) in admin_db.execute(f'SELECT row_to_json(x)::text FROM "{t}" x').fetchall():
            for needle in CANARY_NEEDLES:
                if needle in row:
                    hits.append((t, needle))
    assert hits == []
    # and the canary calls really were recorded (redacted)
    n = admin_db.execute("SELECT count(*) FROM audit_events WHERE payload::text LIKE '%[REDACTED:%'").fetchone()[0]
    assert n > 0


async def test_canaries_absent_from_logs():
    logs = LOG_BUFFER.getvalue()
    assert logs, "expected captured log lines"
    for needle in CANARY_NEEDLES:
        assert needle not in logs


async def test_tampering_is_detected(api, client, admin_db):
    admin = await api.login("admin@acme.example")
    assert (await client.get("/v1/audit-events/verify", headers=api.h(admin))).json()["ok"] is True
    tid = admin_db.execute("SELECT id FROM tenants WHERE slug='acme'").fetchone()[0]
    seq = admin_db.execute("SELECT seq FROM audit_events WHERE tenant_id=%s ORDER BY seq LIMIT 1 OFFSET 3", (tid,)).fetchone()[0]
    # A superuser bypasses the trigger deliberately to simulate an attacker with DB owner access.
    with admin_db.transaction():
        admin_db.execute("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        admin_db.execute("UPDATE audit_events SET payload = payload || '{\"summary\": \"nothing happened\"}' WHERE seq = %s", (seq,))
        admin_db.execute("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
    r = (await client.get("/v1/audit-events/verify", headers=api.h(admin))).json()
    assert r["ok"] is False and r["first_bad_seq"] == seq
    # deletion of an event is detected as a broken link too (globex chain)
    gid = admin_db.execute("SELECT id FROM tenants WHERE slug='globex'").fetchone()[0]
    gseq = admin_db.execute("SELECT seq FROM audit_events WHERE tenant_id=%s ORDER BY seq LIMIT 1", (gid,)).fetchone()[0]
    with admin_db.transaction():
        admin_db.execute("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        admin_db.execute("DELETE FROM audit_events WHERE seq = %s", (gseq,))
        admin_db.execute("ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete")
    g = (await client.get("/v1/audit-events/verify", headers=api.h(await api.login("admin@globex.example")))).json()
    assert g["ok"] is False
