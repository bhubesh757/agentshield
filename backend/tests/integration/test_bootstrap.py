"""D-036: production bootstrap CLI on real Postgres (APP_ENV=production)."""

from __future__ import annotations

import io

import pytest

from agentshield.bootstrap import BootstrapError, bootstrap, main, read_password
from agentshield.config import REPO_ROOT, Settings

pytestmark = pytest.mark.pg

POLICY = (REPO_ROOT / "policies" / "default.yaml").read_text()
PW = "correct-horse-battery-staple"


@pytest.fixture
def prod_settings(pg_urls, seeded):  # seed first: the demo seed only runs on an empty DB
    return Settings(APP_ENV="production", JWT_SECRET="p" * 48, DATABASE_URL=pg_urls["app"],
                    DATABASE_ADMIN_URL=pg_urls["admin"])


async def test_bootstrap_creates_tenant_admin_policy_idempotently(prod_settings, admin_db):
    r = await bootstrap(prod_settings, tenant_name="Initech Ltd", admin_email="Root@Initech.example",
                        policy_source=POLICY, password=PW)
    assert r["slug"] == "initech-ltd" and r["created"] == ["tenant", "admin", "policy"]
    tid = r["tenant_id"]
    u = admin_db.execute("SELECT role, password_hash FROM users WHERE tenant_id=%s AND email='root@initech.example'",
                         (tid,)).fetchone()
    assert u[0] == "admin" and PW not in u[1] and u[1].startswith("$2")
    b = admin_db.execute("SELECT version, status, author_label, activated_at FROM policy_bundles WHERE tenant_id=%s",
                         (tid,)).fetchall()
    assert len(b) == 1 and b[0][:3] == (1, "active", "bootstrap") and b[0][3] is not None
    events = [e[0] for e in admin_db.execute("SELECT event_type FROM audit_events WHERE tenant_id=%s ORDER BY seq",
                                             (tid,)).fetchall()]
    assert events == ["bootstrap.tenant_created", "bootstrap.admin_created", "policy.activated"]
    blob = str(admin_db.execute("SELECT payload::text FROM audit_events WHERE tenant_id=%s", (tid,)).fetchall())
    assert PW not in blob
    # second run: nothing changes, password not reset
    r2 = await bootstrap(prod_settings, tenant_name="Initech Ltd", admin_email="root@initech.example",
                         policy_source=POLICY, password="another-long-password")
    assert r2["created"] == [] and r2["existing"] == ["tenant", "admin", "policy"] and r2["tenant_id"] == tid
    assert admin_db.execute("SELECT password_hash FROM users WHERE tenant_id=%s", (tid,)).fetchone()[0] == u[1]
    assert admin_db.execute("SELECT count(*) FROM audit_events WHERE tenant_id=%s", (tid,)).fetchone()[0] == 3


async def test_bootstrap_rejects_bad_input(prod_settings):
    bad_lint = "version: 1\nname: x\ndefault: ALLOW\nrules: []\n"
    with pytest.raises(BootstrapError, match="lint"):
        await bootstrap(prod_settings, tenant_name="X", admin_email="a@x.example", policy_source=bad_lint, password=PW)
    with pytest.raises(BootstrapError, match="email"):
        await bootstrap(prod_settings, tenant_name="X", admin_email="nope", policy_source=POLICY, password=PW)


def test_password_from_env_or_stdin(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_PASSWORD", PW)
    assert read_password(io.StringIO("ignored\n")) == PW
    monkeypatch.delenv("AGENTSHIELD_BOOTSTRAP_PASSWORD")
    assert read_password(io.StringIO(PW + "\n")) == PW
    with pytest.raises(BootstrapError):
        read_password(io.StringIO("short\n"))


def test_cli_exit_codes(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AGENTSHIELD_BOOTSTRAP_PASSWORD", PW)
    assert main(["--tenant", "T", "--admin-email", "a@t.example", "--policy", str(tmp_path / "missing.yaml")]) == 2
    assert PW not in capsys.readouterr().err
