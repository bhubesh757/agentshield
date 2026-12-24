"""Production bootstrap (D-036): create one tenant, its first admin and its active policy bundle.

    python -m agentshield.bootstrap --tenant "Acme Corp" --admin-email admin@acme.com --policy policies/default.yaml

Works in any APP_ENV (it is the non-dev path; the demo seed stays dev-only). Runs as the OWNER role
(DATABASE_ADMIN_URL / MIGRATION_DATABASE_URL), after `alembic upgrade head`.
The admin password comes from env AGENTSHIELD_BOOTSTRAP_PASSWORD or stdin (prompted without echo on a
TTY); it is never printed or logged. The bundle must load and lint without errors; it is installed as
the active v1 with author 'bootstrap'. Idempotent: re-running with the same tenant changes nothing that
already exists (no password reset, no second bundle). Every change is audited in the tenant's chain.
Exit codes: 0 ok (created or already present), 2 bad input, 3 database error.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import re
import sys
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from agentshield.audit.writer import append_audit
from agentshield.auth.tokens import hash_password
from agentshield.config import Settings, get_settings
from agentshield.db.models import PolicyBundleRow, Tenant, User
from agentshield.db.session import Database
from agentshield.policy.engine import load_bundle
from agentshield.policy.lint import has_errors, lint_bundle
from agentshield.policy.models import PolicyLoadError

PASSWORD_ENV = "AGENTSHIELD_BOOTSTRAP_PASSWORD"
MIN_PASSWORD = 12
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
ACTOR = "bootstrap"


class BootstrapError(Exception):
    pass


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")[:63]
    if not slug:
        raise BootstrapError("tenant name must contain letters or digits")
    return slug


def read_password(stdin: Any = None) -> str:
    pw = os.environ.get(PASSWORD_ENV)
    if not pw:
        stdin = stdin or sys.stdin
        pw = getpass.getpass("Admin password: ") if stdin.isatty() else stdin.readline().rstrip("\r\n")
    if len(pw) < MIN_PASSWORD:
        raise BootstrapError(f"admin password must be at least {MIN_PASSWORD} characters")
    return pw


async def bootstrap(settings: Settings, *, tenant_name: str, admin_email: str, policy_source: str,
                    password: str, slug: str | None = None) -> dict[str, Any]:
    """Returns {"tenant_id", "slug", "created": [...], "existing": [...]}; raises BootstrapError on bad input."""
    email = admin_email.strip().lower()
    if not _EMAIL.match(email):
        raise BootstrapError("admin email is not valid")
    slug = slug or slugify(tenant_name)
    try:
        bundle = load_bundle(policy_source)
    except PolicyLoadError as exc:
        raise BootstrapError(f"policy does not load: {str(exc)[:300]}") from None
    findings = lint_bundle(bundle)
    lint = [f.to_dict() for f in findings]
    if has_errors(findings):
        codes = sorted({f["code"] for f in lint if f["severity"] == "error"})
        raise BootstrapError(f"policy has lint errors: {', '.join(codes)}")

    owner = settings.model_copy(update={"DATABASE_URL": settings.admin_url, "DB_POOL_SIZE": 1})
    db = Database(owner)
    created: list[str] = []
    existing: list[str] = []
    try:
        async with db.unscoped_tx() as s:
            tid = (await s.execute(select(Tenant.id).where(Tenant.slug == slug))).scalar_one_or_none()
        new_tenant = tid is None
        tid = tid or uuid.uuid4()
        async with db.tenant_tx(tid) as s:
            common = {"tenant_id": tid, "actor_type": "system", "actor_id": ACTOR}
            if new_tenant:
                s.add(Tenant(id=tid, slug=slug, name=tenant_name.strip()[:200]))
                await s.flush()
                created.append("tenant")
                await append_audit(s, event_type="bootstrap.tenant_created", payload={"slug": slug},
                                   summary=f"Tenant {slug} bootstrapped", **common)
            else:
                existing.append("tenant")
            user = (await s.execute(select(User.id).where(User.tenant_id == tid, User.email == email))).scalar_one_or_none()
            if user is None:
                uid = uuid.uuid4()
                s.add(User(id=uid, tenant_id=tid, email=email, display_name="Bootstrap admin", role="admin",
                           password_hash=hash_password(password)))
                await s.flush()
                created.append("admin")
                await append_audit(s, event_type="bootstrap.admin_created", payload={"user_id": uid, "email": email},
                                   summary=f"First admin {email} created", **common)
            else:
                existing.append("admin")  # never resets an existing password
            active = (await s.execute(select(PolicyBundleRow.id).where(
                PolicyBundleRow.tenant_id == tid, PolicyBundleRow.status == "active"))).scalar_one_or_none()
            any_bundle = (await s.execute(select(PolicyBundleRow.id).where(
                PolicyBundleRow.tenant_id == tid).limit(1))).scalar_one_or_none()
            if active is None and any_bundle is None:
                bid = uuid.uuid4()
                s.add(PolicyBundleRow(id=bid, tenant_id=tid, version=1, name=bundle.name, status="active",
                                      yaml_source=policy_source, sha256=bundle.sha256, author_label=ACTOR,
                                      lint_report=lint, activated_at=func.now()))
                await s.flush()
                created.append("policy")
                await append_audit(s, event_type="policy.activated",
                                   payload={"policy_bundle_id": bid, "version": 1, "sha256": bundle.sha256,
                                            "author": ACTOR, "via": "bootstrap"},
                                   summary="Policy v1 installed by bootstrap", **common)
            else:
                existing.append("policy")
    finally:
        await db.dispose()
    return {"tenant_id": str(tid), "slug": slug, "created": created, "existing": existing}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agentshield.bootstrap", description=__doc__.split("\n")[0])
    ap.add_argument("--tenant", required=True, help="tenant display name")
    ap.add_argument("--slug", help="tenant slug (default: derived from --tenant)")
    ap.add_argument("--admin-email", required=True)
    ap.add_argument("--policy", required=True, help="path to the policy bundle YAML")
    args = ap.parse_args(argv)
    try:
        policy = Path(args.policy).read_text(encoding="utf-8")
        password = read_password()
        result = asyncio.run(bootstrap(get_settings(), tenant_name=args.tenant, admin_email=args.admin_email,
                                       policy_source=policy, password=password, slug=args.slug))
    except (BootstrapError, OSError, UnicodeDecodeError) as exc:
        print(f"bootstrap: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - never print connection strings
        print(f"bootstrap: database error ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(f"tenant {result['slug']} ({result['tenant_id']}): created {result['created'] or 'nothing'}, "
          f"already present {result['existing'] or 'nothing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
