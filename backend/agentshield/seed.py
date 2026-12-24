"""Development seed: `python -m agentshield.seed [--force]` (from backend/).

Loads seed/demo.yaml (Arjun) and installs policies/default.yaml as the active v1 bundle for each
tenant (author "system", D-007). Runs as the OWNER role (DATABASE_ADMIN_URL), sync psycopg.
Idempotent: does nothing if any tenant exists (unless --force on an empty DB). Refuses to run
outside APP_ENV=development.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg
import yaml
from psycopg.types.json import Jsonb

from agentshield.auth.tokens import hash_password
from agentshield.canonical import canonical_hash
from agentshield.config import REPO_ROOT, Settings, get_settings
from agentshield.policy.engine import load_bundle
from agentshield.policy.lint import lint_bundle


def _conninfo(url: str) -> str:
    parts = urlsplit(url)
    scheme = parts.scheme.split("+")[0]
    if scheme == "postgres":
        scheme = "postgresql"
    return parts._replace(scheme=scheme).geturl()


def _server_url(seed_url: str, base: str) -> str:
    path = urlsplit(seed_url).path
    return base.rstrip("/") + path


def _upstream_ref(upstreams: list[Any], url: str) -> str | None:
    """D-024: seeded servers reference the operator upstream covering their URL (None -> calls fail closed)."""
    from agentshield.adapters.upstreams import UpstreamNotAllowed, match_upstream

    try:
        return match_upstream(upstreams, url).ref
    except UpstreamNotAllowed:
        return None


def seed_database(conn: psycopg.Connection[Any], settings: Settings) -> dict[str, int]:
    from agentshield.adapters.upstreams import parse_upstreams

    upstreams = parse_upstreams(settings)
    seed_path = Path(settings.SEED_FILE)
    doc = yaml.safe_load(seed_path.read_text())
    policy_rel = doc.get("policy_bundle") or "policies/default.yaml"
    policy_path = Path(settings.policy_path) if settings.policy_path else REPO_ROOT / policy_rel
    policy_src = policy_path.read_text()
    bundle = load_bundle(policy_src)
    pw_hash = hash_password(settings.DEV_SEED_PASSWORD)
    counts = {"tenants": 0, "users": 0, "agents": 0, "tools": 0, "servers": 0}
    with conn.cursor() as cur:
        for t in doc.get("tenants", []):
            tid = uuid.uuid4()
            cur.execute("INSERT INTO tenants (id, slug, name) VALUES (%s, %s, %s)", (tid, t["slug"], t.get("display_name") or t["slug"]))
            counts["tenants"] += 1
            for u in t.get("users", []):
                cur.execute("INSERT INTO users (tenant_id, email, display_name, role, password_hash) VALUES (%s,%s,%s,%s,%s)",
                            (tid, u["email"].lower(), u.get("display_name"), u["role"], pw_hash))
                counts["users"] += 1
            servers: dict[str, uuid.UUID] = {}
            for m in t.get("mcp_servers", []):
                sid = uuid.uuid4()
                servers[m["name"]] = sid
                url = _server_url(m["url"], settings.MOCK_MCP_BASE_URL)
                cur.execute("INSERT INTO mcp_servers (id, tenant_id, name, url, transport, upstream_ref) "
                            "VALUES (%s,%s,%s,%s,%s,%s)",
                            (sid, tid, m["name"], url, m.get("transport", "http"),
                             m.get("upstream_ref") or _upstream_ref(upstreams, url)))
                counts["servers"] += 1
            tiers: dict[str, str] = {}
            for tool in t.get("tools", []):
                schema = tool.get("input_schema")
                tiers[tool["name"]] = tool["risk_tier"]
                cur.execute(
                    """INSERT INTO tools (tenant_id, server_id, name, description, version, input_schema, schema_sha256,
                       risk_tier, data_classification, owner, target_field, enabled, review_status)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (tid, servers.get(tool.get("server")), tool["name"], tool.get("description"), str(tool.get("version", "1.0.0")),
                     Jsonb(schema) if schema is not None else None, canonical_hash(schema) if schema is not None else None,
                     tool["risk_tier"], tool.get("data_classification", "internal"), tool.get("owner"),
                     tool.get("target_field"), bool(tool.get("enabled", False)) and schema is not None,
                     tool.get("review_status", "pending_review")))
                counts["tools"] += 1
            for a in t.get("agents", []):
                cur.execute("INSERT INTO agents (tenant_id, name, owner, trust_level, allowed_tools) VALUES (%s,%s,%s,%s,%s)",
                            (tid, a["name"], a.get("owner"), a.get("trust_level", "standard"), list(a.get("allowed_tools", []))))
                counts["agents"] += 1
            lint = [f.to_dict() for f in lint_bundle(bundle, tools=tiers)]
            cur.execute(
                """INSERT INTO policy_bundles (tenant_id, version, name, status, yaml_source, sha256, author_label,
                   lint_report, activated_at) VALUES (%s, 1, %s, 'active', %s, %s, 'system', %s, now())""",
                (tid, bundle.name, policy_src, bundle.sha256, Jsonb(lint)))
    return counts


def seed_if_empty(settings: Settings | None = None, force: bool = False) -> bool:
    settings = settings or get_settings()
    if not settings.is_dev:
        raise RuntimeError("seeding is only allowed with APP_ENV=development")
    with psycopg.connect(_conninfo(settings.admin_url)) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM tenants")
            n = cur.fetchone()[0]  # type: ignore[index]
        if n:
            return False
        seed_database(conn, settings)
        conn.commit()
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Seed the AgentShield dev database")
    ap.parse_args(argv)
    created = seed_if_empty()
    print("seeded" if created else "database already has tenants; nothing to do")
    return 0


if __name__ == "__main__":
    sys.exit(main())
