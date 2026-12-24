"""Local dev runner without Docker (D-015).

    cd backend && .venv/bin/python run_dev.py [--port 8000] [--no-mock] [--reset]

1. starts a real PostgreSQL 16 via pgserver in backend/.pgdata/dev (kept between runs; --reset wipes it),
2. creates database `agentshield`, runs `alembic upgrade head` as the owner,
3. seeds seed/demo.yaml + policies/default.yaml if the DB is empty,
4. serves Arjun's mock MCP on 127.0.0.1:9100 (unless --no-mock or the port is taken),
5. serves the API on 127.0.0.1:8000, connected as the restricted role agentshield_app.

Dev logins: admin@acme.example / approver@acme.example / approver2@acme.example /
analyst@acme.example / admin@globex.example, password = DEV_SEED_PASSWORD (default agentshield-dev).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import socket
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parent
REPO = BACKEND.parent
sys.path[:0] = [str(BACKEND), str(REPO)]


def _port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _is_mock(port: int) -> bool:
    import json
    import urllib.request

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
            return "servers" in json.loads(r.read())
    except Exception:  # noqa: BLE001
        return False


def ensure_jwt_secret(env: dict[str, str] | os._Environ[str]) -> bool:
    """D-032/L-4: never fall back to the published dev secret; a fresh random one per run if unset.
    Returns True if one was generated (tokens then die on restart, by design)."""
    if env.get("JWT_SECRET"):
        return False
    import secrets as _secrets

    env["JWT_SECRET"] = _secrets.token_urlsafe(48)
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--mock-port", type=int, default=9100)
    ap.add_argument("--no-mock", action="store_true")
    ap.add_argument("--reset", action="store_true", help="delete the dev database directory first")
    args = ap.parse_args()

    import pgserver
    import psycopg

    datadir = BACKEND / ".pgdata" / "dev"
    if args.reset and datadir.exists():
        shutil.rmtree(datadir)
    datadir.parent.mkdir(parents=True, exist_ok=True)
    srv = pgserver.get_server(str(datadir), cleanup_mode="stop")
    base = f"postgresql://postgres:@/postgres?host={datadir}"
    with psycopg.connect(base, autocommit=True) as c:
        if not c.execute("SELECT 1 FROM pg_database WHERE datname = 'agentshield'").fetchone():
            c.execute("CREATE DATABASE agentshield")
    admin_url = f"postgresql://postgres:@/agentshield?host={datadir}"
    app_url = f"postgresql://agentshield_app:agentshield_app_dev@/agentshield?host={datadir}"

    os.environ.setdefault("APP_ENV", "development")
    os.environ["DATABASE_ADMIN_URL"] = admin_url
    os.environ["DATABASE_URL"] = app_url
    os.environ["MOCK_MCP_BASE_URL"] = f"http://127.0.0.1:{args.mock_port}"
    os.environ.setdefault("AUTO_SEED", "false")
    if ensure_jwt_secret(os.environ):
        print("JWT_SECRET not set: generated a random one for this run")

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    cfg.attributes["database_url"] = admin_url
    command.upgrade(cfg, "head")

    from agentshield.seed import seed_if_empty

    print("seed:", "loaded demo data" if seed_if_empty() else "already seeded")
    mock_base = os.environ["MOCK_MCP_BASE_URL"].rstrip("/")
    with psycopg.connect(admin_url, autocommit=True) as c:  # dev only: point seeded servers at this mock
        c.execute("UPDATE mcp_servers SET url = %s || regexp_replace(url, '^https?://[^/]+', ''), "
                  "upstream_ref = COALESCE(upstream_ref, 'mock')", (mock_base,))

    import uvicorn

    servers = [uvicorn.Server(uvicorn.Config("agentshield.main:app", host="127.0.0.1", port=args.port, log_level="info"))]
    if not args.no_mock:
        if _port_free(args.mock_port):
            servers.append(uvicorn.Server(uvicorn.Config("mock_mcp.app:app", host="127.0.0.1", port=args.mock_port,
                                                         log_level="warning")))
            print(f"mock MCP on http://127.0.0.1:{args.mock_port}")
        elif _is_mock(args.mock_port):
            print(f"mock MCP already running on port {args.mock_port}; using it")
        else:
            print(f"port {args.mock_port} is used by something that is not the mock MCP; "
                  f"pass --mock-port <free port>", file=sys.stderr)
            return 2
    print(f"API on http://127.0.0.1:{args.port}  (docs: /docs)")
    try:
        asyncio.run(_serve(servers))
    except KeyboardInterrupt:
        pass
    finally:
        del srv  # pgserver stops postgres when the last handle goes away (cleanup_mode="stop")
    return 0


async def _serve(servers: list) -> None:  # type: ignore[type-arg]
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    sys.exit(main())
