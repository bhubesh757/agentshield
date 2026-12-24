"""Integration harness: real PostgreSQL 16 via pgserver (D-011/D-015, no SQLite), migrations
applied as the owner, app connected as the restricted role agentshield_app (RLS applies),
Arjun's mock_mcp mounted in-process through httpx ASGITransport.

Set AGENTSHIELD_TEST_DATABASE_ADMIN_URL (+ AGENTSHIELD_TEST_DATABASE_URL) to use an external
Postgres (CI postgres:16 service) instead of pgserver.
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import psycopg
import pytest
import pytest_asyncio

from tests.conftest import BACKEND

pytestmark = pytest.mark.pg
LOG_BUFFER = io.StringIO()


def _fail_or_skip(msg: str) -> None:
    # D-011: never a silent pass. With AGENTSHIELD_REQUIRE_PG=1 (CI) a missing Postgres FAILS the run.
    if os.environ.get("AGENTSHIELD_REQUIRE_PG") == "1":
        pytest.fail(f"PostgreSQL required (AGENTSHIELD_REQUIRE_PG=1): {msg}", pytrace=False)
    pytest.skip(f"!!! PG TESTS SKIPPED, security controls NOT verified: {msg}")


def _with_db(url: str, dbname: str) -> str:
    parts = urlsplit(url)
    return parts._replace(path=f"/{dbname}").geturl()


def _with_user(url: str, user: str, password: str) -> str:
    parts = urlsplit(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    return parts._replace(netloc=f"{user}:{password}@{host}").geturl()


@pytest.fixture(scope="session")
def pg_urls() -> Any:
    """A fresh, throwaway database per test session; dropped at teardown.

    AGENTSHIELD_TEST_DATABASE_URL (owner/superuser URL, e.g. CI postgres:16 service) is used when
    set; otherwise pgserver starts a local PostgreSQL 16 in a temp dir that is deleted on exit.
    """
    from agentshield.seed import _conninfo

    base = os.environ.get("AGENTSHIELD_TEST_DATABASE_URL")
    srv = None
    if not base:
        try:
            import pgserver

            # D-037: one data dir PER PROCESS, so concurrent test runs (other agents, CI shards) never
            # share or wait on each other's postgres. Short path: the unix socket path limit is ~104 bytes.
            tmp = Path(tempfile.gettempdir())
            if len(str(tmp)) > 60:
                tmp = Path("/tmp")
            datadir = tmp / f"aspg-{os.getpid()}-{uuid.uuid4().hex[:6]}"
            srv = pgserver.get_server(str(datadir), cleanup_mode="delete")
            base = f"postgresql://postgres:@/postgres?host={datadir}"
        except Exception as exc:  # noqa: BLE001
            _fail_or_skip(f"could not start pgserver: {exc}")
    dbname = f"agentshield_test_{uuid.uuid4().hex[:8]}"
    try:
        with psycopg.connect(_conninfo(base), autocommit=True) as c:
            c.execute(f'CREATE DATABASE "{dbname}"')
    except Exception as exc:  # noqa: BLE001
        _fail_or_skip(f"cannot create test database: {type(exc).__name__}: {exc}")
    admin = _with_db(base, dbname)
    role = os.environ.get("APP_DB_USER", "agentshield_app")
    app = _with_user(admin, role, os.environ.get("AGENTSHIELD_APP_DB_PASSWORD", "agentshield_app_dev"))

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    cfg.attributes["database_url"] = admin
    cfg.attributes["skip_logging_config"] = True
    command.upgrade(cfg, "head")
    yield {"admin": admin, "app": app, "server": srv}
    with contextlib.suppress(Exception), psycopg.connect(_conninfo(base), autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')


@pytest.fixture(scope="session")
def settings(pg_urls: dict[str, Any]) -> Any:
    from agentshield.config import Settings

    return Settings(APP_ENV="development", DATABASE_URL=pg_urls["app"], DATABASE_ADMIN_URL=pg_urls["admin"],
                    JWT_SECRET="test-secret-" + "x" * 40, MOCK_MCP_BASE_URL="http://mock-mcp.test",
                    AUTO_SEED=False, APPROVAL_TTL_SECONDS=300, DB_POOL_SIZE=5)


@pytest.fixture(scope="session")
def seeded(settings: Any) -> bool:
    from agentshield.seed import seed_if_empty

    assert seed_if_empty(settings) is True
    return True


@pytest.fixture(scope="session")
def mock_mcp_app() -> Any:
    from mock_mcp.app import app as mock_app

    return mock_app


@pytest_asyncio.fixture(scope="session")
async def app(settings: Any, seeded: bool, mock_mcp_app: Any) -> AsyncIterator[Any]:
    from agentshield.main import create_app
    from agentshield.observability.logging import configure_logging

    configure_logging(level="DEBUG", stream=LOG_BUFFER, force=True)
    application = create_app(settings, mcp_transport=httpx.ASGITransport(app=mock_mcp_app))
    yield application
    for t in list(application.state.tasks):
        t.cancel()
    await application.state.http.aclose()
    await application.state.db.dispose()


@pytest_asyncio.fixture(scope="session")
async def client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api.test") as c:
        yield c


@pytest.fixture(scope="session")
def admin_db(pg_urls: dict[str, Any]) -> Any:
    """Owner/superuser connection for test setup and tamper simulation (NOT what the app uses)."""
    from agentshield.seed import _conninfo

    conn = psycopg.connect(_conninfo(pg_urls["admin"]), autocommit=True)
    yield conn
    conn.close()


@pytest.fixture(scope="session")
def app_db(pg_urls: dict[str, Any]) -> Any:
    """Connection as the restricted app role (what the API uses)."""
    from agentshield.seed import _conninfo

    conn = psycopg.connect(_conninfo(pg_urls["app"]), autocommit=True)
    yield conn
    conn.close()


class Api:
    def __init__(self, client: httpx.AsyncClient, settings: Any) -> None:
        self.c = client
        self.settings = settings
        self._tokens: dict[str, str] = {}

    @staticmethod
    def h(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    async def login(self, email: str, password: str | None = None) -> str:
        if email not in self._tokens or password is not None:
            r = await self.c.post("/v1/auth/login", json={"email": email, "password": password or self.settings.DEV_SEED_PASSWORD})
            assert r.status_code == 200, r.text
            if password is not None:
                return r.json()["access_token"]
            self._tokens[email] = r.json()["access_token"]
        return self._tokens[email]

    async def step_up(self, email: str) -> str:
        tok = await self.login(email)
        r = await self.c.post("/v1/auth/step-up", json={"password": self.settings.DEV_SEED_PASSWORD}, headers=self.h(tok))
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    async def agent_id(self, name: str, admin_email: str = "admin@acme.example") -> str:
        r = await self.c.get("/v1/agents", headers=self.h(await self.login(admin_email)))
        return next(a["id"] for a in r.json()["items"] if a["name"] == name)

    async def agent_token(self, name: str, admin_email: str = "admin@acme.example") -> str:
        key = f"agent:{admin_email}:{name}"
        if key not in self._tokens:
            aid = await self.agent_id(name, admin_email)
            r = await self.c.post("/v1/auth/agent-token", json={"agent_id": aid}, headers=self.h(await self.login(admin_email)))
            assert r.status_code == 200, r.text
            self._tokens[key] = r.json()["access_token"]
        return self._tokens[key]

    async def execute(self, agent: str, tool: str, args: dict[str, Any], env: str | None = None,
                      admin_email: str = "admin@acme.example", **extra: Any) -> httpx.Response:
        body = {"tool_name": tool, "arguments": args, **extra}
        if env is not None:
            body["environment"] = env
        return await self.c.post("/v1/tool-calls/execute", json=body, headers=self.h(await self.agent_token(agent, admin_email)))

    async def evaluate(self, agent: str, tool: str, args: dict[str, Any], env: str | None = None,
                       admin_email: str = "admin@acme.example", **extra: Any) -> httpx.Response:
        body = {"tool_name": tool, "arguments": args, **extra}
        if env is not None:
            body["environment"] = env
        return await self.c.post("/v1/tool-calls/evaluate", json=body, headers=self.h(await self.agent_token(agent, admin_email)))

    async def audit(self, email: str = "admin@acme.example", **params: Any) -> list[dict[str, Any]]:
        r = await self.c.get("/v1/audit-events", params={"limit": 100, **params}, headers=self.h(await self.login(email)))
        assert r.status_code == 200, r.text
        return r.json()["items"]


@pytest_asyncio.fixture(scope="session")
async def api(client: httpx.AsyncClient, settings: Any) -> Api:
    return Api(client, settings)


@pytest.fixture
async def mock_calls(client: httpx.AsyncClient, mock_mcp_app: Any, settings: Any) -> Any:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=mock_mcp_app), base_url="http://mock-mcp.test") as mc:
        hdr = {"Authorization": f"Bearer {settings.MOCK_MCP_TOKEN}"}

        async def get() -> dict[str, Any]:
            return (await mc.get("/_debug/calls", headers=hdr)).json()

        yield get
