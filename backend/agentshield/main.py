"""FastAPI app. Run from backend/: `uvicorn agentshield.main:app`."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI

from agentshield.adapters.mcp_client import McpClient
from agentshield.adapters.upstreams import parse_upstreams
from agentshield.api import (
    approvals,
    audit_routes,
    auth_routes,
    jobs,
    overview,
    policies,
    registry,
    tool_calls,
)
from agentshield.api.errors import install_error_handlers
from agentshield.config import Settings, get_settings
from agentshield.db.session import Database
from agentshield.events.bus import EventBus
from agentshield.observability import get_logger, setup_observability

ALEMBIC_HEAD = "0002"
log = get_logger("agentshield.main")


def create_app(settings: Settings | None = None, *, mcp_transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.is_dev and settings.AUTO_SEED:
            with contextlib.suppress(Exception):
                from agentshield.seed import seed_if_empty

                created = await asyncio.to_thread(seed_if_empty, settings)
                log.info("dev_seed", seeded=created)
        yield
        for t in list(app.state.tasks):
            t.cancel()
        await app.state.http.aclose()
        await app.state.db.dispose()

    app = FastAPI(title="AgentShield API", version="0.1.0", lifespan=lifespan,
                  docs_url="/docs" if settings.is_dev else None, redoc_url=None,
                  openapi_url="/openapi.json" if settings.is_dev else None)
    bus = EventBus()
    app.state.settings = settings
    app.state.bus = bus
    app.state.db = Database(settings, bus=bus)
    app.state.http = httpx.AsyncClient(transport=mcp_transport, follow_redirects=False)
    # No default credential: each call picks its upstream's token (D-024).
    app.state.mcp = McpClient(app.state.http, "", settings.MCP_TIMEOUT_SECONDS)
    app.state.upstreams = parse_upstreams(settings)
    app.state.tasks: set[asyncio.Task[Any]] = set()  # type: ignore[misc]
    app.state.alembic_head = ALEMBIC_HEAD

    install_error_handlers(app)
    for r in (overview, auth_routes, tool_calls, approvals, audit_routes, registry, policies, jobs):
        app.include_router(r.router)
    setup_observability(app)
    app.add_middleware(BodySizeLimit, max_bytes=settings.MAX_REQUEST_BODY_BYTES)
    return app


class BodySizeLimit:
    """D-031: refuse request bodies over max_bytes (declared or streamed) with 413, before parsing."""

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    too_big = int(v) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    await self._reject(scope, send)
                    return
        seen = 0
        over = False
        started = False

        async def capped_receive() -> Any:
            nonlocal seen, over
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.max_bytes:
                    over = True
                    raise _BodyTooLarge
            return msg

        async def tracking_send(msg: Any) -> None:
            nonlocal started
            if over:
                return  # whatever the app answers to the aborted read is replaced by 413
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        try:
            await self.app(scope, capped_receive, tracking_send)
        except _BodyTooLarge:
            pass
        except Exception:
            if not over:
                raise
        if over and not started:
            await self._reject(scope, send)

    async def _reject(self, scope: Any, send: Any) -> None:
        import json as _json

        body = _json.dumps({"error": {"code": "PAYLOAD_TOO_LARGE",
                                      "message": f"Request body exceeds {self.max_bytes} bytes."}}).encode()
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


class _BodyTooLarge(Exception):
    pass


def _lazy_app() -> FastAPI:
    return create_app()


app = _lazy_app()
