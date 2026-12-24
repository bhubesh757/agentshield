"""AgentShield observability: metrics, structured logs, correlation ids, tracing.

Usage (backend/agentshield/main.py):

    from agentshield.observability import setup_observability
    setup_observability(app)

This adds:
- CorrelationIdMiddleware: honours a safe X-Request-ID or generates one, stores it
  in a contextvar (logs) and request.state.correlation_id, echoes it as
  X-Correlation-ID and X-Request-ID, and writes one masked http_request log line.
- GET /metrics: Prometheus text for this process (no tenant data beyond the bounded
  tenant label).
- JSON logging (structlog) and OpenTelemetry (only if OTEL_EXPORTER_OTLP_ENDPOINT).
"""

from __future__ import annotations

import contextlib
import re
import time
import uuid
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST

from agentshield.observability.logging import (
    configure_logging,
    correlation_id_var,
    get_logger,
    redact_text,
)
from agentshield.observability.metrics import (
    record_approval,
    record_audit_write_failure,
    record_decision,
    record_fail_closed,
    record_llm_fallback,
    record_redaction,
    record_upstream_latency,
    render_latest,
)
from agentshield.observability.tracing import get_tracer, setup_tracing

__all__ = [
    "CorrelationIdMiddleware",
    "configure_logging",
    "correlation_id_var",
    "get_correlation_id",
    "get_logger",
    "get_tracer",
    "outbound_headers",
    "record_approval",
    "record_audit_write_failure",
    "record_decision",
    "record_fail_closed",
    "record_llm_fallback",
    "record_redaction",
    "record_upstream_latency",
    "redact_text",
    "setup_observability",
]

_SAFE_REQUEST_ID = re.compile(r"[A-Za-z0-9._:\-]{1,128}")
_access_log = get_logger("agentshield.access")


def get_correlation_id() -> str | None:
    return correlation_id_var.get()


def outbound_headers() -> dict[str, str]:
    """Headers to propagate the correlation id to upstream calls (mock-mcp)."""
    cid = correlation_id_var.get()
    return {"X-Request-ID": cid} if cid else {}


class CorrelationIdMiddleware:
    """Pure ASGI middleware (safe for SSE/streaming; no BaseHTTPMiddleware)."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = None
        for name, value in scope.get("headers") or []:
            if name == b"x-request-id":
                incoming = value.decode("latin-1")
                break
        cid = incoming if incoming and _SAFE_REQUEST_ID.fullmatch(incoming) else str(uuid.uuid4())
        scope.setdefault("state", {})["correlation_id"] = cid
        token = correlation_id_var.set(cid)
        start = time.perf_counter()
        status_holder = {"status": 500}

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in (b"x-correlation-id", b"x-request-id")
                ]
                headers.append((b"x-correlation-id", cid.encode()))
                headers.append((b"x-request-id", cid.encode()))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            path = scope.get("path", "")
            if path not in ("/health", "/ready", "/metrics"):
                with contextlib.suppress(Exception):  # observability must never break a request
                    _access_log.info(
                        "http_request",
                        method=scope.get("method"),
                        path=path,  # no query string: it can carry secrets
                        status=status_holder["status"],
                        latency_ms=round((time.perf_counter() - start) * 1000, 2),
                    )
            correlation_id_var.reset(token)


async def metrics_endpoint(_request: Any) -> Any:
    from starlette.responses import Response

    return Response(render_latest(), media_type=CONTENT_TYPE_LATEST)


def setup_observability(app: Any, service_name: str = "agentshield-api") -> None:
    """Idempotent wiring for a FastAPI/Starlette app. Call once after creating the app."""
    if getattr(app.state, "agentshield_observability", False):
        return
    configure_logging()
    setup_tracing(app, service_name=service_name)
    app.add_middleware(CorrelationIdMiddleware)
    app.add_route("/metrics", metrics_endpoint, methods=["GET"], include_in_schema=False)
    app.state.agentshield_observability = True
