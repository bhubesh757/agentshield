"""Stats overview, SSE live stream, tenant settings, health/ready."""

from __future__ import annotations

import asyncio
import contextlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import case, func, select, text
from sse_starlette.sse import EventSourceResponse, ServerSentEvent

from agentshield.api.common import now_iso, parse_window
from agentshield.api.deps import Ctx, require_roles
from agentshield.approvals.service import expire_due
from agentshield.db.models import Agent, ApprovalRequest, AuditEvent, ToolCallDecision
from agentshield.events.bus import sse_event_name, summarize

router = APIRouter()
VERSION = "0.1.0"


@router.get("/v1/stats/overview")
async def stats(window: str = "24h", ctx: Ctx = Depends(require_roles("admin", "analyst", "approver"))) -> dict[str, Any]:
    td = parse_window(window)
    now = datetime.now(UTC)
    since = now - td
    bucket = "minute" if td <= timedelta(hours=2) else "hour" if td <= timedelta(days=3) else "day"
    T = ToolCallDecision
    base = (T.tenant_id == ctx.tenant_id, T.created_at >= since)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        await expire_due(s, ctx.tenant_id)
        row = (await s.execute(select(
            func.count(),
            func.count().filter(T.decision == "ALLOW"),
            func.count().filter(T.decision == "DENY"),
            func.count().filter(T.decision == "REQUIRE_APPROVAL"),
            func.count().filter(T.risk_tier.in_(("R3", "R4"))),
        ).where(*base))).one()
        pending = (await s.execute(select(func.count()).where(
            ApprovalRequest.tenant_id == ctx.tenant_id, ApprovalRequest.status == "pending"))).scalar_one()
        top = (await s.execute(select(T.agent_id, func.max(T.agent_name), func.count().label("n"))
                               .where(*base, T.agent_id.is_not(None)).group_by(T.agent_id)
                               .order_by(text("n DESC")).limit(5))).all()
        b = func.date_trunc(bucket, T.created_at)
        series_rows = (await s.execute(select(
            b.label("bucket"),
            func.sum(case((T.decision == "ALLOW", 1), else_=0)),
            func.sum(case((T.decision == "DENY", 1), else_=0)),
            func.sum(case((T.decision == "REQUIRE_APPROVAL", 1), else_=0)),
        ).where(*base).group_by(b).order_by(b))).all()
    return {
        "window": window, "calls": row[0], "allowed": row[1], "denied": row[2], "approval_required": row[3],
        "high_risk": row[4], "pending_approvals": pending,
        "top_agents": [{"agent_id": str(a), "name": n, "calls": c} for a, n, c in top],
        "series": [{"bucket": bk.astimezone(UTC).isoformat().replace("+00:00", "Z"), "ALLOW": int(al or 0),
                    "DENY": int(de or 0), "REQUIRE_APPROVAL": int(ra or 0)} for bk, al, de, ra in series_rows],
        "server_now": now_iso(),
    }


@router.get("/v1/events/stream")
async def stream(request: Request, ctx: Ctx = Depends(require_roles("admin", "analyst", "approver"))) -> EventSourceResponse:
    bus = request.app.state.bus
    queue = bus.subscribe(ctx.tenant_id)
    last_id = request.headers.get("last-event-id")
    replay: list[dict[str, Any]] = []
    if last_id and last_id.isdigit():
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            rows = (await s.execute(select(AuditEvent).where(
                AuditEvent.tenant_id == ctx.tenant_id, AuditEvent.seq > int(last_id))
                .order_by(AuditEvent.seq).limit(500))).scalars().all()
        replay = [summarize(r) for r in rows]

    def to_sse(msg: dict[str, Any]) -> ServerSentEvent:
        return ServerSentEvent(data=json.dumps(msg, separators=(",", ":")), event=sse_event_name(msg["event_type"]),
                               id=str(msg["seq"]))

    async def gen() -> Any:
        try:
            seen = 0
            for m in replay:
                seen = max(seen, m["seq"])
                yield to_sse(m)
            while True:
                if await request.is_disconnected():
                    break
                try:
                    m = await asyncio.wait_for(queue.get(), timeout=1.0)
                except TimeoutError:
                    continue
                if m["seq"] <= seen:
                    continue
                yield to_sse(m)
        finally:
            bus.unsubscribe(ctx.tenant_id, queue)

    return EventSourceResponse(gen(), ping=15, headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.get("/v1/settings")
async def settings(ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    st = ctx.settings
    return {
        "tenant": {k: ctx.tenant[k] for k in ("id", "slug", "name")},
        "approval_ttl_seconds": ctx.tenant.get("approval_ttl_seconds") or st.APPROVAL_TTL_SECONDS,
        "llm_provider": st.LLM_PROVIDER,
        # Redaction before storage is always on in the MVP; the setting cannot turn it off.
        "redaction_enabled": True,
        "policy_mode": st.POLICY_MODE,
        "app_env": st.APP_ENV,
        "server_now": now_iso(),
    }


@router.get("/health")
async def health(request: Request) -> dict[str, Any]:
    db_ok, bundles = False, 0
    with contextlib.suppress(Exception):
        async with request.app.state.db.unscoped_tx() as s:
            bundles = (await s.execute(text("SELECT agentshield_active_bundle_count()"))).scalar_one()
        db_ok = True
    return {"status": "ok", "db": "ok" if db_ok else "unavailable", "policy_bundle_loaded": bool(bundles),
            "version": VERSION}


@router.get("/ready")
async def ready(request: Request) -> JSONResponse:
    checks = {"db": False, "migrations": False, "policy_bundle": False}
    with contextlib.suppress(Exception):
        async with request.app.state.db.unscoped_tx() as s:
            checks["db"] = True
            ver = (await s.execute(text("SELECT version_num FROM alembic_version"))).scalar_one_or_none()
            checks["migrations"] = ver == request.app.state.alembic_head
            checks["policy_bundle"] = (await s.execute(text("SELECT agentshield_active_bundle_count()"))).scalar_one() > 0
    ok = all(checks.values())
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)


_ = Agent
