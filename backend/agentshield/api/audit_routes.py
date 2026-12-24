from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select

from agentshield.api.common import clamp_limit, decode_cursor, encode_cursor, parse_ts
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.audit.writer import fmt_ts, verify_chain
from agentshield.db.models import AuditEvent

router = APIRouter()


def audit_json(r: AuditEvent) -> dict[str, Any]:
    return {
        "id": str(r.id), "seq": r.seq, "tenant_id": str(r.tenant_id), "event_type": r.event_type,
        "actor_type": r.actor_type, "actor_id": r.actor_id, "agent_id": r.agent_id, "tool_name": r.tool_name,
        "decision": r.decision, "risk_tier": r.risk_tier, "policy_ids": list(r.policy_ids or []),
        "finding_codes": list(r.finding_codes or []), "action_hash": r.action_hash,
        "correlation_id": r.correlation_id, "payload": r.payload or {}, "prev_hash": r.prev_hash, "hash": r.hash,
        "ts": fmt_ts(r.ts),
    }


@router.get("/v1/audit-events/verify")
async def verify(ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        return await verify_chain(s, ctx.tenant_id)


@router.get("/v1/audit-events")
async def list_events(
    event_type: str | None = None, agent_id: str | None = None, tool_name: str | None = None,
    decision: str | None = None, policy_id: str | None = None, correlation_id: str | None = None,
    since: str | None = None, until: str | None = None, limit: int | None = None, cursor: str | None = None,
    ctx: Ctx = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = select(AuditEvent).where(AuditEvent.tenant_id == ctx.tenant_id)
    if event_type:
        stmt = stmt.where(AuditEvent.event_type.startswith(event_type) if event_type.endswith(".")
                          else AuditEvent.event_type == event_type)
    if agent_id:
        stmt = stmt.where(AuditEvent.agent_id == agent_id)
    if tool_name:
        stmt = stmt.where(AuditEvent.tool_name == tool_name)
    if decision:
        stmt = stmt.where(AuditEvent.decision == decision)
    if policy_id:
        stmt = stmt.where(AuditEvent.policy_ids.any(policy_id))
    if correlation_id:
        stmt = stmt.where(AuditEvent.correlation_id == correlation_id)
    if ts := parse_ts(since, "since"):
        stmt = stmt.where(AuditEvent.ts >= ts)
    if ts := parse_ts(until, "until"):
        stmt = stmt.where(AuditEvent.ts <= ts)
    c = decode_cursor(cursor)
    if c:
        try:
            stmt = stmt.where(AuditEvent.seq < int(c["seq"]))
        except (KeyError, ValueError, TypeError):
            raise ApiError(400, "BAD_CURSOR", "Invalid cursor.") from None
    stmt = stmt.order_by(AuditEvent.seq.desc()).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    more = len(rows) > lim
    rows = rows[:lim]
    return {"items": [audit_json(r) for r in rows],
            "next_cursor": encode_cursor({"seq": rows[-1].seq}) if more and rows else None}


@router.get("/v1/audit-events/{event_id}")
async def get_event(event_id: str, ctx: Ctx = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    eid = parse_uuid(event_id, "audit event")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        r = (await s.execute(select(AuditEvent).where(AuditEvent.tenant_id == ctx.tenant_id, AuditEvent.id == eid))).scalar_one_or_none()
    if r is None:
        raise ApiError(404, "NOT_FOUND", "audit event not found.")
    return audit_json(r)
