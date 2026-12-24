"""Append-only, per-tenant hash-chained audit log.

hash = sha256(prev_hash || canonical_json(event fields except seq/hash)); genesis prev_hash =
sha256("agentshield:" + tenant_id). The writer serialises appends per tenant with
pg_advisory_xact_lock so the chain is linear. Payloads are always redacted before storage.
"""

from __future__ import annotations

import math
import uuid
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.canonical import canonical_json, sha256_hex
from agentshield.db.models import AuditEvent
from agentshield.detectors import secrets

MAX_PAYLOAD_STRING = 4000


def genesis_hash(tenant_id: uuid.UUID | str) -> str:
    return sha256_hex(f"agentshield:{tenant_id}")


def fmt_ts(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def jsonable(obj: Any, depth: int = 0) -> Any:
    if depth > 32:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        return {str(k): jsonable(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [jsonable(v, depth + 1) for v in obj]
    if isinstance(obj, uuid.UUID):
        return str(obj)
    if isinstance(obj, datetime):
        return fmt_ts(obj)
    if isinstance(obj, date):
        return obj.isoformat()
    if isinstance(obj, Decimal):
        return float(obj)
    if isinstance(obj, float) and math.isnan(obj):
        return None
    if isinstance(obj, str):
        s = obj.replace("\x00", "")
        return s if len(s) <= MAX_PAYLOAD_STRING else s[:MAX_PAYLOAD_STRING] + "...[truncated]"
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return str(obj)


def hash_material(ev: dict[str, Any]) -> str:
    material = {
        "id": str(ev["id"]),
        "tenant_id": str(ev["tenant_id"]),
        "event_type": ev["event_type"],
        "actor_type": ev["actor_type"],
        "actor_id": ev.get("actor_id"),
        "agent_id": ev.get("agent_id"),
        "tool_name": ev.get("tool_name"),
        "decision": ev.get("decision"),
        "risk_tier": ev.get("risk_tier"),
        "policy_ids": list(ev.get("policy_ids") or []),
        "finding_codes": list(ev.get("finding_codes") or []),
        "action_hash": ev.get("action_hash"),
        "correlation_id": ev.get("correlation_id"),
        "payload": ev.get("payload") or {},
        "ts": fmt_ts(ev["ts"]),
    }
    return canonical_json(material)


def compute_hash(prev_hash: str, ev: dict[str, Any]) -> str:
    return sha256_hex(prev_hash + hash_material(ev))


async def append_audit(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    event_type: str,
    actor_type: str,
    actor_id: str | None,
    payload: dict[str, Any] | None = None,
    agent_id: str | None = None,
    tool_name: str | None = None,
    decision: str | None = None,
    risk_tier: str | None = None,
    policy_ids: list[str] | None = None,
    finding_codes: list[str] | None = None,
    action_hash: str | None = None,
    correlation_id: str | None = None,
    summary: str | None = None,
) -> AuditEvent:
    """Append one event inside the caller's transaction. Raises on any failure (callers fail closed)."""
    tenant_id = uuid.UUID(str(tenant_id))
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended('agentshield-audit:' || :t, 0))"),
        {"t": str(tenant_id)},
    )
    prev = (
        await session.execute(
            select(AuditEvent.hash)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.seq.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    prev_hash = prev or genesis_hash(tenant_id)
    body = jsonable(payload or {})
    if summary:
        body.setdefault("summary", summary)
    body = secrets.redact(body)
    ev: dict[str, Any] = {
        "id": uuid.uuid4(),
        "tenant_id": tenant_id,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "agent_id": agent_id,
        "tool_name": tool_name,
        "decision": decision,
        "risk_tier": risk_tier,
        "policy_ids": list(policy_ids or []),
        "finding_codes": list(finding_codes or []),
        "action_hash": action_hash,
        "correlation_id": correlation_id,
        "payload": body,
        # Truncate to microseconds explicitly so the stored value round-trips exactly.
        "ts": datetime.now(UTC),
    }
    ev["prev_hash"] = prev_hash
    ev["hash"] = compute_hash(prev_hash, ev)
    row = AuditEvent(**ev)
    session.add(row)
    await session.flush()
    await session.refresh(row, attribute_names=["seq"])
    session.info.setdefault("pending_events", []).append(row)
    return row


async def verify_chain(session: AsyncSession, tenant_id: uuid.UUID, batch: int = 1000) -> dict[str, Any]:
    tenant_id = uuid.UUID(str(tenant_id))
    prev_hash = genesis_hash(tenant_id)
    checked = 0
    last_seq = 0
    while True:
        rows = (
            await session.execute(
                select(AuditEvent)
                .where(AuditEvent.tenant_id == tenant_id, AuditEvent.seq > last_seq)
                .order_by(AuditEvent.seq)
                .limit(batch)
            )
        ).scalars().all()
        if not rows:
            break
        for r in rows:
            ev = {c: getattr(r, c) for c in (
                "id", "tenant_id", "event_type", "actor_type", "actor_id", "agent_id", "tool_name", "decision",
                "risk_tier", "policy_ids", "finding_codes", "action_hash", "correlation_id", "payload", "ts")}
            if r.prev_hash != prev_hash or compute_hash(prev_hash, ev) != r.hash:
                return {"ok": False, "checked": checked, "first_bad_seq": r.seq}
            prev_hash = r.hash
            checked += 1
            last_seq = r.seq
    return {"ok": True, "checked": checked, "first_bad_seq": None}
