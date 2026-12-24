"""In-process pub/sub feeding /v1/events/stream (D-003: no Redis). Tenant-partitioned.

The audit writer publishes after COMMIT; each subscriber gets a bounded queue (slow consumers
drop events and must resync via Last-Event-ID / REST).
"""

from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict
from typing import Any

from agentshield.audit.writer import fmt_ts


def sse_event_name(event_type: str) -> str:
    if event_type.startswith("tool_call.decision"):
        return "decision"
    if event_type.startswith("approval."):
        return "approval"
    return "audit"


def summarize(row: Any) -> dict[str, Any]:
    payload = row.payload or {}
    summary = payload.get("summary") if isinstance(payload, dict) else None
    if not summary:
        parts = [row.event_type]
        if row.tool_name:
            parts.append(row.tool_name)
        if row.decision:
            parts.append(row.decision)
        summary = " ".join(parts)
    return {
        "id": str(row.id),
        "seq": row.seq,
        "event_type": row.event_type,
        "summary": summary,
        "decision": row.decision,
        "tool_name": row.tool_name,
        "agent_id": row.agent_id,
        "ts": fmt_ts(row.ts),
    }


class EventBus:
    def __init__(self, maxsize: int = 1000) -> None:
        self._subs: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)
        self._maxsize = maxsize

    def subscribe(self, tenant_id: uuid.UUID | str) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._maxsize)
        self._subs[str(tenant_id)].add(q)
        return q

    def unsubscribe(self, tenant_id: uuid.UUID | str, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subs[str(tenant_id)].discard(q)

    def publish(self, row: Any) -> None:
        try:
            msg = summarize(row)
        except Exception:  # noqa: BLE001 - never break a committed request
            return
        for q in list(self._subs.get(str(row.tenant_id), ())):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass
