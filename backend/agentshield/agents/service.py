"""Service entry points called by the API routes (Meera). Signatures are fixed (P1 brief).

    async run_investigation(session, *, tenant_id, requester_id, question, scope) -> dict
    run_evaluation(*, bundle_yaml, dataset, tenant_context) -> dict
    build_approval_brief(approval) -> dict

Data access here is READ-ONLY: SELECTs on audit_events and tools, always filtered by tenant_id.
Nothing in this package writes audit, decides approvals or touches policy write paths.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from typing import Any

from agentshield.agents.analyzers.approval_brief import build_brief
from agentshield.agents.contracts import AgentTask
from agentshield.agents.evals import eval_injection, eval_tool_calls
from agentshield.agents.llm import resolve_provider
from agentshield.agents.manager import Manager, state_dir

AUDIT_SCOPE_COLUMNS = ("agent_id", "correlation_id", "tool_name", "event_type", "decision")


def _jsonable(v: Any) -> Any:
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, datetime):
        return v.isoformat()
    return v


def _row(obj: Any, columns: list[str]) -> dict:
    return {c: _jsonable(getattr(obj, c, None)) for c in columns}


def _tenant_key(tenant_id: str) -> Any:
    try:
        return uuid.UUID(str(tenant_id))
    except ValueError:
        return tenant_id


def _parse_ts(v: Any) -> datetime | None:
    if v in (None, ""):
        return None
    if isinstance(v, datetime):
        return v
    return datetime.fromisoformat(str(v))


def make_audit_reader(session: Any, model: Any = None):
    """Tenant-filtered, read-only reader over audit events."""
    from sqlalchemy import select

    if model is None:
        from agentshield.db.models import AuditEvent as model
    cols = [c.name for c in model.__table__.columns if c.name not in ("prev_hash", "hash")]

    async def audit_read(*, tenant_id: str, scope: dict, limit: int) -> list[dict]:
        q = select(model).where(model.tenant_id == _tenant_key(tenant_id))
        for key in AUDIT_SCOPE_COLUMNS:
            if scope.get(key) not in (None, ""):
                q = q.where(getattr(model, key) == str(scope[key]))
        if (since := _parse_ts(scope.get("since"))) is not None:
            q = q.where(model.ts >= since)
        if (until := _parse_ts(scope.get("until"))) is not None:
            q = q.where(model.ts <= until)
        q = q.order_by(model.ts, model.seq).limit(int(limit))
        rows = (await session.execute(q)).scalars().all()
        return [_row(r, cols) for r in rows]

    return audit_read


def make_registry_reader(session: Any, model: Any = None):
    from sqlalchemy import select

    if model is None:
        from agentshield.db.models import Tool as model
    cols = [c.name for c in model.__table__.columns]

    async def registry_read(*, tenant_id: str) -> list[dict]:
        rows = (
            (await session.execute(select(model).where(model.tenant_id == _tenant_key(tenant_id))))
            .scalars()
            .all()
        )
        return [_row(r, cols) for r in rows]

    return registry_read


def _serialized_readers(session: Any, audit_model: Any = None, tool_model: Any = None) -> dict:
    """The graph fans out in parallel, but one AsyncSession must not run concurrent queries:
    serialize DB access with a lock, and read the registry once per tenant (two nodes need it)."""
    lock = asyncio.Lock()
    audit = make_audit_reader(session, audit_model)
    try:
        registry = make_registry_reader(session, tool_model)
    except ImportError:  # registry model not available: inventory/threat nodes see an empty registry
        registry = None
    cache: dict[str, list[dict]] = {}

    async def audit_read(**kw: Any) -> list[dict]:
        async with lock:
            return await audit(**kw)

    async def registry_read(*, tenant_id: str) -> list[dict]:
        async with lock:
            if registry is None:
                return []
            if tenant_id not in cache:
                cache[tenant_id] = await registry(tenant_id=tenant_id)
            return [dict(t) for t in cache[tenant_id]]

    return {"audit.read": audit_read, "registry.read": registry_read}


async def run_investigation(
    session,
    *,
    tenant_id: str,
    requester_id: str,
    question: str,
    scope: dict,
    _provider: Any = None,
    _checkpointer: Any = None,
    _audit_model: Any = None,
    _tool_model: Any = None,
) -> dict:
    """Returns InvestigationReport JSON. Raises manager.AgentLimitError on step/time limits and
    graphs.ScopeError on a bad scope (fail closed; the route should mark the investigation failed)."""
    provider = _provider or await resolve_provider()
    task = AgentTask(
        task_id=str(uuid.uuid4()),
        tenant_id=str(tenant_id),
        actor_id=str(requester_id),
        job_type="investigation",
        purpose="incident investigation",
        allowed_tools=["audit.read", "registry.read"],
        output_schema="InvestigationReport",
    )
    tools = _serialized_readers(session, _audit_model, _tool_model)

    async def _run(checkpointer: Any) -> dict:
        mgr = Manager(tools=tools, provider=provider, checkpointer=checkpointer)
        res = await mgr.run(task, {"question": question, "scope": dict(scope or {})})
        return res["output"]

    if _checkpointer is not None:
        return await _run(_checkpointer)
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    # Agent workflow state is not a security control; a local SQLite checkpoint file is fine here.
    async with AsyncSqliteSaver.from_conn_string(str(state_dir() / "agent_checkpoints.sqlite")) as saver:
        return await _run(saver)


def _normalize_context(tenant_context: dict) -> dict:
    """Accept Meera's API shape {tenant:{id,slug,name}, agents:[...], tools:[...]} or the seed-derived
    multi-tenant shape {tenants:{slug:{agents:{},tools:{}}}}."""
    if "tenants" in tenant_context:
        return tenant_context
    t = tenant_context.get("tenant") or {}
    agents = tenant_context.get("agents") or {}
    tools = tenant_context.get("tools") or {}
    if isinstance(agents, list):
        agents = {a["name"]: {**a, "status": a.get("status", "active")} for a in agents}
    if isinstance(tools, list):
        tools = {x["name"]: x for x in tools}
    return {
        "tenant_id": str(t.get("id") or tenant_context.get("tenant_id") or ""),
        "tenant_slug": str(t.get("slug") or tenant_context.get("tenant_slug") or ""),
        "tenant_name": str(t.get("name") or ""),
        "caller": t or None,
        "agents": agents,
        "tools": tools,
    }


def run_evaluation(*, bundle_yaml: str, dataset: str, tenant_context: dict) -> dict:
    """Sync. Returns {summary:{total,passed,failed,fp_rate,fn_rate}, confusion, cases:[...], gates}.
    Safe to call from inside an event loop (runs the async part in a worker thread)."""
    if dataset == "tool_call_cases":
        ctx = _normalize_context(tenant_context)
        return eval_tool_calls(bundle_yaml, ctx)
    if dataset == "prompt_injection_cases":
        return eval_injection(trace_dir=state_dir())
    raise ValueError(f"unknown dataset {dataset!r}")


def build_approval_brief(approval: dict) -> dict:
    """Deterministic advisory brief; LLM narrative is off by default (a human decides on this text)."""
    return build_brief(approval).model_dump(mode="json")
