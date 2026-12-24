from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from agentshield.api.common import clamp_limit, keyset_desc, page, parse_ts
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.db.models import ToolCallDecision
from agentshield.gateway.service import decision_response, execute_upstream, run_decision
from agentshield.schemas import DecisionOut, ExecuteIn, ExecuteOut, ToolCallIn

router = APIRouter()


@router.post("/v1/tool-calls/evaluate", response_model=DecisionOut)
async def evaluate_call(body: ToolCallIn, ctx: Ctx = Depends(require_roles("agent"))) -> dict[str, Any]:
    out = await run_decision(ctx, body.model_dump(), kind="evaluate")
    assert out.decision is not None
    return decision_response(out.decision)


@router.post("/v1/tool-calls/execute", response_model=ExecuteOut)
async def execute_call(body: ExecuteIn, request: Request, ctx: Ctx = Depends(require_roles("agent"))) -> dict[str, Any]:
    data = body.model_dump()
    out = await run_decision(ctx, data, kind="execute", approval_id=body.approval_id)
    if out.error is not None:
        raise out.error
    assert out.decision is not None
    result = None
    if out.execute:
        result = await execute_upstream(ctx, out, request.app.state.mcp)
    return {"decision": decision_response(out.decision), "result": result,
            "approval_id": str(out.approval_id) if out.approval_id else None}


@router.get("/v1/tool-calls")
async def list_calls(
    agent_id: str | None = None, decision: str | None = None, tool_name: str | None = None,
    since: str | None = None, limit: int | None = None, cursor: str | None = None,
    ctx: Ctx = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = select(ToolCallDecision).where(ToolCallDecision.tenant_id == ctx.tenant_id)
    if agent_id:
        stmt = stmt.where(ToolCallDecision.agent_id == parse_uuid(agent_id, "agent"))
    if decision:
        stmt = stmt.where(ToolCallDecision.decision == decision)
    if tool_name:
        stmt = stmt.where(ToolCallDecision.tool_name == tool_name)
    if ts := parse_ts(since, "since"):
        stmt = stmt.where(ToolCallDecision.created_at >= ts)
    stmt = keyset_desc(stmt, ToolCallDecision.created_at, ToolCallDecision.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, decision_response)
