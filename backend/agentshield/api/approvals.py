from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select

from agentshield.api.common import clamp_limit, keyset_desc, page
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.approvals.service import approval_json, decide_approval, expire_due
from agentshield.db.models import ApprovalRequest
from agentshield.schemas import ApprovalDecisionIn

router = APIRouter()
READERS = ("approver", "admin", "analyst")


def _brief(approval: dict[str, Any]) -> dict[str, Any] | None:
    """Advisory brief from Sara's agents package; absent or failing -> None (never blocks)."""
    try:
        from agentshield.agents.service import build_approval_brief
    except Exception:  # noqa: BLE001
        return None
    try:
        brief = build_approval_brief({k: v for k, v in approval.items() if k != "brief"})
        if isinstance(brief, dict):
            return {**brief, "advisory": True}
    except Exception:  # noqa: BLE001
        return None
    return None


@router.get("/v1/approvals")
async def list_approvals(status: str | None = None, limit: int | None = None, cursor: str | None = None,
                         ctx: Ctx = Depends(require_roles(*READERS))) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == ctx.tenant_id)
    if status:
        stmt = stmt.where(ApprovalRequest.status == status)
    stmt = keyset_desc(stmt, ApprovalRequest.created_at, ApprovalRequest.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        await expire_due(s, ctx.tenant_id)
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, approval_json)


@router.get("/v1/approvals/{approval_id}")
async def get_approval(approval_id: str, ctx: Ctx = Depends(require_roles(*READERS))) -> dict[str, Any]:
    aid = parse_uuid(approval_id, "approval")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        await expire_due(s, ctx.tenant_id)
        a = (await s.execute(select(ApprovalRequest).where(
            ApprovalRequest.tenant_id == ctx.tenant_id, ApprovalRequest.id == aid))).scalar_one_or_none()
    if a is None:
        raise ApiError(404, "NOT_FOUND", "approval not found.")
    data = approval_json(a)
    data["brief"] = _brief(data)
    return data


@router.post("/v1/approvals/{approval_id}/decision")
async def decide(approval_id: str, body: ApprovalDecisionIn,
                 ctx: Ctx = Depends(require_roles("approver", step_up=True))) -> dict[str, Any]:
    return await decide_approval(ctx, parse_uuid(approval_id, "approval"), body.decision, body.action_hash, body.note)
