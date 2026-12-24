"""Approval state machine (P0-001 s4, D-006).

pending -> approved -> consumed ; pending -> rejected ; pending|approved -> expired.
Terminal states never change. Decide = approver role + step-up token + echo the action_hash
the approver saw + approver is not the requesting user. Conditional UPDATE so concurrent
decisions cannot both win.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.api.deps import Ctx
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit, fmt_ts
from agentshield.db.models import Agent, ApprovalRequest
from agentshield.detectors.secrets import redact

try:
    from agentshield.observability import record_approval
except Exception:  # noqa: BLE001
    def record_approval(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]


def effective_status(a: ApprovalRequest, now: datetime | None = None) -> str:
    now = now or datetime.now(UTC)
    if a.status in ("pending", "approved") and a.expires_at <= now:
        return "expired"
    return a.status


def approval_json(a: ApprovalRequest, brief: dict[str, Any] | None = None) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "id": str(a.id), "status": effective_status(a, now), "action_hash": a.action_hash,
        "canonical_action": a.canonical_action, "agent": {"id": str(a.agent_id), "name": a.agent_name},
        "requested_by_user": a.requested_by_user, "tool_name": a.tool_name, "environment": a.environment,
        "policy_rule_id": a.policy_rule_id, "policy_version": a.policy_version, "risk_tier": a.risk_tier,
        "reason": a.reason, "decision_id": str(a.decision_id),
        "created_at": fmt_ts(a.created_at) if a.created_at else None, "expires_at": fmt_ts(a.expires_at),
        "decided_by": str(a.decided_by) if a.decided_by else None, "decided_by_email": a.decided_by_email,
        "decided_at": fmt_ts(a.decided_at) if a.decided_at else None,
        "decision_note": redact(a.decision_note) if a.decision_note else a.decision_note,  # D-033 (legacy rows)
        "consumed_at": fmt_ts(a.consumed_at) if a.consumed_at else None,
        "brief": brief, "server_now": fmt_ts(now),
    }


async def expire_due(s: AsyncSession, tenant_id: uuid.UUID) -> None:
    """Lazily persist expiry for this tenant (called on reads)."""
    now = datetime.now(UTC)
    await s.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.tenant_id == tenant_id, ApprovalRequest.status.in_(("pending", "approved")),
               ApprovalRequest.expires_at <= now)
        .values(status="expired")
        .execution_options(synchronize_session=False)
    )


def _is_requester(ctx: Ctx, a: ApprovalRequest, agent_owner: str | None = None) -> bool:
    """D-028: requester = server-side identity (minting admin, else agent owner), never body user_id.
    The agent's registered owner can never approve that agent's actions either."""
    reqs = {v.strip().lower() for v in (a.requested_by_user, agent_owner) if v and v.strip()}
    if not reqs:
        return False
    mine = {ctx.principal.sub.lower()}
    if ctx.state.get("email"):
        mine.add(str(ctx.state["email"]).lower())
    return bool(reqs & mine)


async def decide_approval(ctx: Ctx, approval_id: uuid.UUID, decision: str, action_hash: str, note: str | None) -> dict[str, Any]:
    error: ApiError | None = None
    note = redact(note) if note else note  # D-033: human free text is redacted before persistence
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        a = (await s.execute(select(ApprovalRequest).where(
            ApprovalRequest.id == approval_id, ApprovalRequest.tenant_id == ctx.tenant_id).with_for_update())).scalar_one_or_none()
        if a is None:
            raise ApiError(404, "NOT_FOUND", "Approval not found.")
        now = datetime.now(UTC)
        common = {"tenant_id": ctx.tenant_id, "actor_type": "user", "actor_id": ctx.actor_id, "agent_id": str(a.agent_id),
                      "tool_name": a.tool_name, "action_hash": a.action_hash, "correlation_id": ctx.correlation_id}
        owner = (await s.execute(select(Agent.owner).where(
            Agent.tenant_id == ctx.tenant_id, Agent.id == a.agent_id))).scalar_one_or_none()
        if _is_requester(ctx, a, owner):
            error = ApiError(403, "SELF_APPROVAL", "The requester of an action cannot approve it.")
            await append_audit(s, event_type="security.self_approval_attempt", risk_tier=a.risk_tier,
                               payload={"approval_id": a.id}, summary="Self-approval attempt refused", **common)
        elif action_hash != a.action_hash:
            error = ApiError(409, "HASH_MISMATCH", "The action hash you approved does not match this request.")
            await append_audit(s, event_type="approval.hash_mismatch", risk_tier=a.risk_tier,
                               payload={"approval_id": a.id}, summary="Approval decision with wrong action hash", **common)
        elif effective_status(a, now) == "expired":
            if a.status != "expired":
                a.status = "expired"
                record_approval("expired")
            error = ApiError(409, "EXPIRED", "Approval has expired.")
        elif a.status != "pending":
            error = ApiError(409, "NOT_PENDING", f"Approval is already {a.status}.")
        else:
            new_status = "approved" if decision == "approve" else "rejected"
            step_up_at = datetime.fromtimestamp(ctx.principal.iat, UTC)
            res = await s.execute(
                update(ApprovalRequest)
                .where(ApprovalRequest.id == a.id, ApprovalRequest.tenant_id == ctx.tenant_id,
                       ApprovalRequest.status == "pending", ApprovalRequest.action_hash == action_hash,
                       ApprovalRequest.expires_at > now)
                .values(status=new_status, decided_by=ctx.principal.user_id, decided_by_email=ctx.state.get("email"),
                        decided_at=now, decision_note=(note or None), step_up_at=step_up_at)
                .returning(ApprovalRequest.id)
                .execution_options(synchronize_session=False)
            )
            if res.scalar_one_or_none() is None:
                error = ApiError(409, "NOT_PENDING", "Approval changed concurrently.")
            else:
                await append_audit(
                    s, event_type="approval.decided", risk_tier=a.risk_tier, policy_ids=[a.policy_rule_id] if a.policy_rule_id else [],
                    payload={"approval_id": a.id, "decision": new_status, "note": note, "approver_id": ctx.principal.sub,
                             "approver_email": ctx.state.get("email"), "step_up_at": step_up_at},
                    summary=f"Approval {new_status} by {ctx.state.get('email') or ctx.principal.sub}", **common)
                record_approval(new_status)
                await s.refresh(a)
        result = approval_json(a)
    if error is not None:
        raise error
    return result
