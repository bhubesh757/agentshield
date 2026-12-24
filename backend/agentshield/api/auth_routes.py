from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, text

from agentshield.api.deps import Ctx, build_ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit
from agentshield.auth.tokens import issue_token, verify_password
from agentshield.db.models import Agent, User
from agentshield.schemas import AgentTokenIn, LoginIn, StepUpIn

router = APIRouter()


@router.post("/v1/auth/login")
async def login(body: LoginIn, request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    if not settings.is_dev:
        raise ApiError(404, "NOT_FOUND", "Not found.")
    db = request.app.state.db
    async with db.unscoped_tx() as s:
        row = (await s.execute(text("SELECT * FROM agentshield_login_lookup(:e)"), {"e": body.email.strip()})).mappings().first()
    ok = verify_password(body.password, row["password_hash"] if row else None)
    if not row or not ok or row["status"] != "active":
        raise ApiError(401, "INVALID_CREDENTIALS", "Invalid email or password.")
    token = issue_token(settings.JWT_SECRET, sub=str(row["id"]), tenant_id=row["tenant_id"], role=row["role"],
                        ttl=settings.JWT_TTL_SECONDS, email=row["email"])
    async with db.tenant_tx(row["tenant_id"]) as s:
        u = (await s.execute(select(User).where(User.tenant_id == row["tenant_id"], User.id == row["id"]))).scalar_one()
        await append_audit(s, tenant_id=row["tenant_id"], event_type="auth.login", actor_type="user",
                           actor_id=str(row["id"]), correlation_id=getattr(request.state, "correlation_id", None),
                           payload={"email": row["email"], "role": row["role"]}, summary=f"{row['email']} logged in")
    return {"access_token": token, "token_type": "bearer", "expires_in": settings.JWT_TTL_SECONDS,
            "user": {"id": str(u.id), "email": u.email, "role": u.role, "tenant_id": str(u.tenant_id),
                     "display_name": u.display_name}}


@router.post("/v1/auth/step-up")
async def step_up(body: StepUpIn, ctx: Ctx = Depends(require_roles("admin", "approver", "analyst"))) -> dict[str, Any]:
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        u = (await s.execute(select(User).where(User.tenant_id == ctx.tenant_id, User.id == ctx.principal.user_id))).scalar_one_or_none()
        ok = verify_password(body.password, u.password_hash if u else None)
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="auth.step_up" if ok else "security.step_up_failed",
                           actor_type="user", actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"ok": ok}, summary="Step-up re-authentication " + ("succeeded" if ok else "failed"))
    if not ok or u is None:
        raise ApiError(401, "INVALID_CREDENTIALS", "Password check failed.")
    ttl = ctx.settings.STEP_UP_TTL_SECONDS
    token = issue_token(ctx.settings.JWT_SECRET, sub=ctx.principal.sub, tenant_id=ctx.tenant_id, role=u.role, ttl=ttl,
                        step_up=True, email=u.email)
    return {"access_token": token, "token_type": "bearer", "expires_in": ttl}


@router.post("/v1/auth/agent-token")
async def agent_token(body: AgentTokenIn, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    aid = parse_uuid(body.agent_id, "agent")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        a = (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id, Agent.id == aid))).scalar_one_or_none()
        if a is None:
            raise ApiError(404, "NOT_FOUND", "agent not found.")
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="auth.agent_token_issued", actor_type="user",
                           actor_id=ctx.actor_id, agent_id=str(a.id), correlation_id=ctx.correlation_id,
                           payload={"agent_name": a.name}, summary=f"Agent token issued for {a.name}")
    ttl = ctx.settings.AGENT_TOKEN_TTL_SECONDS
    token = issue_token(ctx.settings.JWT_SECRET, sub=f"agent:{a.id}", tenant_id=ctx.tenant_id, role="agent",
                        ttl=ttl, agent_id=a.id, minted_by=ctx.principal.user_id)
    return {"access_token": token, "token_type": "bearer", "expires_in": ttl, "agent_id": str(a.id)}


@router.get("/v1/me")
async def me(ctx: Ctx = Depends(build_ctx)) -> dict[str, Any]:
    return {"id": ctx.principal.sub if not ctx.principal.is_agent else str(ctx.principal.agent_id),
            "email": ctx.state.get("email"), "role": ctx.principal.role, "tenant_id": str(ctx.tenant_id),
            "tenant_name": ctx.tenant["name"], "tenant_slug": ctx.tenant["slug"], "step_up": ctx.principal.step_up,
            "agent_id": str(ctx.principal.agent_id) if ctx.principal.agent_id else None}


_ = uuid  # keep import for type clarity
