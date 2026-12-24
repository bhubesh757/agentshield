"""Request context: verified principal + tenant, role checks, identity-mismatch defence.

Identity comes only from the JWT. A query/body `tenant_id` naming another tenant -> 403
CROSS_TENANT_ACCESS + `security.cross_tenant` audit event in the CALLER's tenant (D-018). An
agent sending an `agent_id` that is not its own -> 403 IDENTITY_MISMATCH + `security.identity_mismatch`.
A role violation by an agent token -> 403 + `security.role_violation`.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from fastapi import Depends, Request
from sqlalchemy import select

from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit
from agentshield.auth.tokens import Principal, TokenError, decode_token
from agentshield.config import Settings
from agentshield.db.models import Agent, Tenant, User
from agentshield.db.session import Database
from agentshield.gateway.pipeline import tenant_identifiers

try:
    from agentshield.observability import record_audit_write_failure
except Exception:  # noqa: BLE001
    def record_audit_write_failure() -> None:  # type: ignore[misc]
        return None


@dataclass
class Ctx:
    request: Request
    principal: Principal
    tenant: dict[str, Any]
    db: Database
    settings: Settings
    correlation_id: str
    state: dict[str, Any] = field(default_factory=dict)

    @property
    def tenant_id(self) -> uuid.UUID:
        return self.principal.tenant_id

    @property
    def actor_id(self) -> str:
        return self.principal.sub

    @property
    def upstreams(self) -> list[Any]:
        return list(getattr(self.request.app.state, "upstreams", []) or [])

    async def security_event(self, event_type: str, message: str, extra: dict[str, Any] | None = None) -> None:
        try:
            async with self.db.tenant_tx(self.tenant_id) as s:
                await append_audit(
                    s, tenant_id=self.tenant_id, event_type=event_type, actor_type=self.principal.actor_type,
                    actor_id=self.actor_id,
                    agent_id=str(self.principal.agent_id) if self.principal.agent_id else None,
                    correlation_id=self.correlation_id,
                    payload={"message": message, "method": self.request.method, "path": self.request.url.path,
                             **(extra or {})},
                    summary=message,
                )
        except Exception:  # noqa: BLE001
            record_audit_write_failure()
            raise ApiError(503, "AUDIT_UNAVAILABLE", "Audit log unavailable; request refused.") from None


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


async def _principal(request: Request, settings: Settings) -> Principal:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise ApiError(401, "UNAUTHORIZED", "Bearer token required.")
    try:
        return decode_token(settings.JWT_SECRET or "", auth[7:].strip())
    except TokenError:
        raise ApiError(401, "UNAUTHORIZED", "Invalid or expired token.") from None


async def _claimed_identity(request: Request) -> tuple[list[Any], list[Any]]:
    tenants: list[Any] = request.query_params.getlist("tenant_id")
    agents: list[Any] = request.query_params.getlist("agent_id")
    if request.method in ("POST", "PUT", "PATCH") and "json" in request.headers.get("content-type", ""):
        raw = await request.body()  # cached by Starlette; FastAPI re-uses it for body parsing
        if raw:
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            if isinstance(body, dict):
                if "tenant_id" in body and body["tenant_id"] is not None:
                    tenants.append(body["tenant_id"])
                if "agent_id" in body and body["agent_id"] is not None:
                    agents.append(body["agent_id"])
    return tenants, agents


async def build_ctx(request: Request) -> Ctx:
    settings: Settings = request.app.state.settings
    db: Database = request.app.state.db
    principal = await _principal(request, settings)
    cid = getattr(request.state, "correlation_id", None) or uuid.uuid4().hex
    request.state.correlation_id = cid
    try:
        async with db.tenant_tx(principal.tenant_id) as s:
            t = (await s.execute(select(Tenant).where(Tenant.id == principal.tenant_id))).scalar_one_or_none()
            if t is None or t.status != "active":
                raise ApiError(401, "UNAUTHORIZED", "Tenant is not active.")
            if principal.is_agent:
                a = (await s.execute(select(Agent.id).where(Agent.tenant_id == principal.tenant_id,
                                                            Agent.id == principal.agent_id))).scalar_one_or_none()
                if a is None:
                    raise ApiError(401, "UNAUTHORIZED", "Agent is not registered.")
                email = None
            else:
                u = (await s.execute(select(User).where(User.tenant_id == principal.tenant_id,
                                                        User.id == principal.user_id))).scalar_one_or_none()
                if u is None or u.status != "active" or u.role != principal.role:
                    raise ApiError(401, "UNAUTHORIZED", "User is not active.")
                email = u.email
    except ApiError:
        raise
    except Exception:  # noqa: BLE001
        raise ApiError(503, "DB_UNAVAILABLE", "Database unavailable; request refused.") from None
    tenant = {"id": str(t.id), "slug": t.slug, "name": t.name, "approval_ttl_seconds": t.approval_ttl_seconds}
    ctx = Ctx(request=request, principal=principal, tenant=tenant, db=db, settings=settings, correlation_id=cid)
    ctx.state["email"] = email

    tenants, agents = await _claimed_identity(request)
    accepted = tenant_identifiers(tenant)
    for claimed in tenants:
        if str(claimed).strip().lower() not in accepted:
            await ctx.security_event("security.cross_tenant", "Request named another tenant; refused.",
                                     {"claimed_tenant": str(claimed)[:128]})
            raise ApiError(403, "CROSS_TENANT_ACCESS", "Tenant is taken from your token; access to another tenant is refused.")
    if principal.is_agent:
        for claimed in agents:
            if str(claimed) != str(principal.agent_id):
                await ctx.security_event("security.identity_mismatch", "Agent claimed another agent identity; refused.",
                                         {"claimed_agent_id": str(claimed)[:128]})
                raise ApiError(403, "IDENTITY_MISMATCH", "agent_id is taken from your token.")
    return ctx


def require_roles(*roles: str, step_up: bool = False) -> Any:
    async def dep(ctx: Ctx = Depends(build_ctx)) -> Ctx:
        if ctx.principal.role not in roles:
            if ctx.principal.is_agent:
                await ctx.security_event("security.role_violation", "Agent token used on a non-agent route; refused.",
                                         {"required_roles": list(roles)})
            raise ApiError(403, "FORBIDDEN", "Your role cannot perform this action.")
        if step_up and not ctx.principal.step_up:
            raise ApiError(403, "STEP_UP_REQUIRED", "Re-authenticate (POST /v1/auth/step-up) to perform this action.")
        return ctx

    return dep


def parse_uuid(value: str, what: str = "resource") -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except (ValueError, TypeError):
        raise ApiError(404, "NOT_FOUND", f"{what} not found.") from None
