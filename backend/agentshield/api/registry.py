"""Agents, tools, MCP servers, discovery (schema-drift handling) and the permission graph."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from agentshield.adapters.mcp_client import McpError
from agentshield.adapters.upstreams import UpstreamNotAllowed, resolve_for_call
from agentshield.api.common import clamp_limit, keyset_desc, page
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit, fmt_ts
from agentshield.canonical import canonical_hash
from agentshield.db.models import Agent, McpServer, Tool, ToolCallDecision
from agentshield.gateway.service import decision_response
from agentshield.schemas import AgentIn, AgentPatch, McpServerIn, ToolIn, ToolPatch

router = APIRouter()
READ = ("admin", "analyst", "approver")


def schema_hash(schema: Any) -> str | None:
    return canonical_hash(schema) if schema is not None else None


def schema_findings(schema: Any) -> list[dict[str, Any]]:
    if schema is None:
        return [{"code": "SCHEMA_MISSING", "severity": "high", "message": "Tool publishes no input schema."}]
    out = []
    if not isinstance(schema, dict) or schema.get("type") != "object" or not schema.get("properties"):
        out.append({"code": "SCHEMA_TOO_BROAD", "severity": "high", "message": "Schema does not define object properties."})
    elif schema.get("additionalProperties", True) is not False:
        out.append({"code": "SCHEMA_TOO_BROAD", "severity": "medium", "message": "Schema allows additional properties."})
    return out


def agent_json(a: Agent) -> dict[str, Any]:
    return {"id": str(a.id), "tenant_id": str(a.tenant_id), "name": a.name, "owner": a.owner, "trust_level": a.trust_level,
            "allowed_tools": list(a.allowed_tools or []), "status": a.status,
            "created_at": fmt_ts(a.created_at) if a.created_at else None,
            "updated_at": fmt_ts(a.updated_at) if a.updated_at else None}


def tool_json(t: Tool) -> dict[str, Any]:
    return {"id": str(t.id), "tenant_id": str(t.tenant_id), "server_id": str(t.server_id) if t.server_id else None,
            "name": t.name, "description": t.description, "version": t.version, "input_schema": t.input_schema,
            "schema_sha256": t.schema_sha256, "risk_tier": t.risk_tier, "data_classification": t.data_classification,
            "owner": t.owner, "target_field": t.target_field, "enabled": t.enabled, "review_status": t.review_status,
            "needs_review": t.review_status != "approved", "annotations": t.annotations,
            "created_at": fmt_ts(t.created_at) if t.created_at else None,
            "updated_at": fmt_ts(t.updated_at) if t.updated_at else None}


def server_json(m: McpServer) -> dict[str, Any]:
    return {"id": str(m.id), "name": m.name, "url": m.url, "transport": m.transport, "status": m.status,
            "upstream_ref": m.upstream_ref,
            "last_discovered_at": fmt_ts(m.last_discovered_at) if m.last_discovered_at else None,
            "created_at": fmt_ts(m.created_at) if m.created_at else None}


async def _recent_calls(s: Any, tenant_id: uuid.UUID, **where: Any) -> list[dict[str, Any]]:
    stmt = select(ToolCallDecision).where(ToolCallDecision.tenant_id == tenant_id)
    for k, v in where.items():
        stmt = stmt.where(getattr(ToolCallDecision, k) == v)
    rows = (await s.execute(stmt.order_by(ToolCallDecision.created_at.desc()).limit(20))).scalars().all()
    return [decision_response(r) for r in rows]


async def _server_names(s: Any, tenant_id: uuid.UUID) -> dict[Any, str]:
    rows = (await s.execute(select(McpServer.id, McpServer.name).where(McpServer.tenant_id == tenant_id))).all()
    return dict(rows)


# ------------------------------------------------------------------ agents
@router.get("/v1/agents")
async def list_agents(limit: int | None = None, cursor: str | None = None, ctx: Ctx = Depends(require_roles(*READ))) -> dict[str, Any]:
    lim = clamp_limit(limit, 100)
    stmt = keyset_desc(select(Agent).where(Agent.tenant_id == ctx.tenant_id), Agent.created_at, Agent.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, agent_json)


@router.post("/v1/agents", status_code=201)
async def create_agent(body: AgentIn, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    try:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            a = Agent(id=uuid.uuid4(), tenant_id=ctx.tenant_id, name=body.name, owner=body.owner,
                      trust_level=body.trust_level, status=body.status, allowed_tools=body.allowed_tools)
            s.add(a)
            await s.flush()
            await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.agent_created", actor_type="user",
                               actor_id=ctx.actor_id, agent_id=str(a.id), correlation_id=ctx.correlation_id,
                               payload=agent_json(a) | {"created_at": None, "updated_at": None},
                               summary=f"Agent {a.name} registered")
            await s.refresh(a)
    except IntegrityError:
        raise ApiError(409, "CONFLICT", "An agent with that name already exists.") from None
    return agent_json(a)


@router.get("/v1/agents/{agent_id}")
async def get_agent(agent_id: str, ctx: Ctx = Depends(require_roles(*READ))) -> dict[str, Any]:
    aid = parse_uuid(agent_id, "agent")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        a = (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id, Agent.id == aid))).scalar_one_or_none()
        if a is None:
            raise ApiError(404, "NOT_FOUND", "agent not found.")
        recent = await _recent_calls(s, ctx.tenant_id, agent_id=aid)
        stats_rows = (await s.execute(select(ToolCallDecision.decision, func.count()).where(
            ToolCallDecision.tenant_id == ctx.tenant_id, ToolCallDecision.agent_id == aid).group_by(ToolCallDecision.decision))).all()
    stats = {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}
    stats.update({d: n for d, n in stats_rows})
    return agent_json(a) | {"recent_calls": recent, "stats": stats | {"total": sum(stats.values())}}


@router.patch("/v1/agents/{agent_id}")
async def patch_agent(agent_id: str, body: AgentPatch, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    aid = parse_uuid(agent_id, "agent")
    changes = body.model_dump(exclude_none=True)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        a = (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id, Agent.id == aid).with_for_update())).scalar_one_or_none()
        if a is None:
            raise ApiError(404, "NOT_FOUND", "agent not found.")
        before = {k: getattr(a, k) for k in changes}
        for k, v in changes.items():
            setattr(a, k, v)
        a.updated_at = datetime.now(UTC)
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.agent_updated", actor_type="user",
                           actor_id=ctx.actor_id, agent_id=str(a.id), correlation_id=ctx.correlation_id,
                           payload={"before": before, "after": changes}, summary=f"Agent {a.name} updated")
    return agent_json(a)


# ------------------------------------------------------------------ tools
@router.get("/v1/tools")
async def list_tools(limit: int | None = None, cursor: str | None = None, ctx: Ctx = Depends(require_roles(*READ))) -> dict[str, Any]:
    lim = clamp_limit(limit, 100)
    stmt = keyset_desc(select(Tool).where(Tool.tenant_id == ctx.tenant_id), Tool.created_at, Tool.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
        names = await _server_names(s, ctx.tenant_id)
    return page(rows, lim, lambda t: tool_json(t) | {"findings": schema_findings(t.input_schema),
                                                     "server_name": names.get(t.server_id)})


@router.post("/v1/tools", status_code=201)
async def create_tool(body: ToolIn, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    server_id = parse_uuid(body.server_id, "server") if body.server_id else None
    try:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            if server_id and (await s.execute(select(McpServer.id).where(
                    McpServer.tenant_id == ctx.tenant_id, McpServer.id == server_id))).scalar_one_or_none() is None:
                raise ApiError(404, "NOT_FOUND", "server not found.")
            # New tools land disabled + pending review (registry approval is a separate, audited step).
            t = Tool(id=uuid.uuid4(), tenant_id=ctx.tenant_id, server_id=server_id, name=body.name,
                     description=body.description, version=body.version, input_schema=body.input_schema,
                     schema_sha256=schema_hash(body.input_schema), risk_tier=body.risk_tier,
                     data_classification=body.data_classification, owner=body.owner, target_field=body.target_field,
                     enabled=False, review_status="pending_review")
            s.add(t)
            await s.flush()
            await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.tool_created", actor_type="user",
                               actor_id=ctx.actor_id, tool_name=t.name, correlation_id=ctx.correlation_id,
                               payload={"tool_id": t.id, "risk_tier": t.risk_tier, "schema_sha256": t.schema_sha256},
                               summary=f"Tool {t.name} registered (pending review)")
            await s.refresh(t)
    except IntegrityError:
        raise ApiError(409, "CONFLICT", "A tool with that name already exists.") from None
    return tool_json(t) | {"findings": schema_findings(t.input_schema)}


@router.get("/v1/tools/{tool_id}")
async def get_tool(tool_id: str, ctx: Ctx = Depends(require_roles(*READ))) -> dict[str, Any]:
    tid = parse_uuid(tool_id, "tool")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        t = (await s.execute(select(Tool).where(Tool.tenant_id == ctx.tenant_id, Tool.id == tid))).scalar_one_or_none()
        if t is None:
            raise ApiError(404, "NOT_FOUND", "tool not found.")
        recent = await _recent_calls(s, ctx.tenant_id, tool_id=tid)
        names = await _server_names(s, ctx.tenant_id)
    return tool_json(t) | {"findings": schema_findings(t.input_schema), "recent_calls": recent,
                           "server_name": names.get(t.server_id)}


@router.patch("/v1/tools/{tool_id}")
async def patch_tool(tool_id: str, body: ToolPatch, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    tid = parse_uuid(tool_id, "tool")
    changes = body.model_dump(exclude_none=True)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        t = (await s.execute(select(Tool).where(Tool.tenant_id == ctx.tenant_id, Tool.id == tid).with_for_update())).scalar_one_or_none()
        if t is None:
            raise ApiError(404, "NOT_FOUND", "tool not found.")
        if changes.get("enabled") and (t.input_schema is None or changes.get("review_status", t.review_status) != "approved"):
            raise ApiError(409, "TOOL_NOT_REVIEWABLE",
                           "A tool can be enabled only when it has a schema and review_status=approved.")
        before = {k: getattr(t, k) for k in changes}
        for k, v in changes.items():
            setattr(t, k, v)
        t.updated_at = datetime.now(UTC)
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.tool_updated", actor_type="user",
                           actor_id=ctx.actor_id, tool_name=t.name, correlation_id=ctx.correlation_id,
                           payload={"tool_id": t.id, "before": before, "after": changes}, summary=f"Tool {t.name} updated")
    return tool_json(t) | {"findings": schema_findings(t.input_schema)}


# ------------------------------------------------------------------ MCP servers + discovery
@router.get("/v1/mcp-servers")
async def list_servers(ctx: Ctx = Depends(require_roles("admin", "analyst"))) -> dict[str, Any]:
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = (await s.execute(select(McpServer).where(McpServer.tenant_id == ctx.tenant_id).order_by(McpServer.name))).scalars().all()
    return {"items": [server_json(m) for m in rows], "next_cursor": None}


def _not_allowed() -> ApiError:
    return ApiError(400, "UPSTREAM_NOT_ALLOWED",
                    "The URL is not under an operator-configured MCP upstream (or resolves to a blocked address).")


@router.post("/v1/mcp-servers", status_code=201)
async def create_server(body: McpServerIn, request: Request,
                        ctx: Ctx = Depends(require_roles("admin", step_up=True))) -> dict[str, Any]:
    # D-024: only URLs under an operator upstream (by ref, or the longest matching prefix); private
    # addresses only when that upstream allows them. Refused URLs are never contacted.
    try:
        up = await resolve_for_call(request.app.state.upstreams, body.url, body.upstream_ref)
    except UpstreamNotAllowed:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            await append_audit(s, tenant_id=ctx.tenant_id, event_type="security.upstream_refused", actor_type="user",
                               actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                               payload={"name": body.name, "url": body.url[:200], "upstream_ref": body.upstream_ref},
                               summary=f"MCP server {body.name} refused: URL not under an allowed upstream")
        raise _not_allowed() from None
    try:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            m = McpServer(id=uuid.uuid4(), tenant_id=ctx.tenant_id, name=body.name, url=body.url, transport=body.transport,
                          upstream_ref=up.ref)
            s.add(m)
            await s.flush()
            await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.server_created", actor_type="user",
                               actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                               payload={"server_id": m.id, "name": m.name, "url": m.url, "upstream_ref": m.upstream_ref},
                               summary=f"MCP server {m.name} registered")
            await s.refresh(m)
    except IntegrityError:
        raise ApiError(409, "CONFLICT", "A server with that name already exists.") from None
    return server_json(m)


def _proposed_tier(annotations: Any) -> str:
    # Annotations are hints: they may raise the tier, never lower it below the R2 default.
    if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
        return "R3"
    return "R2"


@router.post("/v1/mcp-servers/{server_id}/discover")
async def discover(server_id: str, request: Request, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    sid = parse_uuid(server_id, "server")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        m = (await s.execute(select(McpServer).where(McpServer.tenant_id == ctx.tenant_id, McpServer.id == sid))).scalar_one_or_none()
    if m is None:
        raise ApiError(404, "NOT_FOUND", "server not found.")
    try:
        up = await resolve_for_call(request.app.state.upstreams, m.url, m.upstream_ref)
    except UpstreamNotAllowed:
        raise _not_allowed() from None
    mcp = request.app.state.mcp.with_token(up.token)
    try:
        await mcp.initialize(m.url, ctx.correlation_id)
        listed = await mcp.list_tools(m.url, ctx.correlation_id)
    except McpError as exc:
        raise ApiError(502, exc.code, "Discovery failed: MCP server did not answer correctly.") from None

    added: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    now = datetime.now(UTC)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        existing = {t.name: t for t in (await s.execute(select(Tool).where(
            Tool.tenant_id == ctx.tenant_id, Tool.server_id == sid).with_for_update())).scalars().all()}
        seen: set[str] = set()
        for lt in listed:
            name = lt["name"][:200]
            seen.add(name)
            schema = lt.get("inputSchema") if isinstance(lt.get("inputSchema"), dict) else None
            sh = schema_hash(schema)
            for f in schema_findings(schema):
                findings.append({"tool": name, **f})
            t = existing.get(name)
            if t is None:
                other = (await s.execute(select(Tool.id).where(Tool.tenant_id == ctx.tenant_id, Tool.name == name))).scalar_one_or_none()
                if other is not None:
                    findings.append({"tool": name, "code": "NAME_CONFLICT", "severity": "high",
                                     "message": "A tool with this name is registered on another server; not imported."})
                    continue
                t = Tool(id=uuid.uuid4(), tenant_id=ctx.tenant_id, server_id=sid, name=name,
                         description=(lt.get("description") or "")[:2000], input_schema=schema, schema_sha256=sh,
                         risk_tier=_proposed_tier(lt.get("annotations")), annotations=lt.get("annotations"),
                         enabled=False, review_status="pending_review")
                s.add(t)
                added.append({"name": name, "risk_tier": t.risk_tier, "schema_sha256": sh})
            elif t.schema_sha256 != sh:
                was_approved = t.review_status == "approved"
                prev = t.schema_sha256
                t.input_schema, t.schema_sha256 = schema, sh
                t.enabled = False
                t.review_status = "needs_review"
                t.updated_at = now
                changed.append({"name": name, "previous_schema_sha256": prev, "schema_sha256": sh,
                                "was_approved": was_approved, "enabled": False, "review_status": "needs_review"})
                await s.flush()
                await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.changed", actor_type="system",
                                   actor_id=ctx.actor_id, tool_name=name, correlation_id=ctx.correlation_id,
                                   finding_codes=["TOOL_SCHEMA_CHANGED"],
                                   payload={"tool_id": t.id, "server": m.name, "previous_schema_sha256": prev,
                                            "schema_sha256": sh, "was_approved": was_approved,
                                            "action": "disabled, needs_review"},
                                   summary=f"Schema drift on {name}: tool disabled pending review")
        for name, t in existing.items():
            if name not in seen:
                if t.enabled:
                    t.enabled = False
                    t.updated_at = now
                removed.append({"name": name, "enabled": False})
        m2 = (await s.execute(select(McpServer).where(McpServer.tenant_id == ctx.tenant_id, McpServer.id == sid))).scalar_one()
        m2.last_discovered_at = now
        await s.flush()
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="registry.discovered", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"server": m.name, "added": added, "changed": changed, "removed": removed,
                                    "findings": findings},
                           summary=f"Discovery on {m.name}: {len(added)} added, {len(changed)} changed, {len(removed)} removed")
    return {"added": added, "changed": changed, "removed": removed, "findings": findings}


# ------------------------------------------------------------------ graph
@router.get("/v1/graph")
async def graph(ctx: Ctx = Depends(require_roles(*READ))) -> dict[str, Any]:
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        agents = (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id))).scalars().all()
        tools = (await s.execute(select(Tool).where(Tool.tenant_id == ctx.tenant_id))).scalars().all()
        servers = (await s.execute(select(McpServer).where(McpServer.tenant_id == ctx.tenant_id))).scalars().all()
        mix = (await s.execute(select(ToolCallDecision.agent_id, ToolCallDecision.tool_name, ToolCallDecision.decision,
                                      func.count()).where(ToolCallDecision.tenant_id == ctx.tenant_id,
                                                          ToolCallDecision.agent_id.is_not(None))
                               .group_by(ToolCallDecision.agent_id, ToolCallDecision.tool_name, ToolCallDecision.decision))).all()
    tool_by_name = {t.name: t for t in tools}
    nodes: list[dict[str, Any]] = []
    for m in servers:
        nodes.append({"id": f"server:{m.id}", "type": "server", "label": m.name, "status": m.status})
    for t in tools:
        nodes.append({"id": f"tool:{t.id}", "type": "tool", "label": t.name, "risk_tier": t.risk_tier,
                      "status": "enabled" if t.enabled and t.review_status == "approved" else (t.review_status if t.review_status != "approved" else "disabled"),
                      "server_id": f"server:{t.server_id}" if t.server_id else None})
    for a in agents:
        nodes.append({"id": f"agent:{a.id}", "type": "agent", "label": a.name, "status": a.status})
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for a in agents:
        for tn in a.allowed_tools or []:
            t = tool_by_name.get(tn)
            if t is not None:
                edges[(f"agent:{a.id}", f"tool:{t.id}", "grant")] = {
                    "source": f"agent:{a.id}", "target": f"tool:{t.id}", "kind": "grant",
                    "decision_mix": {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}}
    for agent_id, tool_name, dec, n in mix:
        t = tool_by_name.get(tool_name)
        if t is None:
            continue
        key = (f"agent:{agent_id}", f"tool:{t.id}", "call")
        e = edges.setdefault(key, {"source": key[0], "target": key[1], "kind": "call",
                                   "decision_mix": {"ALLOW": 0, "DENY": 0, "REQUIRE_APPROVAL": 0}})
        e["decision_mix"][dec] = e["decision_mix"].get(dec, 0) + n
        g = edges.get((key[0], key[1], "grant"))
        if g is not None:
            g["decision_mix"][dec] = g["decision_mix"].get(dec, 0) + n
    return {"nodes": nodes, "edges": list(edges.values())}
