"""Investigations and evaluations: asyncio background tasks writing status rows (D-003).

The logic lives in agentshield.agents.service (Sara). Imported lazily; ImportError -> 503
AGENTS_UNAVAILABLE. Agent output is advisory: it is redacted before storage and can never
change a decision, an approval or a policy.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from agentshield.api.common import clamp_limit, keyset_desc, page
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit, fmt_ts, jsonable
from agentshield.db.models import Agent, EvaluationRun, Investigation, PolicyBundleRow, Tool
from agentshield.db.session import Database
from agentshield.detectors import secrets
from agentshield.gateway.service import agent_dict, tool_dict

router = APIRouter()
RW = ("admin", "analyst")


def _spawn(request: Request, coro: Any) -> None:
    tasks: set[asyncio.Task[Any]] = request.app.state.tasks
    t = asyncio.create_task(coro)
    tasks.add(t)
    t.add_done_callback(tasks.discard)


def _agents_service() -> Any:
    try:
        from agentshield.agents import service
    except ImportError:
        raise ApiError(503, "AGENTS_UNAVAILABLE", "The analyst agents package is not available.") from None
    return service


# ------------------------------------------------------------------ investigations
def inv_json(i: Investigation) -> dict[str, Any]:
    return {"id": str(i.id), "status": i.status, "question": secrets.redact(i.question),
            "scope": i.scope or {}, "report": i.report,
            "evidence_event_ids": list(i.evidence_event_ids or []), "review_status": i.review_status,
            "review_note": secrets.redact(i.review_note) if i.review_note else i.review_note, "requester_id": str(i.requester_id), "error": i.error,
            "created_at": fmt_ts(i.created_at) if i.created_at else None,
            "completed_at": fmt_ts(i.completed_at) if i.completed_at else None}


def _evidence_ids(report: Any) -> list[str]:
    ids: list[str] = []
    if isinstance(report, dict):
        for key in ("evidence_event_ids",):
            if isinstance(report.get(key), list):
                ids.extend(str(x) for x in report[key])
        for section in ("timeline", "facts", "hypotheses"):
            for item in report.get(section) or []:
                if isinstance(item, dict):
                    if item.get("event_id"):
                        ids.append(str(item["event_id"]))
                    for ref in item.get("evidence_refs") or []:
                        ids.append(str(ref))
    return list(dict.fromkeys(ids))[:500]


async def _run_investigation(db: Database, tenant_id: uuid.UUID, inv_id: uuid.UUID, requester: str,
                             question: str, scope: dict[str, Any], correlation_id: str) -> None:
    status, report, error = "failed", None, None
    try:
        service = _agents_service()
        async with db.tenant_tx(tenant_id) as s:
            report = await service.run_investigation(s, tenant_id=str(tenant_id), requester_id=requester,
                                                     question=question, scope=scope)
        report = secrets.redact(jsonable(report))
        status = "completed"
    except Exception as exc:  # noqa: BLE001 - recorded as failed, never crashes the server
        error = f"{type(exc).__name__}"[:200]
    with contextlib.suppress(Exception):
        async with db.tenant_tx(tenant_id) as s:
            i = (await s.execute(select(Investigation).where(Investigation.tenant_id == tenant_id,
                                                             Investigation.id == inv_id))).scalar_one()
            i.status, i.report, i.error = status, report, error
            i.evidence_event_ids = _evidence_ids(report)
            i.completed_at = datetime.now(UTC)
            await append_audit(s, tenant_id=tenant_id, event_type=f"investigation.{status}", actor_type="system",
                               actor_id=requester, correlation_id=correlation_id,
                               payload={"investigation_id": inv_id, "evidence_count": len(i.evidence_event_ids),
                                        "error": error},
                               summary=f"Investigation {status}")


@router.get("/v1/investigations")
async def list_investigations(limit: int | None = None, cursor: str | None = None,
                              ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = keyset_desc(select(Investigation).where(Investigation.tenant_id == ctx.tenant_id),
                       Investigation.created_at, Investigation.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, inv_json)


async def _check_scope_tenant(ctx: Ctx, scope: dict[str, Any]) -> None:
    """D-035: a scope naming another tenant, or an agent / correlation id not in the caller's tenant,
    -> 403 CROSS_TENANT_ACCESS + security.cross_tenant (D-018), instead of silently dropping it."""
    from agentshield.db.models import AuditEvent
    from agentshield.gateway.pipeline import tenant_identifiers

    bad: dict[str, str] = {}
    t = scope.get("tenant_id")
    if t is not None and str(t).strip().lower() not in tenant_identifiers(ctx.tenant):
        bad["claimed_tenant"] = str(t)[:128]
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        a = scope.get("agent_id")
        if a is not None:
            try:
                aid = uuid.UUID(str(a))
            except ValueError:
                aid = None
            found = aid is not None and (await s.execute(select(Agent.id).where(
                Agent.tenant_id == ctx.tenant_id, Agent.id == aid))).scalar_one_or_none() is not None
            if not found:
                bad["claimed_agent_id"] = str(a)[:128]
        c = scope.get("correlation_id")
        if c is not None:
            found = (await s.execute(select(AuditEvent.id).where(
                AuditEvent.tenant_id == ctx.tenant_id, AuditEvent.correlation_id == str(c)[:200]).limit(1))
            ).scalar_one_or_none() is not None
            if not found:
                bad["claimed_correlation_id"] = str(c)[:128]
    if bad:
        await ctx.security_event("security.cross_tenant", "Investigation scope named data outside your tenant; refused.",
                                 bad)
        raise ApiError(403, "CROSS_TENANT_ACCESS", "Investigation scope must stay inside your tenant.")


@router.post("/v1/investigations", status_code=202)
async def create_investigation(request: Request, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    from agentshield.schemas import InvestigationIn

    data = InvestigationIn.model_validate(await request.json())
    _agents_service()
    scope = dict(data.scope)
    await _check_scope_tenant(ctx, scope)
    scope.pop("tenant_id", None)
    question = secrets.redact(data.question)  # D-033: never persist/forward a pasted secret
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        i = Investigation(id=uuid.uuid4(), tenant_id=ctx.tenant_id, requester_id=ctx.principal.user_id,
                          question=question, scope=jsonable(scope), status="running")
        s.add(i)
        await s.flush()
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="investigation.requested", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"investigation_id": i.id, "question": question, "scope": scope},
                           summary="Investigation requested")
    _spawn(request, _run_investigation(ctx.db, ctx.tenant_id, i.id, ctx.actor_id, question, scope, ctx.correlation_id))
    return {"id": str(i.id), "status": "running"}


@router.get("/v1/investigations/{inv_id}")
async def get_investigation(inv_id: str, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    iid = parse_uuid(inv_id, "investigation")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        i = (await s.execute(select(Investigation).where(Investigation.tenant_id == ctx.tenant_id,
                                                         Investigation.id == iid))).scalar_one_or_none()
    if i is None:
        raise ApiError(404, "NOT_FOUND", "investigation not found.")
    return inv_json(i)


@router.post("/v1/investigations/{inv_id}/review")
async def review_investigation(inv_id: str, request: Request, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    from agentshield.schemas import ReviewIn

    body = ReviewIn.model_validate(await request.json())
    iid = parse_uuid(inv_id, "investigation")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        i = (await s.execute(select(Investigation).where(Investigation.tenant_id == ctx.tenant_id,
                                                         Investigation.id == iid).with_for_update())).scalar_one_or_none()
        if i is None:
            raise ApiError(404, "NOT_FOUND", "investigation not found.")
        if i.status != "completed":
            raise ApiError(409, "NOT_COMPLETED", "Only completed investigations can be reviewed.")
        note = secrets.redact(body.note) if body.note else body.note  # D-033
        i.review_status, i.review_note, i.reviewed_by = body.review_status, note, ctx.principal.user_id
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="investigation.reviewed", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"investigation_id": i.id, "review_status": body.review_status, "note": note},
                           summary=f"Investigation {body.review_status}")
    return inv_json(i)


# ------------------------------------------------------------------ evaluations
def eval_json(e: EvaluationRun) -> dict[str, Any]:
    return {"id": str(e.id), "status": e.status, "policy_bundle_id": str(e.policy_bundle_id), "dataset": e.dataset,
            "bundle_sha256": e.bundle_sha256, "passed": e.passed, "summary": e.summary, "confusion": e.confusion, "cases": e.cases or [],
            "error": e.error, "created_at": fmt_ts(e.created_at) if e.created_at else None,
            "completed_at": fmt_ts(e.completed_at) if e.completed_at else None}


def _passed(result: dict[str, Any]) -> bool:
    gates = result.get("gates")
    summary = result.get("summary") or {}
    if isinstance(gates, dict) and gates:
        return all(bool(v) for v in gates.values())
    return int(summary.get("failed", 1)) == 0 and int(summary.get("total", 0)) > 0


async def _run_evaluation(db: Database, tenant_id: uuid.UUID, run_id: uuid.UUID, bundle_yaml: str, dataset: str,
                          tenant_context: dict[str, Any], actor: str, correlation_id: str) -> None:
    status, result, error = "failed", None, None
    try:
        service = _agents_service()
        fn = service.run_evaluation
        if inspect.iscoroutinefunction(fn):
            result = await fn(bundle_yaml=bundle_yaml, dataset=dataset, tenant_context=tenant_context)
        else:
            result = await asyncio.to_thread(fn, bundle_yaml=bundle_yaml, dataset=dataset, tenant_context=tenant_context)
        result = secrets.redact(jsonable(result))
        status = "completed"
    except Exception as exc:  # noqa: BLE001
        error = type(exc).__name__[:200]
    with contextlib.suppress(Exception):
        async with db.tenant_tx(tenant_id) as s:
            e = (await s.execute(select(EvaluationRun).where(EvaluationRun.tenant_id == tenant_id,
                                                             EvaluationRun.id == run_id))).scalar_one()
            e.status, e.error, e.completed_at = status, error, datetime.now(UTC)
            if result is not None:
                e.summary = result.get("summary")
                e.confusion = result.get("confusion")
                e.cases = result.get("cases")
                e.passed = _passed(result)
            else:
                e.passed = False
            await append_audit(s, tenant_id=tenant_id, event_type="evaluation.completed" if status == "completed"
                               else "evaluation.failed", actor_type="system", actor_id=actor,
                               correlation_id=correlation_id,
                               payload={"evaluation_run_id": run_id, "dataset": dataset, "passed": e.passed,
                                        "summary": e.summary, "error": error},
                               summary=f"Evaluation {status} ({'pass' if e.passed else 'fail'})")


@router.get("/v1/evaluations")
async def list_evaluations(limit: int | None = None, cursor: str | None = None,
                           ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = keyset_desc(select(EvaluationRun).where(EvaluationRun.tenant_id == ctx.tenant_id),
                       EvaluationRun.created_at, EvaluationRun.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, lambda e: {k: v for k, v in eval_json(e).items() if k != "cases"})


@router.post("/v1/evaluations", status_code=202)
async def create_evaluation(request: Request, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    from agentshield.schemas import EvaluationIn

    body = EvaluationIn.model_validate(await request.json())
    _agents_service()
    bid = parse_uuid(body.policy_bundle_id, "policy")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        b = (await s.execute(select(PolicyBundleRow).where(PolicyBundleRow.tenant_id == ctx.tenant_id,
                                                           PolicyBundleRow.id == bid))).scalar_one_or_none()
        if b is None:
            raise ApiError(404, "NOT_FOUND", "policy not found.")
        agents = (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id))).scalars().all()
        tools = (await s.execute(select(Tool).where(Tool.tenant_id == ctx.tenant_id))).scalars().all()
        # D-025: bind the run to the exact bytes it evaluates (activation checks this hash).
        evaluated_sha = "sha256:" + hashlib.sha256(b.yaml_source.encode("utf-8")).hexdigest()
        e = EvaluationRun(id=uuid.uuid4(), tenant_id=ctx.tenant_id, policy_bundle_id=b.id, dataset=body.dataset,
                          bundle_sha256=evaluated_sha, requested_by=ctx.principal.user_id, status="running")
        s.add(e)
        await s.flush()
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="evaluation.requested", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"evaluation_run_id": e.id, "policy_bundle_id": b.id, "dataset": body.dataset},
                           summary=f"Evaluation of policy v{b.version} on {body.dataset}")
        yaml_source = b.yaml_source
    # Caller tenant only: evaluation never reads another tenant's registry.
    tenant_context = {"tenant": {k: ctx.tenant[k] for k in ("id", "slug", "name")},
                      "agents": [agent_dict(a) for a in agents], "tools": [tool_dict(t) for t in tools]}
    _spawn(request, _run_evaluation(ctx.db, ctx.tenant_id, e.id, yaml_source, body.dataset, tenant_context,
                                    ctx.actor_id, ctx.correlation_id))
    return {"id": str(e.id), "status": "running"}


@router.get("/v1/evaluations/{run_id}")
async def get_evaluation(run_id: str, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    rid = parse_uuid(run_id, "evaluation")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        e = (await s.execute(select(EvaluationRun).where(EvaluationRun.tenant_id == ctx.tenant_id,
                                                         EvaluationRun.id == rid))).scalar_one_or_none()
    if e is None:
        raise ApiError(404, "NOT_FOUND", "evaluation not found.")
    return eval_json(e)
