"""Policy drafts, dry-run, activation (D-007: activator != author AND a passing evaluation run)."""

from __future__ import annotations

import difflib
import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, update

from agentshield.api.common import clamp_limit, keyset_desc, page
from agentshield.api.deps import Ctx, parse_uuid, require_roles
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit, fmt_ts
from agentshield.db.models import Agent, EvaluationRun, PolicyBundleRow, Tool
from agentshield.detectors.secrets import redact_text
from agentshield.gateway.pipeline import decide
from agentshield.gateway.service import agent_dict, tool_dict
from agentshield.policy.engine import load_bundle
from agentshield.policy.lint import has_errors, lint_bundle
from agentshield.policy.models import PolicyLoadError
from agentshield.schemas import DryRunIn, PolicyDraftIn

router = APIRouter()
RW = ("admin", "analyst")


def bundle_json(b: PolicyBundleRow, full: bool = False) -> dict[str, Any]:
    d = {"id": str(b.id), "version": b.version, "name": b.name, "status": b.status,
         "author_id": str(b.author_id) if b.author_id else b.author_label, "author_label": b.author_label,
         "reviewer_id": str(b.reviewer_id) if b.reviewer_id else None, "sha256": b.sha256,
         "created_at": fmt_ts(b.created_at) if b.created_at else None,
         "activated_at": fmt_ts(b.activated_at) if b.activated_at else None,
         "lint_report": b.lint_report or []}
    if full:
        d["yaml_source"] = b.yaml_source
    return d


def _with_lines(lint: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    """Optional 1-based `line` of the rule a finding refers to (for inline editor diagnostics)."""
    lines = source.splitlines()
    for f in lint:
        rid = f.get("rule_id")
        if rid:
            pat = re.compile(r"\bid:\s*[\"']?" + re.escape(rid) + r"[\"']?\s*(,|}|$)")
            f["line"] = next((i + 1 for i, ln in enumerate(lines) if pat.search(ln)), None)
    return lint


async def _tool_tiers(s: Any, tenant_id: uuid.UUID) -> dict[str, str]:
    return {n: t for n, t in (await s.execute(select(Tool.name, Tool.risk_tier).where(Tool.tenant_id == tenant_id))).all()}


@router.get("/v1/policies")
async def list_policies(limit: int | None = None, cursor: str | None = None, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    lim = clamp_limit(limit)
    stmt = keyset_desc(select(PolicyBundleRow).where(PolicyBundleRow.tenant_id == ctx.tenant_id),
                       PolicyBundleRow.created_at, PolicyBundleRow.id, cursor).limit(lim + 1)
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        rows = list((await s.execute(stmt)).scalars().all())
    return page(rows, lim, bundle_json)


@router.get("/v1/policies/{bundle_id}")
async def get_policy(bundle_id: str, diff_to: str | None = None, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    bid = parse_uuid(bundle_id, "policy")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        b = (await s.execute(select(PolicyBundleRow).where(PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.id == bid))).scalar_one_or_none()
        other = None
        if b is not None and diff_to:
            other = (await s.execute(select(PolicyBundleRow).where(
                PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.id == parse_uuid(diff_to, "policy")))).scalar_one_or_none()
            if other is None:
                raise ApiError(404, "NOT_FOUND", "diff_to policy not found.")
    if b is None:
        raise ApiError(404, "NOT_FOUND", "policy not found.")
    d = bundle_json(b, full=True)
    if other is not None:
        d["diff"] = "".join(difflib.unified_diff(other.yaml_source.splitlines(True), b.yaml_source.splitlines(True),
                                                 fromfile=f"v{other.version}", tofile=f"v{b.version}"))
    return d


@router.post("/v1/policies/drafts", status_code=201)
async def create_draft(body: PolicyDraftIn, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    # D-033: names/descriptions are human free text; a pasted secret is redacted before parse + persist
    # (the stored, hashed and evaluated bytes are the redacted ones).
    source, _hits = redact_text(body.yaml_source)
    body = PolicyDraftIn(yaml_source=source)
    try:
        bundle = load_bundle(body.yaml_source)
    except PolicyLoadError as exc:
        raise ApiError(400, "POLICY_PARSE_ERROR", str(exc)[:500]) from None
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        lint = _with_lines([f.to_dict() for f in lint_bundle(bundle, tools=await _tool_tiers(s, ctx.tenant_id))],
                           body.yaml_source)
        await s.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"policy-version:{ctx.tenant_id}", 0))))
        nxt = ((await s.execute(select(func.max(PolicyBundleRow.version)).where(
            PolicyBundleRow.tenant_id == ctx.tenant_id))).scalar_one_or_none() or 0) + 1
        b = PolicyBundleRow(id=uuid.uuid4(), tenant_id=ctx.tenant_id, version=nxt, name=bundle.name, status="draft",
                            yaml_source=body.yaml_source, sha256=bundle.sha256, author_id=ctx.principal.user_id,
                            author_label=ctx.state.get("email") or ctx.principal.sub, lint_report=lint)
        s.add(b)
        await s.flush()
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="policy.draft_created", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"policy_bundle_id": b.id, "version": nxt, "sha256": bundle.sha256,
                                    "lint_errors": sum(1 for f in lint if f["severity"] == "error")},
                           summary=f"Policy draft v{nxt} created")
        await s.refresh(b)
    return bundle_json(b, full=True)


@router.post("/v1/policies/{bundle_id}/dry-run")
async def dry_run(bundle_id: str, body: DryRunIn, ctx: Ctx = Depends(require_roles(*RW))) -> dict[str, Any]:
    bid = parse_uuid(bundle_id, "policy")
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        b = (await s.execute(select(PolicyBundleRow).where(PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.id == bid))).scalar_one_or_none()
        if b is None:
            raise ApiError(404, "NOT_FOUND", "policy not found.")
        agents = {a.name: a for a in (await s.execute(select(Agent).where(Agent.tenant_id == ctx.tenant_id))).scalars().all()}
        agents_by_id = {str(a.id): a for a in agents.values()}
        tools = {t.name: t for t in (await s.execute(select(Tool).where(Tool.tenant_id == ctx.tenant_id))).scalars().all()}
        try:
            bundle = load_bundle(b.yaml_source)
        except PolicyLoadError:
            bundle = None
        results = []
        for call in body.calls:
            a = agents_by_id.get(call.agent_id or "") if call.agent_id else agents.get(call.agent_name or "")
            t = tools.get(call.tool_name)
            d = decide(bundle, agent=agent_dict(a) if a else None, tool=tool_dict(t) if t else None,
                       envelope={"tool_name": call.tool_name, "arguments": call.arguments, "environment": call.environment},
                       tenant=ctx.tenant)
            results.append({"decision_id": None, "decision": d["decision"], "risk_tier": d["risk_tier"],
                            "matched_rules": d["matched_rules"], "policy_ids": d["policy_ids"], "findings": d["findings"],
                            "reason": d["reason"], "action_hash": d["action_hash"], "policy_version": f"v{b.version}",
                            "policy_bundle_id": str(b.id), "approval_id": None, "correlation_id": ctx.correlation_id,
                            "evaluated_rule_count": d["evaluated_rule_count"], "latency_ms": None,
                            "agent_name": a.name if a else call.agent_name, "tool_name": call.tool_name})
        counts: dict[str, int] = {}
        for r in results:
            counts[r["decision"]] = counts.get(r["decision"], 0) + 1
        await append_audit(s, tenant_id=ctx.tenant_id, event_type="policy.dry_run", actor_type="user",
                           actor_id=ctx.actor_id, correlation_id=ctx.correlation_id,
                           payload={"policy_bundle_id": b.id, "version": b.version, "calls": len(results), "decisions": counts},
                           summary=f"Dry-run of policy v{b.version} over {len(results)} calls")
    return {"results": results}


@router.post("/v1/policies/{bundle_id}/activate")
async def activate(bundle_id: str, ctx: Ctx = Depends(require_roles("admin"))) -> dict[str, Any]:
    bid = parse_uuid(bundle_id, "policy")
    error: ApiError | None = None
    async with ctx.db.tenant_tx(ctx.tenant_id) as s:
        b = (await s.execute(select(PolicyBundleRow).where(
            PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.id == bid).with_for_update())).scalar_one_or_none()
        if b is None:
            raise ApiError(404, "NOT_FOUND", "policy not found.")
        common = {"tenant_id": ctx.tenant_id, "actor_type": "user", "actor_id": ctx.actor_id, "correlation_id": ctx.correlation_id}
        if b.status != "draft":
            raise ApiError(409, "NOT_DRAFT", f"Only drafts can be activated (this bundle is {b.status}).")
        if b.author_id is not None and b.author_id == ctx.principal.user_id:
            error = ApiError(403, "SAME_AS_AUTHOR", "The author of a policy cannot activate it.")
            await append_audit(s, event_type="security.policy_self_activation", payload={"policy_bundle_id": b.id},
                               summary="Policy author tried to activate own bundle", **common)
        else:
            try:
                lint = lint_bundle(load_bundle(b.yaml_source), tools=await _tool_tiers(s, ctx.tenant_id))
            except PolicyLoadError:
                lint = None
            if lint is None or has_errors(lint):
                error = ApiError(409, "LINT_FAILED", "Bundle has lint errors and cannot be activated.")
            else:
                # D-025: only a passing tool_call_cases run over these exact bytes counts (prompt-injection
                # runs ignore the bundle; a run whose hash differs evaluated something else).
                current_sha = "sha256:" + hashlib.sha256(b.yaml_source.encode("utf-8")).hexdigest()
                passing = (await s.execute(select(EvaluationRun.id).where(
                    EvaluationRun.tenant_id == ctx.tenant_id, EvaluationRun.policy_bundle_id == b.id,
                    EvaluationRun.dataset == "tool_call_cases", EvaluationRun.bundle_sha256 == current_sha,
                    EvaluationRun.status == "completed", EvaluationRun.passed.is_(True)).limit(1))).scalar_one_or_none()
                if passing is None or b.sha256 != current_sha:
                    error = ApiError(409, "NO_PASSING_EVALUATION",
                                     "Run a tool_call_cases evaluation on this exact bundle and get it passing first.")
                else:
                    now = datetime.now(UTC)
                    prev = (await s.execute(select(PolicyBundleRow).where(
                        PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.status == "active"))).scalar_one_or_none()
                    await s.execute(update(PolicyBundleRow).where(
                        PolicyBundleRow.tenant_id == ctx.tenant_id, PolicyBundleRow.status == "active")
                        .values(status="retired").execution_options(synchronize_session=False))
                    await s.flush()
                    b.status, b.reviewer_id, b.activated_at = "active", ctx.principal.user_id, now
                    await s.flush()
                    await append_audit(s, event_type="policy.activated",
                                       payload={"policy_bundle_id": b.id, "version": b.version, "sha256": b.sha256,
                                                "previous_bundle_id": prev.id if prev else None,
                                                "evaluation_run_id": passing, "author": b.author_label},
                                       summary=f"Policy v{b.version} activated", **common)
        data = bundle_json(b, full=True)
    if error is not None:
        raise error
    return data


_ = hashlib  # sha256 is computed by load_bundle
