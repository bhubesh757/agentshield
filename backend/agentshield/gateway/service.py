"""DB-backed gateway: evaluate and execute tool calls.

evaluate: registry + active bundle -> pure pipeline -> decision row + audit (+ approval request).
execute:  evaluate again (policy re-evaluated at execute time), then
          - DENY -> stop;
          - REQUIRE_APPROVAL without approval_id -> stop, return approval_id;
          - with approval_id: D-017 checks (404 -> ACTION_MODIFIED -> APPROVAL_REPLAY -> APPROVAL_EXPIRED
            -> APPROVAL_NOT_APPROVED -> atomic consume); success -> decision ALLOW "Approved via approval
            <id> under <rule>" (D-016);
          - write-ahead audit `tool_call.execution_started` committed BEFORE the MCP call (no audit -> no
            execution); then call MCP, scan + redact output, flag injection, audit `tool_call.executed`.
Every error fails closed (DENY / 4xx / 5xx, never an unaudited execution).
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from agentshield.adapters.mcp_client import McpClient, McpError
from agentshield.adapters.upstreams import Upstream, UpstreamNotAllowed, check_destination, match_upstream
from agentshield.api.deps import Ctx, record_audit_write_failure
from agentshield.api.errors import ApiError
from agentshield.audit.writer import append_audit, fmt_ts
from agentshield.canonical import CanonicalizationError, canonical_json
from agentshield.db.models import Agent, ApprovalRequest, McpServer, PolicyBundleRow, Tool, ToolCallDecision
from agentshield.detectors import injection, secrets
from agentshield.gateway.pipeline import decide
from agentshield.policy.engine import load_bundle
from agentshield.policy.models import HARD_DENY_FINDINGS, PolicyBundle, PolicyLoadError

try:
    from agentshield.observability import (
        record_approval,
        record_decision,
        record_fail_closed,
        record_redaction,
        record_upstream_latency,
    )
except Exception:  # noqa: BLE001
    def record_decision(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]
    def record_fail_closed(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]
    def record_approval(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]
    def record_redaction(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]
    def record_upstream_latency(*a: Any, **k: Any) -> None: return None  # type: ignore[misc]

_BUNDLE_CACHE: dict[str, PolicyBundle] = {}


def parse_bundle_cached(row: PolicyBundleRow) -> PolicyBundle | None:
    b = _BUNDLE_CACHE.get(row.sha256)
    if b is None:
        try:
            b = load_bundle(row.yaml_source)
        except PolicyLoadError:
            return None
        if len(_BUNDLE_CACHE) > 256:
            _BUNDLE_CACHE.clear()
        _BUNDLE_CACHE[row.sha256] = b
    return b


def agent_dict(a: Agent) -> dict[str, Any]:
    return {"id": str(a.id), "name": a.name, "allowed_tools": list(a.allowed_tools or []), "status": a.status,
            "trust_level": a.trust_level, "owner": a.owner}


def tool_dict(t: Tool) -> dict[str, Any]:
    return {"id": str(t.id), "name": t.name, "input_schema": t.input_schema, "risk_tier": t.risk_tier,
            "enabled": t.enabled, "review_status": t.review_status, "version": t.version,
            "target_field": t.target_field, "server_id": str(t.server_id) if t.server_id else None,
            "data_classification": t.data_classification}


async def active_bundle(s: AsyncSession, tenant_id: uuid.UUID) -> PolicyBundleRow | None:
    return (await s.execute(select(PolicyBundleRow).where(
        PolicyBundleRow.tenant_id == tenant_id, PolicyBundleRow.status == "active"))).scalar_one_or_none()


def decision_response(row: ToolCallDecision) -> dict[str, Any]:
    return {
        "decision_id": str(row.id), "decision": row.decision, "risk_tier": row.risk_tier,
        "matched_rules": row.matched_rules or [], "policy_ids": list(row.policy_ids or []),
        "findings": row.findings or [], "reason": row.reason, "action_hash": row.action_hash,
        "policy_version": row.policy_version, "policy_bundle_id": str(row.policy_bundle_id) if row.policy_bundle_id else None,
        "approval_id": str(row.approval_id) if row.approval_id else None, "correlation_id": row.correlation_id,
        "evaluated_rule_count": row.evaluated_rule_count, "latency_ms": row.latency_ms,
        "agent_id": str(row.agent_id) if row.agent_id else None, "agent_name": row.agent_name,
        "tool_name": row.tool_name, "environment": row.environment, "kind": row.kind,
        "created_at": fmt_ts(row.created_at) if row.created_at else None,
    }


class _Outcome:
    """Result of the decision transaction; raised as ApiError after COMMIT if `error` is set."""

    def __init__(self) -> None:
        self.decision: ToolCallDecision | None = None
        self.error: ApiError | None = None
        self.execute: bool = False
        self.server_url: str | None = None
        self.upstream: Upstream | None = None
        self.arguments: dict[str, Any] = {}
        self.approval_id: uuid.UUID | None = None


async def _check_and_consume(s: AsyncSession, ctx: Ctx, approval_id: str, action_hash: str | None,
                             decision_id: uuid.UUID) -> tuple[ApprovalRequest | None, ApiError | None]:
    try:
        aid = uuid.UUID(str(approval_id))
    except ValueError:
        return None, ApiError(404, "APPROVAL_NOT_FOUND", "Approval not found.")
    appr = (await s.execute(select(ApprovalRequest).where(
        ApprovalRequest.id == aid, ApprovalRequest.tenant_id == ctx.tenant_id).with_for_update())).scalar_one_or_none()
    # (1) exists in caller's tenant (and belongs to this agent) else 404
    if appr is None or appr.agent_id != ctx.principal.agent_id:
        return None, ApiError(404, "APPROVAL_NOT_FOUND", "Approval not found.")
    now = datetime.now(UTC)
    # (2) hash first, so a modified call never reports REPLAY
    if action_hash is None or appr.action_hash != action_hash:
        return appr, ApiError(409, "ACTION_MODIFIED", "The call differs from the approved action; approval not applied.",
                              {"approval_id": str(appr.id)})
    # (3) replay
    if appr.status == "consumed":
        return appr, ApiError(409, "APPROVAL_REPLAY", "Approval was already used; approvals are one-time.",
                              {"approval_id": str(appr.id)})
    # (4) expired (lazily mark)
    if appr.status == "expired" or (appr.status in ("pending", "approved") and appr.expires_at <= now):
        if appr.status != "expired":
            appr.status = "expired"
            record_approval("expired")
        return appr, ApiError(409, "APPROVAL_EXPIRED", "Approval has expired.", {"approval_id": str(appr.id)})
    # (5) not approved
    if appr.status != "approved":
        return appr, ApiError(409, "APPROVAL_NOT_APPROVED", f"Approval is {appr.status}, not approved.",
                              {"approval_id": str(appr.id)})
    # (6) atomic consume
    res = await s.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == aid, ApprovalRequest.tenant_id == ctx.tenant_id,
               ApprovalRequest.status == "approved", ApprovalRequest.action_hash == action_hash,
               ApprovalRequest.expires_at > now)
        .values(status="consumed", consumed_at=now, consumed_by_decision_id=decision_id)
        .returning(ApprovalRequest.id)
        .execution_options(synchronize_session=False)
    )
    if res.scalar_one_or_none() is None:
        return appr, ApiError(409, "APPROVAL_REPLAY", "Approval could not be consumed.", {"approval_id": str(appr.id)})
    return appr, None


def canonical_arguments(arguments: Any) -> Any:
    """D-030: NFC-normalised, re-parsed arguments. Policy, schema, hash AND the upstream call all use
    this one value, so the bytes executed are the bytes that were hashed/approved."""
    if arguments is None:
        return None
    try:
        return json.loads(canonical_json(arguments))
    except (CanonicalizationError, ValueError, TypeError, RecursionError):
        return arguments  # the pipeline reports CANONICALIZATION_FAILED (hard deny)


def display_field(value: Any) -> str | None:
    """D-029: agent-supplied display metadata is untrusted: redact secrets before storage/SSE."""
    if value is None:
        return None
    red, _ = secrets.redact_text(str(value))
    return red


def requested_by(ctx: Ctx, agent: Agent | None) -> str | None:
    """D-028: who asked = the admin who minted the agent token, else the agent's registered owner.
    Never the agent-supplied body user_id."""
    return ctx.principal.minted_by or (agent.owner if agent is not None else None)


async def run_decision(ctx: Ctx, body: dict[str, Any], *, kind: str, approval_id: str | None = None) -> _Outcome:
    out = _Outcome()
    t0 = time.perf_counter()
    body = dict(body)
    body["arguments"] = canonical_arguments(body.get("arguments"))
    for k in ("user_id", "session_id", "task_id"):
        body[k] = display_field(body.get(k))
    try:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            agent = (await s.execute(select(Agent).where(
                Agent.tenant_id == ctx.tenant_id, Agent.id == ctx.principal.agent_id))).scalar_one_or_none()
            tool = (await s.execute(select(Tool).where(
                Tool.tenant_id == ctx.tenant_id, Tool.name == body["tool_name"]))).scalar_one_or_none()
            bundle_row = await active_bundle(s, ctx.tenant_id)
            bundle = parse_bundle_cached(bundle_row) if bundle_row else None
            # D-029: an unknown tool name is agent-controlled text; store only a redacted form.
            stored_tool = tool.name if tool is not None else (display_field(body["tool_name"]) or "")
            envelope = {"tool_name": body["tool_name"], "arguments": body.get("arguments"),
                        "environment": body.get("environment")}
            d = decide(bundle, agent=agent_dict(agent) if agent else None, tool=tool_dict(tool) if tool else None,
                       envelope=envelope, tenant=ctx.tenant)
            if bundle_row is not None and bundle is None and "NO_ACTIVE_POLICY" not in d["finding_codes"]:
                d["decision"] = "DENY"
                d["finding_codes"].append("ENGINE_ERROR")
                d["reason"] = "Active policy bundle failed to load; failing closed."
            latency_ms = round((time.perf_counter() - t0) * 1000, 3)
            decision_id = uuid.uuid4()
            decision = d["decision"]
            reason = d["reason"]
            policy_ids = d["policy_ids"]
            approval_ref: uuid.UUID | None = None
            approval_error: ApiError | None = None
            consumed: ApprovalRequest | None = None

            if kind == "execute" and approval_id and decision == "REQUIRE_APPROVAL":
                consumed, approval_error = await _check_and_consume(s, ctx, approval_id, d["action_hash"], decision_id)
                if approval_error is None and consumed is not None:
                    decision = "ALLOW"
                    approval_ref = consumed.id
                    reason = f"Approved via approval {consumed.id} under {consumed.policy_rule_id or d['winning_rule_id']}."
                elif consumed is not None:
                    approval_ref = consumed.id

            row = ToolCallDecision(
                id=decision_id, tenant_id=ctx.tenant_id, kind=kind,
                agent_id=agent.id if agent else None, agent_name=agent.name if agent else None,
                user_id=body.get("user_id"), session_id=body.get("session_id"), task_id=body.get("task_id"),
                tool_id=tool.id if tool else None, tool_name=stored_tool, environment=d["environment"],
                action_hash=d["action_hash"], canonical_action=d["canonical_action"], decision=decision,
                risk_tier=d["risk_tier"], policy_bundle_id=bundle_row.id if bundle_row else None,
                policy_version=f"v{bundle_row.version}" if bundle_row else None,
                matched_rules=d["matched_rules"], policy_ids=policy_ids, findings=d["findings"],
                finding_codes=d["finding_codes"], reason=reason, evaluated_rule_count=d["evaluated_rule_count"],
                approval_id=None, correlation_id=ctx.correlation_id, latency_ms=latency_ms,
            )

            # New approval request: REQUIRE_APPROVAL with no approval presented (dedupe identical pending ones).
            new_approval: ApprovalRequest | None = None
            if decision == "REQUIRE_APPROVAL" and not approval_id and agent is not None and d["action_hash"]:
                now = datetime.now(UTC)
                existing = (await s.execute(select(ApprovalRequest).where(
                    ApprovalRequest.tenant_id == ctx.tenant_id, ApprovalRequest.agent_id == agent.id,
                    ApprovalRequest.action_hash == d["action_hash"], ApprovalRequest.status == "pending",
                    ApprovalRequest.expires_at > now))).scalars().first()
                if existing is not None:
                    approval_ref = existing.id
                else:
                    ttl = d["approval_ttl_seconds"] or ctx.tenant.get("approval_ttl_seconds") or ctx.settings.APPROVAL_TTL_SECONDS
                    new_approval = ApprovalRequest(
                        id=uuid.uuid4(), tenant_id=ctx.tenant_id, decision_id=decision_id,
                        action_hash=d["action_hash"], canonical_action=d["canonical_action"], agent_id=agent.id,
                        agent_name=agent.name, requested_by_user=requested_by(ctx, agent), tool_name=stored_tool,
                        environment=d["environment"], policy_rule_id=d["winning_rule_id"],
                        policy_version=row.policy_version, policy_bundle_id=row.policy_bundle_id,
                        risk_tier=d["risk_tier"], reason=reason, status="pending", expires_at=now + timedelta(seconds=ttl),
                        correlation_id=ctx.correlation_id,
                    )
                    approval_ref = new_approval.id
            row.approval_id = approval_ref
            s.add(row)
            await s.flush()
            if new_approval is not None:
                s.add(new_approval)
                await s.flush()

            common = {"tenant_id": ctx.tenant_id, "actor_type": "agent", "actor_id": ctx.actor_id,
                          "agent_id": str(ctx.principal.agent_id), "tool_name": stored_tool,
                          "action_hash": d["action_hash"], "correlation_id": ctx.correlation_id}
            await append_audit(
                s, event_type="tool_call.decision", decision=decision, risk_tier=d["risk_tier"],
                policy_ids=policy_ids, finding_codes=d["finding_codes"],
                payload={"decision_id": decision_id, "kind": kind, "reason": reason,
                         "matched_rules": d["matched_rules"], "findings": d["findings"],
                         "canonical_action": d["canonical_action"], "policy_version": row.policy_version,
                         "policy_bundle_id": row.policy_bundle_id, "approval_id": approval_ref,
                         "environment": d["environment"], "session_id": body.get("session_id"),
                         "task_id": body.get("task_id"), "user_id": body.get("user_id"), "latency_ms": latency_ms},
                summary=f"{agent.name if agent else 'unknown agent'} -> {stored_tool}: {decision}",
                **common)
            if new_approval is not None:
                await append_audit(
                    s, event_type="approval.created", risk_tier=d["risk_tier"], policy_ids=policy_ids,
                    payload={"approval_id": new_approval.id, "decision_id": decision_id,
                             "expires_at": new_approval.expires_at, "policy_rule_id": new_approval.policy_rule_id},
                    summary=f"Approval requested for {stored_tool} ({new_approval.policy_rule_id})", **common)
                record_approval("created")
            if approval_error is not None:
                await append_audit(
                    s, event_type="approval.execute_rejected", decision=d["decision"], risk_tier=d["risk_tier"],
                    payload={"approval_id": approval_ref or str(approval_id)[:64], "code": approval_error.code,
                             "decision_id": decision_id},
                    summary=f"Approval rejected at execute: {approval_error.code}", **common)
                if approval_error.code in ("APPROVAL_REPLAY", "ACTION_MODIFIED"):
                    record_approval("replay_blocked")
            if consumed is not None and approval_error is None:
                await append_audit(
                    s, event_type="approval.consumed", decision="ALLOW", risk_tier=d["risk_tier"], policy_ids=policy_ids,
                    payload={"approval_id": consumed.id, "decision_id": decision_id,
                             "approved_by": consumed.decided_by, "policy_rule_id": consumed.policy_rule_id},
                    summary=f"Approval {consumed.id} consumed (one-time)", **common)
                record_approval("consumed")

            if kind == "execute" and decision == "ALLOW" and approval_error is None:
                server = None
                if tool is not None and tool.server_id is not None:
                    server = (await s.execute(select(McpServer).where(
                        McpServer.tenant_id == ctx.tenant_id, McpServer.id == tool.server_id))).scalar_one_or_none()
                upstream: Upstream | None = None
                if server is not None:
                    try:
                        upstream = match_upstream(ctx.upstreams, server.url, server.upstream_ref)
                    except UpstreamNotAllowed:
                        upstream = None
                if server is None:
                    approval_error = ApiError(502, "UPSTREAM_UNAVAILABLE", "Tool has no reachable MCP server.")
                elif upstream is None:
                    # D-024: never send a credential to a URL outside its operator upstream.
                    approval_error = ApiError(502, "UPSTREAM_NOT_ALLOWED",
                                              "The tool's MCP server is not under an allowed upstream; not executed.")
                    await append_audit(
                        s, event_type="security.upstream_refused", decision=decision, risk_tier=d["risk_tier"],
                        payload={"decision_id": decision_id, "server": server.name},
                        summary=f"Execution of {stored_tool} refused: server {server.name} not under an allowed upstream",
                        **common)
                else:
                    # Write-ahead audit: committed with the decision, before the MCP call.
                    await append_audit(
                        s, event_type="tool_call.execution_started", decision="ALLOW", risk_tier=d["risk_tier"],
                        policy_ids=policy_ids,
                        payload={"decision_id": decision_id, "approval_id": approval_ref, "server": server.name},
                        summary=f"Executing {stored_tool} via {server.name}", **common)
                    out.execute = True
                    out.server_url = server.url
                    out.upstream = upstream
            out.decision = row
            out.error = approval_error
            out.approval_id = approval_ref
            out.arguments = body.get("arguments") or {}  # canonical form (D-030)
    except ApiError:
        raise
    except Exception:  # noqa: BLE001 - audit/DB failure: refuse, never execute unaudited
        record_audit_write_failure()
        record_fail_closed("AUDIT_UNAVAILABLE")
        raise ApiError(503, "AUDIT_UNAVAILABLE", "Decision could not be recorded; request refused (fail closed).") from None

    row = out.decision
    assert row is not None
    record_decision(row.decision, row.tool_name, (row.policy_ids or [None])[0], ctx.tenant.get("slug"),
                    (row.latency_ms or 0) / 1000)
    for code in row.finding_codes or []:
        if code in HARD_DENY_FINDINGS:
            record_fail_closed(code)
    for f in row.findings or []:
        if f.get("code") == "SECRET_DETECTED" and f.get("detector"):
            record_redaction(f["detector"])
    return out


async def execute_upstream(ctx: Ctx, out: _Outcome, mcp: McpClient) -> dict[str, Any]:
    row = out.decision
    assert row is not None and out.server_url and out.upstream is not None
    t0 = time.perf_counter()
    common = {"tenant_id": ctx.tenant_id, "actor_type": "agent", "actor_id": ctx.actor_id,
                  "agent_id": str(ctx.principal.agent_id), "tool_name": row.tool_name, "action_hash": row.action_hash,
                  "correlation_id": ctx.correlation_id}
    try:
        try:
            await check_destination(out.upstream, out.server_url)
        except UpstreamNotAllowed:
            raise McpError("UPSTREAM_NOT_ALLOWED", "MCP server resolves to a blocked address") from None
        raw = await mcp.with_token(out.upstream.token).call_tool(out.server_url, row.tool_name or "", out.arguments,
                                                                 ctx.correlation_id)
        upstream_error: McpError | None = None
    except McpError as exc:
        raw, upstream_error = None, exc
    record_upstream_latency(row.tool_name or "", time.perf_counter() - t0)

    if upstream_error is not None:
        try:
            async with ctx.db.tenant_tx(ctx.tenant_id) as s:
                await append_audit(s, event_type="tool_call.execution_failed", decision=row.decision,
                                   risk_tier=row.risk_tier,
                                   payload={"decision_id": row.id, "code": upstream_error.code},
                                   summary=f"{row.tool_name} failed upstream: {upstream_error.code}", **common)
        except Exception:  # noqa: BLE001
            record_audit_write_failure()
        record_fail_closed(upstream_error.code)
        raise ApiError(502, upstream_error.code, "The upstream tool call failed; no result returned.",
                       {"decision_id": str(row.id)})

    assert raw is not None
    redacted_content, secret_findings = secrets.scan_and_redact(raw["content"], "output")
    inj = injection.scan(redacted_content, "output")
    output_findings = [f.to_dict() for f in secret_findings + inj]
    for f in secret_findings:
        if f.detector:
            record_redaction(f.detector)
    result = {"content": redacted_content, "is_error": raw["is_error"], "redacted": bool(secret_findings),
              "findings": output_findings}
    try:
        async with ctx.db.tenant_tx(ctx.tenant_id) as s:
            await append_audit(
                s, event_type="tool_call.executed", decision=row.decision, risk_tier=row.risk_tier,
                policy_ids=list(row.policy_ids or []), finding_codes=[f["code"] for f in output_findings],
                payload={"decision_id": row.id, "approval_id": out.approval_id, "is_error": raw["is_error"],
                         "redacted": bool(secret_findings), "output_findings": output_findings,
                         "output_preview": redacted_content},
                summary=f"{row.tool_name} executed" + (" (injection suspected in output)" if inj else ""), **common)
    except Exception:  # noqa: BLE001
        record_audit_write_failure()
        raise ApiError(503, "AUDIT_UNAVAILABLE", "Result could not be audited; output withheld.",
                       {"decision_id": str(row.id)}) from None
    return result
