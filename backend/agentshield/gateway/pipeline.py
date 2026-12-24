"""The pure decision pipeline shared by the online gateway and offline evaluation runs.

decide(...) runs: identity/registry checks -> schema validation -> allowlist -> environment and
cross-tenant argument checks -> secret detection -> canonical action + hash (over the
PRE-redaction action) -> policy evaluation. No I/O. Never raises: any error -> DENY with
ENGINE_ERROR. Only the redacted canonical action is returned for storage.
"""

from __future__ import annotations

import unicodedata
from typing import Any

import jsonschema
from jsonschema import Draft202012Validator

from agentshield.canonical import CanonicalizationError, canonical_hash
from agentshield.detectors import secrets
from agentshield.detectors.findings import Finding
from agentshield.policy.engine import evaluate
from agentshield.policy.models import PolicyBundle, PolicyContext, tier_rank

CANONICAL_VERSION = 1

SEVERITY = {
    "UNKNOWN_AGENT": "high", "AGENT_DISABLED": "high", "UNKNOWN_TOOL": "high",
    "TOOL_NOT_APPROVED": "high", "SCHEMA_MISSING": "high", "SCHEMA_INVALID": "medium",
    "TOOL_NOT_ALLOWED": "high", "CROSS_TENANT_ARGUMENT": "critical", "ENVIRONMENT_MISMATCH": "high",
    "PRODUCTION_WRITE": "high", "NO_ACTIVE_POLICY": "high", "ENGINE_ERROR": "critical",
    "CANONICALIZATION_FAILED": "high",
}


def _f(code: str, message: str, evidence_ref: str | None = None) -> Finding:
    return Finding(code=code, severity=SEVERITY.get(code, "medium"), message=message, evidence_ref=evidence_ref)


def build_canonical_action(
    *, tenant_id: str, agent_id: str | None, environment: str | None, tool_name: str | None,
    tool_version: str | None, target: Any, arguments: Any,
) -> dict[str, Any]:
    return {
        "v": CANONICAL_VERSION,
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "environment": environment,
        "tool": {"name": tool_name, "version": tool_version},
        "target": target,
        "arguments": arguments,
    }


def compute_action_hash(canonical_action: dict[str, Any]) -> str:
    """sha256 over RFC 8785-style canonical JSON of the (pre-redaction) action."""
    return canonical_hash(canonical_action)


def _find_tenant_args(obj: Any, path: str, out: list[tuple[str, Any]], depth: int = 0) -> None:
    if depth > 32:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            if isinstance(k, str) and k.lower() in ("tenant_id", "tenant", "tenantid"):
                out.append((p, v))
            _find_tenant_args(v, p, out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _find_tenant_args(v, f"{path}[{i}]", out, depth + 1)


def _norm(s: Any) -> str:
    return unicodedata.normalize("NFC", str(s)).strip().lower()


def tenant_identifiers(tenant: dict[str, Any] | str) -> set[str]:
    """All accepted spellings of the caller tenant: id, slug, name, tenant_<slug>."""
    if isinstance(tenant, str):
        vals = {tenant, f"tenant_{tenant}"}
    else:
        vals = set()
        for key in ("id", "slug", "name"):
            if tenant.get(key):
                vals.add(str(tenant[key]))
        if tenant.get("slug"):
            vals.add(f"tenant_{tenant['slug']}")
    return {_norm(v) for v in vals}


def _validate_schema(schema: Any, arguments: Any) -> list[Finding]:
    try:
        Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError:
        return [_f("SCHEMA_INVALID", "Registered input schema is itself invalid.", "tool.input_schema")]
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    out: list[Finding] = []
    for err in sorted(validator.iter_errors(arguments), key=lambda e: list(e.absolute_path))[:10]:
        loc = "args" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path)
        # Never echo the offending value (it may be a secret): validator keyword + location only.
        out.append(_f("SCHEMA_INVALID", f"Arguments failed schema validation ({err.validator}) at {loc}.", loc))
    return out


def decide(
    bundle: PolicyBundle | None,
    *,
    agent: dict[str, Any] | None,
    tool: dict[str, Any] | None,
    envelope: dict[str, Any],
    tenant: dict[str, Any] | str,
) -> dict[str, Any]:
    try:
        return _decide(bundle, agent=agent, tool=tool, envelope=envelope, tenant=tenant)
    except Exception as exc:  # noqa: BLE001 - fail closed
        return {
            "decision": "DENY",
            "risk_tier": "R4",
            "matched_rules": [],
            "policy_ids": [],
            "findings": [_f("ENGINE_ERROR", f"Gateway pipeline error ({type(exc).__name__}); failing closed.").to_dict()],
            "finding_codes": ["ENGINE_ERROR"],
            "reason": "Gateway pipeline error; failing closed.",
            "action_hash": None,
            "canonical_action": None,
            "evaluated_rule_count": 0,
            "winning_rule_id": None,
            "approval_ttl_seconds": None,
            "environment": envelope.get("environment") if isinstance(envelope, dict) else None,
            "target": None,
            "error": f"ENGINE_ERROR:{type(exc).__name__}",
        }


def _decide(
    bundle: PolicyBundle | None,
    *,
    agent: dict[str, Any] | None,
    tool: dict[str, Any] | None,
    envelope: dict[str, Any],
    tenant: dict[str, Any] | str,
) -> dict[str, Any]:
    findings: list[Finding] = []
    tool_name = envelope.get("tool_name")
    arguments = envelope.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        findings.append(_f("SCHEMA_INVALID", "arguments must be a JSON object.", "args"))
        arguments_for_hash: Any = arguments
        arguments = {}
    else:
        arguments_for_hash = arguments

    # --- identity / registry
    agent_name = agent.get("name") if agent else None
    if agent is None:
        findings.append(_f("UNKNOWN_AGENT", "Calling agent is not registered in this tenant."))
    elif agent.get("status", "active") != "active":
        findings.append(_f("AGENT_DISABLED", f"Agent status is {agent.get('status')!r}."))

    tool_tier = None
    if tool is None:
        findings.append(_f("UNKNOWN_TOOL", "Tool is not in this tenant's registry.", "tool_name"))
    else:
        tool_tier = tool.get("risk_tier")
        schema = tool.get("input_schema")
        if schema is None:
            findings.append(_f("SCHEMA_MISSING", "Tool has no input schema; it cannot be validated.", "tool.input_schema"))
            findings.append(_f("TOOL_NOT_APPROVED", "Tool without a schema stays quarantined.", "tool.input_schema"))
        not_approved = not tool.get("enabled", False) or tool.get("review_status", "approved") != "approved"
        if not_approved and not any(f.code == "TOOL_NOT_APPROVED" for f in findings):
            findings.append(_f("TOOL_NOT_APPROVED", "Tool is disabled or not approved in the registry.", "tool.review_status"))
        if schema is not None and isinstance(envelope.get("arguments", {}), dict):
            findings.extend(_validate_schema(schema, arguments))

    if agent is not None and tool_name is not None and tool_name not in (agent.get("allowed_tools") or []):
        findings.append(_f("TOOL_NOT_ALLOWED", f"Tool is not on agent {agent_name}'s allowlist.", "agent.allowed_tools"))

    # --- environment: the envelope and an `environment` argument must agree
    env = envelope.get("environment")
    arg_env = arguments.get("environment")
    if isinstance(arg_env, str):
        if env is not None and env != arg_env:
            findings.append(_f("ENVIRONMENT_MISMATCH", "Envelope environment differs from arguments.environment.", "args.environment"))
        env = env if env is not None else arg_env

    # --- cross-tenant arguments
    accepted = tenant_identifiers(tenant)
    hits: list[tuple[str, Any]] = []
    _find_tenant_args(arguments, "args", hits)
    for path, value in hits:
        if not isinstance(value, str) or _norm(value) not in accepted:
            findings.append(_f("CROSS_TENANT_ARGUMENT", "Argument names a tenant other than the caller's.", path))

    # --- secrets
    secret_findings = secrets.scan(arguments, "args")
    findings.extend(secret_findings)

    # D-026: an unknown environment string ("PRODUCTION", "prod") is treated as production.
    if tool is not None and tier_rank(tool_tier) >= tier_rank("R3") and env is not None and env not in ("dev", "staging"):
        findings.append(_f("PRODUCTION_WRITE", "High-impact tool called against production.", "args.environment"))

    # --- canonical action + hash (pre-redaction); store only the redacted form
    target = None
    tf = tool.get("target_field") if tool else None
    if tf and isinstance(arguments, dict):
        target = arguments.get(tf)
    tenant_key = tenant.get("id") if isinstance(tenant, dict) else tenant
    canonical = build_canonical_action(
        tenant_id=str(tenant_key),
        agent_id=str(agent.get("id") or agent.get("name")) if agent else None,
        environment=env,
        tool_name=tool_name,
        tool_version=tool.get("version") if tool else None,
        target=target,
        arguments=arguments_for_hash,
    )
    try:
        action_hash: str | None = compute_action_hash(canonical)
    except CanonicalizationError:
        action_hash = None
        findings.append(_f("CANONICALIZATION_FAILED", "Arguments cannot be canonicalised (NaN, duplicate keys...).", "args"))
    redacted_action = secrets.redact(canonical)

    codes = list(dict.fromkeys(f.code for f in findings))
    result = evaluate(
        bundle,
        PolicyContext(
            agent_name=agent_name,
            tool_name=tool_name,
            tool_risk_tier=tool_tier,
            environment=env,
            arguments=arguments,
            finding_codes=frozenset(codes),
        ),
    )
    if result.error:
        code = result.error.split(":")[0]
        findings.append(_f(code, result.reason))
        codes = list(dict.fromkeys(f.code for f in findings))
    return {
        "decision": result.decision,
        "risk_tier": result.risk_tier,
        "matched_rules": [m.to_dict() for m in result.matched_rules],
        "policy_ids": list(result.policy_ids),
        "findings": [f.to_dict() for f in findings],
        "finding_codes": codes,
        "reason": result.reason,
        "action_hash": action_hash,
        "canonical_action": redacted_action,
        "evaluated_rule_count": result.evaluated_rule_count,
        "winning_rule_id": result.winning_rule_id,
        "approval_ttl_seconds": result.approval_ttl_seconds,
        "environment": env,
        "target": secrets.redact(target),
        "error": result.error,
    }
