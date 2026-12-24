"""Pydantic request/response models per docs/api-contract.md (frozen v1)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskTier = Literal["R0", "R1", "R2", "R3", "R4"]
DecisionT = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
EnvironmentT = Literal["dev", "staging", "production"]  # D-026: case-sensitive, anything else -> 422
TOOL_NAME_PATTERN = r"^[A-Za-z0-9_.-]{1,200}$"  # D-029


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(_In):
    email: str = Field(max_length=320)
    password: str = Field(max_length=512)


class StepUpIn(_In):
    password: str = Field(max_length=512)


class AgentTokenIn(_In):
    agent_id: str


class ToolCallIn(BaseModel):
    # tenant_id / agent_id are accepted only to detect mismatches (identity comes from the token).
    model_config = ConfigDict(extra="forbid")
    tool_name: str = Field(min_length=1, max_length=200, pattern=TOOL_NAME_PATTERN)
    arguments: Any = Field(default_factory=dict)
    environment: EnvironmentT | None = None
    session_id: str | None = Field(default=None, max_length=200)
    task_id: str | None = Field(default=None, max_length=200)
    user_id: str | None = Field(default=None, max_length=320)
    tenant_id: str | None = None
    agent_id: str | None = None


class ExecuteIn(ToolCallIn):
    approval_id: str | None = None


class MatchedRuleOut(BaseModel):
    id: str
    effect: str
    why: str


class FindingOut(BaseModel):
    code: str
    severity: str
    message: str
    evidence_ref: str | None = None
    detector: str | None = None


class DecisionOut(BaseModel):
    decision_id: str
    decision: DecisionT
    risk_tier: str
    matched_rules: list[MatchedRuleOut]
    policy_ids: list[str]
    findings: list[FindingOut]
    reason: str
    action_hash: str | None
    policy_version: str | None
    policy_bundle_id: str | None
    approval_id: str | None
    correlation_id: str | None
    evaluated_rule_count: int
    latency_ms: float | None
    agent_id: str | None = None
    agent_name: str | None = None
    tool_name: str | None = None
    environment: str | None = None
    kind: str | None = None
    created_at: str | None = None


class ToolResultOut(BaseModel):
    content: Any
    is_error: bool
    redacted: bool
    findings: list[FindingOut] = []


class ExecuteOut(BaseModel):
    decision: DecisionOut
    result: ToolResultOut | None
    approval_id: str | None


class ApprovalDecisionIn(_In):
    decision: Literal["approve", "reject"]
    action_hash: str = Field(max_length=100)
    note: str | None = Field(default=None, max_length=2000)


class AgentIn(_In):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,99}$")
    owner: str | None = Field(default=None, max_length=200)
    trust_level: str = Field(default="standard", max_length=40)
    allowed_tools: list[str] = Field(default_factory=list, max_length=200)
    status: Literal["active", "disabled", "quarantined"] = "active"


class AgentPatch(_In):
    status: Literal["active", "disabled", "quarantined"] | None = None
    allowed_tools: list[str] | None = Field(default=None, max_length=200)
    trust_level: str | None = Field(default=None, max_length=40)


class ToolIn(_In):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,200}$")
    server_id: str | None = None
    description: str | None = Field(default=None, max_length=2000)
    input_schema: dict[str, Any] | None = None
    risk_tier: RiskTier
    data_classification: str = Field(default="internal", max_length=40)
    owner: str | None = Field(default=None, max_length=200)
    version: str = Field(default="1.0.0", max_length=40)
    target_field: str | None = Field(default=None, max_length=200)


class ToolPatch(_In):
    enabled: bool | None = None
    risk_tier: RiskTier | None = None
    review_status: Literal["approved", "pending_review", "needs_review", "rejected"] | None = None


class McpServerIn(_In):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    url: str = Field(max_length=500, pattern=r"^https?://")
    transport: Literal["http"] = "http"
    # D-024 (additive): operator upstream ref; omitted -> the upstream whose url_prefix covers url.
    upstream_ref: str | None = Field(default=None, max_length=100)


class PolicyDraftIn(_In):
    yaml_source: str = Field(max_length=256 * 1024)


class DryRunCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_name: str | None = None
    agent_id: str | None = None
    tool_name: str = Field(min_length=1, max_length=200, pattern=TOOL_NAME_PATTERN)
    arguments: Any = Field(default_factory=dict)
    environment: EnvironmentT | None = None


class DryRunIn(_In):
    calls: list[DryRunCall] = Field(max_length=500)


class InvestigationIn(_In):
    question: str = Field(min_length=1, max_length=2000)
    scope: dict[str, Any] = Field(default_factory=dict)


class ReviewIn(_In):
    review_status: Literal["accepted", "rejected"]
    note: str | None = Field(default=None, max_length=2000)


class EvaluationIn(_In):
    policy_bundle_id: str
    dataset: Literal["tool_call_cases", "prompt_injection_cases"]
