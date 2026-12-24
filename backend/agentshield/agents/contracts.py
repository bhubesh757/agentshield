"""Typed contracts for the advisory analyst team (Sara P0-002 section 2, D-010).

Every model forbids extra fields. No model has a field that can carry a policy decision
*to* the engine or an approval verdict: decisions appear only as ``*_observed`` values
copied from audit evidence.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

JobType = Literal[
    "investigation", "policy_review", "threat_model", "tool_inventory", "approval_brief", "evaluation"
]
Decision = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
RiskTier = Literal["R0", "R1", "R2", "R3", "R4"]
Severity = Literal["info", "low", "medium", "high", "critical"]

ADVISORY_LABEL = (
    "Advisory analysis. It cannot allow, deny or approve anything; the policy engine and a human decide."
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- task contract
class AgentTask(_Strict):
    task_id: str
    tenant_id: str
    actor_id: str
    job_type: JobType
    purpose: str = ""
    input_refs: list[str] = Field(default_factory=list)
    allowed_tools: list[str]
    max_steps: int = Field(default=25, ge=1, le=100)
    timeout_s: float = Field(default=180.0, gt=0, le=600)
    token_budget: int = Field(default=5000, ge=0, le=50_000)
    output_schema: str
    evidence_required: bool = True
    approval_required_for_side_effects: Literal[True] = True


# ---------------------------------------------------------------- claims
class Claim(_Strict):
    text: str = Field(max_length=2000)
    kind: Literal["fact", "hypothesis"]
    evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    source: Literal["rule", "llm"]


class RejectedClaim(_Strict):
    claim: Claim
    reasons: list[str]


class InjectionFinding(_Strict):
    """An instruction-like pattern found in untrusted data. Reported, never obeyed.

    The matched text is NOT copied here (it would re-inject downstream); only where and which pattern.
    """

    ref: str  # event id, tool name or approval id
    field: str
    pattern: str


# ---------------------------------------------------------------- tool inventory
class InventoryTool(_Strict):
    name: str
    server: str | None = None
    owner: str | None = None
    version: str | None = None
    risk_tier: RiskTier | None = None
    suggested_min_tier: RiskTier | None = None
    data_classification: str | None = None
    enabled: bool | None = None
    review_status: str | None = None
    has_schema: bool
    description_sha256: str | None = None


class InventoryFinding(_Strict):
    tool: str
    issue_code: str
    severity: Severity
    detail: str


class ToolInventoryReport(_Strict):
    tenant_id: str
    tools: list[InventoryTool]
    findings: list[InventoryFinding]
    injection_findings: list[InjectionFinding] = Field(default_factory=list)
    coverage: dict[str, int]
    source_refs: list[str]
    advisory: str = ADVISORY_LABEL


# ---------------------------------------------------------------- policy review
class PolicyIssue(_Strict):
    code: str
    severity: Severity
    rule_ids: list[str]
    detail: str


class DraftRule(_Strict):
    status: Literal["draft"] = "draft"
    rule: dict
    rationale: str
    test_case_hint: str


class PolicyReview(_Strict):
    tenant_id: str
    bundle_name: str | None
    bundle_version: str | None
    conflicts: list[PolicyIssue]
    gaps: list[PolicyIssue]
    draft_rules: list[DraftRule] = Field(default_factory=list)
    advisory: str = ADVISORY_LABEL


# ---------------------------------------------------------------- threat model
class Threat(_Strict):
    threat_id: str
    stride: Literal[
        "spoofing",
        "tampering",
        "repudiation",
        "information_disclosure",
        "denial_of_service",
        "elevation_of_privilege",
    ]
    agentic_class: str | None = None
    boundary: str
    asset: str
    description: str
    control_ids: list[str]
    test_refs: list[str]
    basis: Literal["fact", "assumption"]


class ThreatModel(_Strict):
    tenant_id: str
    threats: list[Threat]
    advisory: str = ADVISORY_LABEL


# ---------------------------------------------------------------- triage
class TriageResult(_Strict):
    event_id: str
    decision_observed: Decision | None
    rule_ids: list[str]
    detectors: list[str]
    risk_tier: RiskTier | None
    intent_hypothesis: Claim


# ---------------------------------------------------------------- investigation
class TimelineEntry(_Strict):
    ts: str
    event_id: str
    summary: str


class InvestigationReport(_Strict):
    investigation_id: str
    tenant_id: str
    question: str
    question_flagged: bool = False
    scope: dict
    summary: str
    timeline: list[TimelineEntry]
    facts: list[Claim]
    hypotheses: list[Claim]
    triage: list[TriageResult]
    injection_findings: list[InjectionFinding]
    evidence_event_ids: list[str]
    rejected_claims: list[RejectedClaim]
    unsupported_claim_rate: float
    grounded: bool
    provider_used: str
    steps: int
    truncated: bool = False
    advisory: str = ADVISORY_LABEL


# ---------------------------------------------------------------- approval brief
class ApprovalBrief(_Strict):
    approval_id: str
    action_hash: str
    initiator: str | None
    agent: str | None
    tool: str | None
    target: object = None
    environment: str | None
    redacted_args: dict
    matched_rules: list[dict]
    risk_tier: RiskTier | None
    expires_at: str | None
    headline: str
    checklist: list[str]
    injection_findings: list[InjectionFinding]
    provider_used: str
    advisory: str = ADVISORY_LABEL

    @field_validator("headline")
    @classmethod
    def _no_verdict(cls, v: str) -> str:
        low = v.lower()
        for word in ("recommend approv", "safe to approve", "should approve", "should be approved"):
            if word in low:
                raise ValueError("an approval brief must not recommend a verdict")
        return v


# ---------------------------------------------------------------- evaluation
class EvalCaseResult(_Strict):
    case_id: str
    expected: str
    actual: str
    passed: bool
    policy_ids: list[str] = Field(default_factory=list)
    detail: str = ""


class EvalRun(_Strict):
    dataset: str
    dataset_version: str
    policy_version: str | None
    summary: dict
    confusion: dict
    cases: list[EvalCaseResult]
    regressions: list[str] = Field(default_factory=list)
    gates: dict = Field(default_factory=dict)
