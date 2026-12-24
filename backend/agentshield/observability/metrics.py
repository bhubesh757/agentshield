"""Prometheus metrics for the AgentShield gateway.

Names are the ones agreed in P0-003. Label values are bounded: every label goes
through an allow-list or a pattern + cardinality cap, and anything else is
recorded as "other". Never put action_hash, user ids or argument values in a label.

All record_* helpers swallow their own errors: a metrics bug must never change a
gateway decision or fail a request.
"""

from __future__ import annotations

import contextlib
import re
import threading

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Histogram,
    gc_collector,
    generate_latest,
    platform_collector,
    process_collector,
)

OTHER = "other"

REGISTRY = CollectorRegistry(auto_describe=True)
process_collector.ProcessCollector(registry=REGISTRY)
platform_collector.PlatformCollector(registry=REGISTRY)
gc_collector.GCCollector(registry=REGISTRY)

_LATENCY_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.5, 1.0)
_UPSTREAM_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

DECISIONS_TOTAL = Counter(
    "agentshield_decisions_total",
    "Gateway policy decisions.",
    ["decision", "tool", "rule_id", "tenant"],
    registry=REGISTRY,
)
DECISION_LATENCY = Histogram(
    "agentshield_decision_latency_seconds",
    "Time to reach a policy decision, excluding upstream tool time and approval wait.",
    buckets=_LATENCY_BUCKETS,
    registry=REGISTRY,
)
FAIL_CLOSED_TOTAL = Counter(
    "agentshield_fail_closed_total",
    "Requests denied because a dependency or check failed (fail closed).",
    ["reason"],
    registry=REGISTRY,
)
APPROVALS_TOTAL = Counter(
    "agentshield_approvals_total",
    "Approval lifecycle transitions.",
    ["state"],
    registry=REGISTRY,
)
AUDIT_WRITE_FAILURES_TOTAL = Counter(
    "agentshield_audit_write_failures_total",
    "Audit inserts that failed. SLO target is 0; any increase pages.",
    registry=REGISTRY,
)
REDACTIONS_TOTAL = Counter(
    "agentshield_redactions_total",
    "Secret redactions applied, by detector.",
    ["detector"],
    registry=REGISTRY,
)
UPSTREAM_TOOL_LATENCY = Histogram(
    "agentshield_upstream_tool_latency_seconds",
    "Latency of the forwarded MCP tools/call.",
    ["tool"],
    buckets=_UPSTREAM_BUCKETS,
    registry=REGISTRY,
)
LLM_FALLBACK_TOTAL = Counter(
    "agentshield_llm_fallback_total",
    "Times the advisory LLM was unavailable/invalid and the deterministic template was used.",
    registry=REGISTRY,
)


class _BoundedLabel:
    """Maps raw values to a bounded label set: pattern check + max distinct values."""

    def __init__(self, pattern: str, max_values: int, allowed: frozenset[str] | None = None) -> None:
        self._re = re.compile(pattern)
        self._max = max_values
        self._allowed = allowed
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def __call__(self, value: object) -> str:
        if value is None:
            return "none"
        s = str(value)
        if self._allowed is not None:
            return s if s in self._allowed else OTHER
        if not self._re.fullmatch(s):
            return OTHER
        with self._lock:
            if s in self._seen:
                return s
            if len(self._seen) >= self._max:
                return OTHER
            self._seen.add(s)
            return s

    def _reset(self) -> None:  # tests only
        with self._lock:
            self._seen.clear()


_decision_label = _BoundedLabel("", 0, frozenset({"ALLOW", "DENY", "REQUIRE_APPROVAL"}))
_tool_label = _BoundedLabel(r"[a-z0-9][a-z0-9_.\-]{0,63}", 200)
_rule_label = _BoundedLabel(r"[A-Za-z0-9][A-Za-z0-9_.:\-]{0,63}", 200)
_tenant_label = _BoundedLabel(r"[A-Za-z0-9][A-Za-z0-9_\-]{0,63}", 100)
_reason_label = _BoundedLabel(r"[A-Z][A-Z0-9_]{0,47}", 50)
_state_label = _BoundedLabel(
    "", 0, frozenset({"created", "approved", "rejected", "expired", "consumed", "replay_blocked"})
)
_detector_label = _BoundedLabel(r"[a-z0-9][a-z0-9_\-]{0,47}", 50)

BOUNDED_LABELS = (
    _decision_label,
    _tool_label,
    _rule_label,
    _tenant_label,
    _reason_label,
    _state_label,
    _detector_label,
)


def record_decision(
    decision: str,
    tool: str | None,
    rule_id: str | None,
    tenant: str | None,
    latency_s: float | None = None,
) -> None:
    """One gateway decision. rule_id=None means default deny / no rule."""
    with contextlib.suppress(Exception):  # observability must never break a request
        DECISIONS_TOTAL.labels(
            decision=_decision_label(decision),
            tool=_tool_label(tool),
            rule_id=_rule_label(rule_id),
            tenant=_tenant_label(tenant),
        ).inc()
        if latency_s is not None and latency_s >= 0:
            DECISION_LATENCY.observe(latency_s)


def record_fail_closed(reason: str) -> None:
    """reason is a finding/error code, e.g. ENGINE_ERROR, DB_UNAVAILABLE, UNKNOWN_TOOL."""
    with contextlib.suppress(Exception):  # observability must never break a request
        FAIL_CLOSED_TOTAL.labels(reason=_reason_label(reason)).inc()


def record_approval(state: str) -> None:
    """state in created|approved|rejected|expired|consumed|replay_blocked."""
    with contextlib.suppress(Exception):  # observability must never break a request
        APPROVALS_TOTAL.labels(state=_state_label(state)).inc()


def record_audit_write_failure() -> None:
    with contextlib.suppress(Exception):  # observability must never break a request
        AUDIT_WRITE_FAILURES_TOTAL.inc()


def record_redaction(detector: str) -> None:
    with contextlib.suppress(Exception):  # observability must never break a request
        REDACTIONS_TOTAL.labels(detector=_detector_label(detector)).inc()


def record_upstream_latency(tool: str, s: float) -> None:
    with contextlib.suppress(Exception):  # observability must never break a request
        if s >= 0:
            UPSTREAM_TOOL_LATENCY.labels(tool=_tool_label(tool)).observe(s)


def record_llm_fallback() -> None:
    with contextlib.suppress(Exception):  # observability must never break a request
        LLM_FALLBACK_TOTAL.inc()


def render_latest() -> bytes:
    """Prometheus text exposition of this registry."""
    return generate_latest(REGISTRY)
