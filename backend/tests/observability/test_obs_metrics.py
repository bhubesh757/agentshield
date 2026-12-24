from agentshield.observability import metrics as m


def _value(name: str, labels: dict[str, str] | None = None) -> float:
    v = m.REGISTRY.get_sample_value(name, labels or {})
    return 0.0 if v is None else v


def test_metric_names_exist_in_exposition():
    text = m.render_latest().decode()
    for name in (
        "agentshield_decisions_total",
        "agentshield_decision_latency_seconds",
        "agentshield_fail_closed_total",
        "agentshield_approvals_total",
        "agentshield_audit_write_failures_total",
        "agentshield_redactions_total",
        "agentshield_upstream_tool_latency_seconds",
        "agentshield_llm_fallback_total",
    ):
        assert f"# HELP {name}" in text, name


def test_record_decision_counts_and_latency():
    labels = {
        "decision": "ALLOW",
        "tool": "project.read_status",
        "rule_id": "POL-001",
        "tenant": "tenant_acme",
    }
    before = _value("agentshield_decisions_total", labels)
    count_before = _value("agentshield_decision_latency_seconds_count")
    m.record_decision("ALLOW", "project.read_status", "POL-001", "tenant_acme", 0.003)
    assert _value("agentshield_decisions_total", labels) == before + 1
    assert _value("agentshield_decision_latency_seconds_count") == count_before + 1


def test_unknown_decision_and_bad_tool_are_bucketed_as_other():
    m.record_decision("MAYBE", "Robert'); DROP TABLE", None, "tenant_acme")
    v = _value(
        "agentshield_decisions_total",
        {"decision": "other", "tool": "other", "rule_id": "none", "tenant": "tenant_acme"},
    )
    assert v >= 1


def test_label_cardinality_is_capped():
    lbl = m._BoundedLabel(r"[a-z0-9_]{1,10}", 3)
    out = [lbl(f"t{i}") for i in range(10)]
    assert out[:3] == ["t0", "t1", "t2"]
    assert set(out[3:]) == {m.OTHER}
    assert lbl("t1") == "t1"  # already-seen values still pass


def test_action_hash_never_becomes_a_label():
    m.record_decision("DENY", "sha256:" + "a" * 64, "POL-003", "tenant_acme")
    assert "sha256:" not in m.render_latest().decode()


def test_other_helpers():
    m.record_fail_closed("DB_UNAVAILABLE")
    m.record_fail_closed("not a code!")
    m.record_approval("replay_blocked")
    m.record_approval("hacked")
    m.record_redaction("aws_access_key")
    m.record_upstream_latency("deployment.apply", 0.12)
    before_audit = _value("agentshield_audit_write_failures_total")
    before_llm = _value("agentshield_llm_fallback_total")
    m.record_audit_write_failure()
    m.record_llm_fallback()
    assert _value("agentshield_fail_closed_total", {"reason": "DB_UNAVAILABLE"}) >= 1
    assert _value("agentshield_fail_closed_total", {"reason": "other"}) >= 1
    assert _value("agentshield_approvals_total", {"state": "replay_blocked"}) >= 1
    assert _value("agentshield_approvals_total", {"state": "other"}) >= 1
    assert _value("agentshield_redactions_total", {"detector": "aws_access_key"}) >= 1
    assert _value("agentshield_upstream_tool_latency_seconds_count", {"tool": "deployment.apply"}) >= 1
    assert _value("agentshield_audit_write_failures_total") == before_audit + 1
    assert _value("agentshield_llm_fallback_total") == before_llm + 1


def test_helpers_never_raise_on_garbage():
    m.record_decision(None, None, None, None, latency_s=-1)  # type: ignore[arg-type]
    m.record_upstream_latency(None, -5)  # type: ignore[arg-type]
    m.record_fail_closed(None)  # type: ignore[arg-type]
