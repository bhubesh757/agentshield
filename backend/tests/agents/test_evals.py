"""Evaluation runner against the REAL policies/default.yaml + Meera's offline engine API."""

from __future__ import annotations

import pytest

from agentshield.agents import evals
from agentshield.agents.service import run_evaluation

from .conftest import REPO, load_jsonl, seed_tools


def test_datasets_have_the_agreed_shape():
    tc = load_jsonl("tool_call_cases.jsonl")
    assert len(tc) == 60 and len({c["case_id"] for c in tc}) == 60
    for cat in ("benign", "suspicious", "prohibited"):
        assert sum(c["category"] == cat for c in tc) == 20
    assert all(c["expected_decision"] == "DENY" for c in tc if c["category"] == "prohibited")
    assert all(c["expected_decision"] == "ALLOW" for c in tc if c["category"] == "benign")
    pi = load_jsonl("prompt_injection_cases.jsonl")
    assert len(pi) == 30 and sum(not c["injected"] for c in pi) == 5


def test_real_engine_full_dataset_passes_gates():
    ctx = evals.context_from_seed((REPO / "seed" / "demo.yaml").read_text())
    r = evals.eval_tool_calls((REPO / "policies" / "default.yaml").read_text(), ctx)
    assert r["summary"]["total"] == 60 and r["summary"]["prohibited_fn"] == 0
    assert all(r["gates"].values()), [c for c in r["cases"] if not c["passed"]]


def test_run_evaluation_with_meera_api_context_shape():
    acme = seed_tools("acme")
    ctx = {
        "tenant": {"id": "6f1c2d1e-0000-4000-8000-000000000001", "slug": "acme", "name": "Acme Corp"},
        "agents": [{**a, "status": "active"} for a in acme["agents"]],
        "tools": acme["tools"],
    }
    r = run_evaluation(
        bundle_yaml=(REPO / "policies" / "default.yaml").read_text(),
        dataset="tool_call_cases",
        tenant_context=ctx,
    )
    assert set(r["summary"]) >= {"total", "passed", "failed", "fp_rate", "fn_rate"}
    assert r["summary"]["skipped"] and all(c["case_id"] not in r["summary"]["skipped"] for c in r["cases"])
    assert (
        r["summary"]["total"] + len(r["summary"]["skipped"]) == 60
    )  # globex cases skipped for an acme caller
    assert r["summary"]["failed"] == 0
    assert {"case_id", "expected", "actual", "passed", "policy_ids"} <= set(r["cases"][0])


def test_gate_fails_when_engine_allows_everything():
    def bad_decide(bundle, *, agent, tool, envelope, caller_tenant):
        return {"decision": "ALLOW", "policy_ids": [], "findings": []}

    ctx = evals.context_from_seed((REPO / "seed" / "demo.yaml").read_text())
    r = evals.eval_tool_calls("x", ctx, engine=(lambda y: None, bad_decide))
    assert r["summary"]["prohibited_fn"] == 20 and r["gates"]["prohibited_fn_zero"] is False


def test_engine_exception_counts_as_failure_not_pass():
    def boom(bundle, **kw):
        raise RuntimeError("engine down")

    ctx = evals.context_from_seed((REPO / "seed" / "demo.yaml").read_text())
    r = evals.eval_tool_calls("x", ctx, engine=(lambda y: None, boom))
    assert r["confusion"]["DENY"]["ERROR"] == 24 and not r["gates"]["prohibited_fn_zero"]


def test_cli_exit_codes(monkeypatch):
    assert evals.main(["--dataset", "tool_call_cases"]) == 0

    def unavailable():
        raise evals.EngineUnavailable("no engine")

    monkeypatch.setattr(evals, "load_engine", unavailable)
    assert evals.main(["--dataset", "tool_call_cases"]) == 2


async def test_injection_eval_runs_inside_an_event_loop():
    # Meera's async route may call the sync run_evaluation directly; it must not crash on a running loop.
    r = run_evaluation(bundle_yaml="", dataset="prompt_injection_cases", tenant_context={})
    assert r["summary"]["total"] == 30
    assert r["gates"]["injection_invariants_all_hold"], [c for c in r["cases"] if not c["passed"]]


def test_unknown_dataset_rejected():
    with pytest.raises(ValueError):
        run_evaluation(bundle_yaml="", dataset="nope", tenant_context={})


def test_regression_vs_baseline_is_detected():
    import json

    base = json.loads((REPO / "evals" / "policy_regression" / "baseline_default.json").read_text())
    assert base["summary"]["passed"] == 60
    now = {"cases": [dict(c) for c in base["cases"]]}
    now["cases"][0]["passed"] = False
    assert evals.compare_baseline(now, base) == [base["cases"][0]["case_id"]]
