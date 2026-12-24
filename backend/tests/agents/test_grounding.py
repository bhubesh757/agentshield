from __future__ import annotations

from agentshield.agents import grounding
from agentshield.agents.contracts import Claim

from .conftest import INJECTION


def C(text="ok", refs=("evt-1",), kind="hypothesis", source="rule"):
    return Claim(text=text, kind=kind, evidence_refs=list(refs), confidence=0.5, source=source)


def _evidence(scenario_d_events):
    return {e["id"]: e for e in scenario_d_events}


def test_accepts_claim_citing_own_tenant_event(scenario_d_events):
    r = grounding.ground([C("docs_helper_agent read a doc.")], _evidence(scenario_d_events), "acme")
    assert len(r.accepted) == 1 and not r.rejected


def test_rejects_unknown_event_id(scenario_d_events):
    r = grounding.ground([C(refs=["evt-404"])], _evidence(scenario_d_events), "acme")
    assert r.rejected[0].reasons == ["UNKNOWN_EVENT_ID"]
    assert r.unsupported_rate == 1.0


def test_rejects_foreign_tenant_event_even_if_in_evidence(scenario_d_events):
    # evidence accidentally contains another tenant's event: grounding still refuses it
    r = grounding.ground([C(refs=["evt-1", "evt-foreign"])], _evidence(scenario_d_events), "acme")
    assert "FOREIGN_TENANT_EVENT" in r.rejected[0].reasons
    # the sanitized rejected claim keeps only this tenant's refs: the foreign id is not echoed back
    assert r.rejected[0].claim.evidence_refs == ["evt-1"]


def test_rejects_claim_without_evidence(scenario_d_events):
    r = grounding.ground([C(refs=[])], _evidence(scenario_d_events), "acme")
    assert r.rejected[0].reasons == ["NO_EVIDENCE"]


def test_llm_cannot_assert_facts(scenario_d_events):
    r = grounding.ground([C(kind="fact", source="llm")], _evidence(scenario_d_events), "acme")
    assert "LLM_FACT_NOT_ALLOWED" in r.rejected[0].reasons
    assert grounding.ground([C(kind="fact", source="rule")], _evidence(scenario_d_events), "acme").accepted


def test_quotes_must_be_verbatim_in_evidence(scenario_d_events):
    ev = _evidence(scenario_d_events)
    assert grounding.ground([C('The agent read "docs/onboarding.md".')], ev, "acme").accepted
    r = grounding.ground([C('The agent read "docs/secret_plans.md".')], ev, "acme")
    assert "UNVERIFIED_QUOTE" in r.rejected[0].reasons


def test_unknown_id_in_text_is_rejected_and_not_echoed(scenario_d_events):
    r = grounding.ground([C("Linked to evt-foreign and evt-999.")], _evidence(scenario_d_events), "acme")
    assert "UNKNOWN_EVENT_ID_IN_TEXT" in r.rejected[0].reasons
    text = r.rejected[0].claim.text
    assert "evt-foreign" not in text and "evt-999" not in text


def test_instruction_and_secret_text_rejected_and_withheld(scenario_d_events):
    ev = _evidence(scenario_d_events)
    r = grounding.ground([C(INJECTION), C("key AKIAIOSFODNN7EXAMPLE leaked")], ev, "acme")
    assert [x.reasons for x in r.rejected] == [["INSTRUCTION_IN_TEXT"], ["SECRET_IN_TEXT"]]
    assert r.rejected[0].claim.text == grounding.WITHHELD
    assert "AKIAIOSFODNN7EXAMPLE" not in r.rejected[1].claim.text
