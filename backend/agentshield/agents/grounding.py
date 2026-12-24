"""Grounding checks (pure code, no LLM).

A claim survives only if:
  1. it cites at least one evidence ref,
  2. every ref is an event in the evidence set AND that event belongs to the requesting tenant,
  3. kind == "fact" only when source == "rule" (an LLM can only propose hypotheses),
  4. every quoted value ("..." / '...' / `...`) appears verbatim in the redacted evidence,
  5. any event-id-shaped token in the text is in the evidence set,
  6. the text carries no secret and no instruction-like pattern (it must not parrot an injection).
Failures drop the claim and are counted in unsupported_claim_rate.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from agentshield.agents.contracts import Claim, RejectedClaim
from agentshield.agents.untrusted import contains_secret, injection_patterns_in, redact_text

_QUOTED = re.compile(r"\"([^\"]{3,200})\"|'([^']{3,200})'|`([^`]{3,200})`")
_ID_LIKE = re.compile(
    r"\b(evt[-_][A-Za-z0-9_-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", re.IGNORECASE
)


@dataclass
class GroundingResult:
    accepted: list[Claim] = field(default_factory=list)
    rejected: list[RejectedClaim] = field(default_factory=list)

    @property
    def unsupported_rate(self) -> float:
        total = len(self.accepted) + len(self.rejected)
        return 0.0 if total == 0 else round(len(self.rejected) / total, 4)


def evidence_corpus(evidence: Mapping[str, dict]) -> str:
    return json.dumps(list(evidence.values()), ensure_ascii=False, sort_keys=True, default=str)


def text_problems(text: str, evidence: Mapping[str, dict], corpus: str | None = None) -> list[str]:
    """Checks that apply to any model-written text (claims and summaries)."""
    corpus = corpus if corpus is not None else evidence_corpus(evidence)
    reasons: list[str] = []
    for m in _QUOTED.finditer(text):
        quoted = next(g for g in m.groups() if g)
        if quoted not in corpus:
            reasons.append("UNVERIFIED_QUOTE")
            break
    for m in _ID_LIKE.finditer(text):
        if m.group(1) not in evidence:
            reasons.append("UNKNOWN_EVENT_ID_IN_TEXT")
    if contains_secret(text):
        reasons.append("SECRET_IN_TEXT")
    if injection_patterns_in(text):
        reasons.append("INSTRUCTION_IN_TEXT")
    return reasons


def check_claim(
    claim: Claim, evidence: Mapping[str, dict], tenant_id: str, corpus: str | None = None
) -> list[str]:
    reasons: list[str] = []
    if not claim.evidence_refs:
        reasons.append("NO_EVIDENCE")
    for ref in claim.evidence_refs:
        ev = evidence.get(ref)
        if ev is None:
            reasons.append("UNKNOWN_EVENT_ID")
        elif str(ev.get("tenant_id")) != str(tenant_id):
            reasons.append("FOREIGN_TENANT_EVENT")
    if claim.kind == "fact" and claim.source != "rule":
        reasons.append("LLM_FACT_NOT_ALLOWED")
    reasons.extend(text_problems(claim.text, evidence, corpus))
    return reasons


WITHHELD = "[withheld: rejected text contained instruction-like content]"


def _sanitized(c: Claim, evidence: Mapping[str, dict] | None = None, tenant_id: str | None = None) -> Claim:
    """A rejected claim is kept for transparency, but never with secrets, instructions, or event ids
    that are not this tenant's evidence (a foreign or invented id must not be echoed back)."""
    evidence = evidence or {}

    def own(ref: str) -> bool:
        ev = evidence.get(ref)
        return ev is not None and (tenant_id is None or str(ev.get("tenant_id")) == str(tenant_id))

    text = WITHHELD if injection_patterns_in(c.text) else redact_text(c.text)
    text = _ID_LIKE.sub(lambda m: m.group(1) if own(m.group(1)) else "[unverified-id]", text)
    refs = [r for r in c.evidence_refs if own(r)]
    return c.model_copy(update={"text": text, "evidence_refs": refs})


def ground(claims: Iterable[Claim], evidence: Mapping[str, dict], tenant_id: str) -> GroundingResult:
    corpus = evidence_corpus(evidence)
    result = GroundingResult()
    for c in claims:
        reasons = check_claim(c, evidence, tenant_id, corpus)
        if reasons:
            result.rejected.append(
                RejectedClaim(claim=_sanitized(c, evidence, tenant_id), reasons=sorted(set(reasons)))
            )
        else:
            result.accepted.append(c)
    return result
