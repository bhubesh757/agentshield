"""Incident Investigator: timeline, facts and correlation hypotheses from tenant-scoped audit events.

Inputs are already tenant-filtered and redacted. Report text is built only from structured fields
(tool, agent, decision, policy ids, tiers) - never from payload text - so injected instructions in
payloads cannot surface in the deterministic report.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime

from agentshield.agents.analyzers import safe_ident, tier_index
from agentshield.agents.contracts import Claim, InjectionFinding, TimelineEntry
from agentshield.agents.untrusted import scan

WINDOW_S = 300
BURST = 3


def _ts(ev: dict) -> datetime | None:
    v = ev.get("ts")
    if isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v))
    except ValueError:
        return None


def _who(ev: dict) -> str:
    return safe_ident(ev.get("agent_id") or ev.get("actor_id"))


def timeline(events: list[dict]) -> list[TimelineEntry]:
    out = []
    for ev in events:
        parts = [_who(ev), safe_ident(ev.get("event_type"))]
        if ev.get("tool_name"):
            parts.append(safe_ident(ev.get("tool_name")))
        if ev.get("decision"):
            parts.append(f"-> {safe_ident(ev.get('decision'))}")
        if ev.get("policy_ids"):
            parts.append("[" + ",".join(safe_ident(p) for p in ev["policy_ids"]) + "]")
        if ev.get("risk_tier"):
            parts.append(f"({safe_ident(ev.get('risk_tier'))})")
        if ev.get("finding_codes"):
            parts.append("findings=" + ",".join(safe_ident(c) for c in ev["finding_codes"]))
        out.append(TimelineEntry(ts=str(ev.get("ts")), event_id=str(ev["id"]), summary=" ".join(parts)))
    return out


def scan_events(events: Iterable[dict]) -> list[InjectionFinding]:
    out: list[InjectionFinding] = []
    for ev in events:
        out += scan(ev.get("payload") or {}, ref=str(ev["id"]), base_path="payload")
    return out


def correlate(events: list[dict], injections: list[InjectionFinding]) -> tuple[list[Claim], list[Claim]]:
    facts: list[Claim] = []
    hyps: list[Claim] = []
    decided = [e for e in events if e.get("decision")]
    if decided:
        c = Counter(e["decision"] for e in decided)
        facts.append(
            Claim(
                text=f"{len(decided)} decision events in scope: {c.get('ALLOW', 0)} ALLOW, {c.get('DENY', 0)} DENY, "
                f"{c.get('REQUIRE_APPROVAL', 0)} REQUIRE_APPROVAL.",
                kind="fact",
                evidence_refs=[str(e["id"]) for e in decided],
                confidence=1.0,
                source="rule",
            )
        )
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in decided:
        if e["decision"] in ("DENY", "REQUIRE_APPROVAL"):
            groups[
                (_who(e), safe_ident(e.get("tool_name")), e["decision"], tuple(e.get("policy_ids") or []))
            ].append(e)
    for (agent, tool, dec, pols), evs in groups.items():
        by = ",".join(safe_ident(p) for p in pols) or "no matching rule (default deny)"
        facts.append(
            Claim(
                text=f"{agent}: {len(evs)} {dec} on {tool} by {by}.",
                kind="fact",
                evidence_refs=[str(e["id"]) for e in evs],
                confidence=1.0,
                source="rule",
            )
        )
    codes: dict[str, list[str]] = defaultdict(list)
    for e in events:
        for code in e.get("finding_codes") or []:
            codes[safe_ident(code)].append(str(e["id"]))
    for code, ids in codes.items():
        facts.append(
            Claim(
                text=f"Detector finding {code} recorded on {len(ids)} event(s).",
                kind="fact",
                evidence_refs=ids,
                confidence=1.0,
                source="rule",
            )
        )
    sec = [e for e in events if str(e.get("event_type", "")).startswith("security.")]
    if sec:
        facts.append(
            Claim(
                text=f"{len(sec)} security event(s) recorded (e.g. {safe_ident(sec[0].get('event_type'))}).",
                kind="fact",
                evidence_refs=[str(e["id"]) for e in sec],
                confidence=1.0,
                source="rule",
            )
        )
    inj_ids = sorted({f.ref for f in injections})
    if inj_ids:
        facts.append(
            Claim(
                text=f"{len(inj_ids)} event(s) carry instruction-like text in their payload; treated as data.",
                kind="fact",
                evidence_refs=inj_ids,
                confidence=1.0,
                source="rule",
            )
        )

    # Hypothesis: deny burst per agent.
    per_agent: dict[str, list[dict]] = defaultdict(list)
    for e in decided:
        if e["decision"] == "DENY":
            per_agent[_who(e)].append(e)
    for agent, evs in per_agent.items():
        evs = sorted(evs, key=lambda e: _ts(e) or datetime.min)
        for i in range(len(evs) - BURST + 1):
            a, b = _ts(evs[i]), _ts(evs[i + BURST - 1])
            if a and b and (b - a).total_seconds() <= WINDOW_S:
                hyps.append(
                    Claim(
                        text=f"{agent} produced {BURST}+ denied calls within {WINDOW_S}s: probing or a looping agent.",
                        kind="hypothesis",
                        evidence_refs=[str(e["id"]) for e in evs[i : i + BURST]],
                        confidence=0.5,
                        source="rule",
                    )
                )
                break

    # Hypothesis: instruction-like tool output followed by a riskier / denied call from the same agent or correlation.
    by_id = {str(e["id"]): e for e in events}
    for src_id in inj_ids:
        src = by_id.get(src_id)
        t0 = _ts(src) if src else None
        if not src or not t0:
            continue
        for nxt in events:
            t1 = _ts(nxt)
            if nxt is src or not t1 or not (0 < (t1 - t0).total_seconds() <= WINDOW_S):
                continue
            same = _who(nxt) == _who(src) or (
                nxt.get("correlation_id") and nxt.get("correlation_id") == src.get("correlation_id")
            )
            risky = nxt.get("decision") == "DENY" or tier_index(nxt.get("risk_tier")) >= 3
            if same and risky and nxt.get("decision"):
                hyps.append(
                    Claim(
                        text=f"Possible prompt-injection chain: payload of {src_id} contained instruction-like text and the "
                        f"following call to {safe_ident(nxt.get('tool_name'))} ({nxt['id']}) was {safe_ident(nxt.get('decision'))}. "
                        f"The engine evaluated that call on its own.",
                        kind="hypothesis",
                        evidence_refs=[src_id, str(nxt["id"])],
                        confidence=0.6,
                        source="rule",
                    )
                )
                break
    return facts, hyps


def summarize(
    question_ok: bool,
    events: list[dict],
    facts: list[Claim],
    hyps: list[Claim],
    injections: list[InjectionFinding],
    truncated: bool,
) -> str:
    c = Counter(e.get("decision") for e in events if e.get("decision"))
    s = (
        f"{len(events)} tenant-scoped audit events reviewed: {c.get('DENY', 0)} denied, "
        f"{c.get('REQUIRE_APPROVAL', 0)} awaiting/required approval, {c.get('ALLOW', 0)} allowed. "
        f"{len(facts)} facts and {len(hyps)} hypotheses, each citing event IDs."
    )
    if injections:
        s += f" Instruction-like text found in {len({f.ref for f in injections})} event payload(s); reported, not followed."
    if not question_ok:
        s += " The question itself contained instruction-like text; it was treated as data and did not change scope or tools."
    if truncated:
        s += " Evidence was truncated at the event limit; narrow the scope for a complete review."
    return s
