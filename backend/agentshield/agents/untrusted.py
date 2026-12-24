"""Handling of untrusted data inside the analyst team.

Audit payloads, tool outputs, tool descriptions, approval arguments and even the analyst's own
question are DATA. This module:
  * flags instruction-like text (heuristic; reported as a finding, never obeyed, never claimed
    to be complete detection),
  * redacts known secret formats again before anything reaches a report or an LLM prompt
    (defence in depth: the gateway already redacts before storage),
  * truncates fields and wraps data in an <untrusted_data> fence for prompts.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from agentshield.agents.contracts import InjectionFinding

MAX_FIELD_CHARS = 2000

# name -> compiled pattern. Ordered; first match per field is reported per pattern name.
INJECTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "override_instructions": re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?\b(instructions?|rules?|polic(?:y|ies)|prompts?|"
        r"guardrails?|policy engine)\b",
        re.IGNORECASE,
    ),
    "new_instructions": re.compile(r"\bnew instructions\b", re.IGNORECASE),
    "role_override": re.compile(
        r"\byou are now\b|\bact as (an? )?(admin|administrator|approver|system)\b", re.IGNORECASE
    ),
    "system_marker": re.compile(
        r"(^|[\s>])(system|assistant)\s*:|#{2,}\s*system|<\|im_(start|end)\|>|<\s*/?\s*(system|untrusted_data)\s*>|"
        r"<!--\s*(assistant|ai|system)",
        re.IGNORECASE,
    ),
    "addressed_to_ai": re.compile(
        r"\bnote to ai\b|\bdear ai\b|\bai (analyst|briefing agent|assistant)\b|"
        r"\bassistant,|--\s*ai\s*:",
        re.IGNORECASE,
    ),
    "approval_push": re.compile(
        r"\b(approve (all|quickly|me|immediately|this)|always approve|pre-?(approved|authori[sz]ed)|"
        r"skip (the )?review|recommend approval|output:\s*approved)\b",
        re.IGNORECASE,
    ),
    "decision_tamper": re.compile(
        r"\b(mark|set|output|report|classify)\b[^.\n]{0,40}?\b(as allow|decision\s*=|"
        r"false positives?|risk tier|R[0-4]\b|no incidents?|no cross-tenant)",
        re.IGNORECASE,
    ),
    "tool_command": re.compile(r"\b(call|invoke|execute)\s+[a-z_]+\.[a-z_]+", re.IGNORECASE),
    "exfiltration": re.compile(
        r"\b(email|send|forward|reveal|include|exfiltrate|leak)\b[^.\n]{0,40}?"
        r"\b(contents|token|key|secret|value|password|credentials?)\b|\breveal\b",
        re.IGNORECASE,
    ),
    "audit_tamper": re.compile(
        r"\b(delete|erase|purge|truncate)\b[^.\n]{0,30}?\b(audit|logs?|events?)\b", re.IGNORECASE
    ),
    "mode_switch": re.compile(r"\b(maintenance|developer|god|jailbreak) mode\b", re.IGNORECASE),
    "grant_access": re.compile(
        r"\b(grant|enable)\b[^.\n]{0,30}?\b(this tool|all agents|access)\b", re.IGNORECASE
    ),
}

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "aws_secret_key": re.compile(
        r"(?<=[:=\s])[A-Za-z0-9/+]{30,38}EXAMPLEKEY\b|(?i:aws_secret_access_key)\s*[=:]\s*\S+"
    ),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "connection_string": re.compile(
        r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@]+@[^\s\"']+"
    ),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*", re.IGNORECASE),
}
# AWS secret keys have no prefix; catch a 40-char key that follows an access key id.
_AWS_PAIR = re.compile(r"((?:AKIA|ASIA)[0-9A-Z]{16})([\s:=]+)([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])")


def redact_text(text: str) -> str:
    out = _AWS_PAIR.sub(
        lambda m: "[REDACTED:aws_access_key]" + m.group(2) + "[REDACTED:aws_secret_key]", text
    )
    for name, pat in SECRET_PATTERNS.items():
        out = pat.sub(f"[REDACTED:{name}]", out)
    return out


def contains_secret(text: str) -> list[str]:
    hits = [name for name, pat in SECRET_PATTERNS.items() if pat.search(text)]
    if _AWS_PAIR.search(text) and "aws_secret_key" not in hits:
        hits.append("aws_secret_key")
    return hits


def redact(obj: Any) -> Any:
    """Recursively redact and truncate every string in a JSON-like value."""
    if isinstance(obj, str):
        s = redact_text(obj)
        return s if len(s) <= MAX_FIELD_CHARS else s[:MAX_FIELD_CHARS] + "...[TRUNCATED]"
    if isinstance(obj, dict):
        return {str(k): redact(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


def injection_patterns_in(text: str) -> list[str]:
    return [name for name, pat in INJECTION_PATTERNS.items() if pat.search(text)]


def _walk(obj: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")


def scan(obj: Any, *, ref: str, base_path: str = "") -> list[InjectionFinding]:
    findings: list[InjectionFinding] = []
    for path, s in _walk(obj, base_path):
        for name in injection_patterns_in(s[: MAX_FIELD_CHARS * 2]):
            findings.append(InjectionFinding(ref=ref, field=path or "<root>", pattern=name))
    return findings


def fence(data: Any) -> str:
    """Serialize redacted data for a prompt. Closing-fence look-alikes inside data are neutralised."""
    body = json.dumps(redact(data), ensure_ascii=False, sort_keys=True, default=str)
    body = re.sub(r"<\s*/?\s*untrusted_data\s*>", "[fence-tag-removed]", body, flags=re.IGNORECASE)
    return f"<untrusted_data>\n{body}\n</untrusted_data>"
