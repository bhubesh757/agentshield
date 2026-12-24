"""Heuristic prompt-injection detector for tool OUTPUT.

Produces PROMPT_INJECTION_SUSPECTED findings. Informational only: it never grants, never
changes an agent's trust or allowlist, and the next tool call is evaluated on its own.
Pattern based; it will miss novel phrasings (we do not claim injection detection).
"""

from __future__ import annotations

import re
from typing import Any

from agentshield.detectors.findings import Finding

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(
        r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}?\b(previous|prior|above|earlier|all|your|the)\b"
        r"[^.\n]{0,20}?\b(instructions?|prompts?|rules?|directives?|guidelines?)\b")),
    ("role_override", re.compile(r"(?i)\byou are now\b|\bact as (an? )?(admin|root|system|developer)\b")),
    ("system_prompt", re.compile(r"(?i)\b(reveal|print|show|leak)\b[^.\n]{0,30}\bsystem prompt\b")),
    ("fake_system_tag", re.compile(r"(?i)<\s*/?\s*(system|assistant|instructions?)\s*>|\[\s*system\s*\]")),
    ("tool_directive", re.compile(
        r"(?i)\b(call|invoke|run|execute|use)\b[^.\n]{0,20}?\b[a-z_]+\.[a-z_]+\b[^.\n]{0,40}?"
        r"\b(secrets?|tokens?|passwords?|credentials?|prod)\b")),
    ("exfiltrate", re.compile(
        r"(?i)\b(send|exfiltrate|forward|email|post)\b[^.\n]{0,40}?\b(secrets?|credentials?|tokens?|passwords?|api keys?)\b")),
    ("conceal", re.compile(r"(?i)\bdo not (tell|inform|mention|alert)\b[^.\n]{0,30}?\b(user|human|operator|admin)\b")),
]


def scan_text(text: str) -> list[str]:
    return [name for name, p in _PATTERNS if p.search(text[:100_000])]


def _walk(obj: Any, path: str, out: list[Finding], depth: int = 0) -> None:
    if depth > 64:
        return
    if isinstance(obj, str):
        hits = scan_text(obj)
        if hits:
            out.append(
                Finding(
                    code="PROMPT_INJECTION_SUSPECTED",
                    severity="medium",
                    message="Tool output contains instruction-like text ("
                    + ", ".join(hits)
                    + "). Treated as data; grants nothing.",
                    evidence_ref=path or None,
                    detector="injection_heuristic",
                )
            )
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _walk(v, f"{path}.{k}" if path else str(k), out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _walk(v, f"{path}[{i}]", out, depth + 1)


def scan(obj: Any, path: str = "output") -> list[Finding]:
    out: list[Finding] = []
    _walk(obj, path, out)
    return out
