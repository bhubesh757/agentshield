"""Pattern-based secret detection and redaction.

`scan(obj)` returns SECRET_DETECTED findings (one per detector hit, value never included).
`redact(obj)` returns a deep copy with every hit replaced by `[REDACTED:<detector>]`.
Both walk dicts/lists/tuples recursively; for a plain string `redact` returns a string, so it
can also be used as a text redactor (observability/logging.py does that).

Detector names (D-019, match seed/demo.yaml canaries): private_key, jwt, aws_access_key,
aws_secret_key, github_token, slack_token, connection_string, generic_secret, high_entropy.

Known limits: pattern based, so unknown secret formats are missed; dict KEYS are not scanned
(only values, plus a key-name heuristic that redacts the value of keys like `password`).
Values prefixed "sha256:" are exempt from the entropy detector (our own content hashes).
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from typing import Any

from agentshield.detectors.findings import Finding

MARKER = "[REDACTED:{}]"
_MARKER_PREFIX = "[REDACTED:"
DETECTORS = (
    "private_key", "jwt", "aws_access_key", "aws_secret_key", "github_token", "slack_token",
    "connection_string", "generic_secret", "high_entropy",
)

# (detector, compiled pattern, group to replace (0 = whole match))
_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
        ),
        0,
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), 0),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b"), 0),
    (
        "aws_secret_key",
        re.compile(r"(?i)aws_?secret_?(?:access_?)?key[\"'\s]*[:=][\"'\s]*([A-Za-z0-9/+=]{40})"),
        1,
    ),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        0,
    ),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), 0),
    (
        "connection_string",
        re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s:/@\"']+:[^\s@/\"']+@[^\s/\"']+"),
        0,
    ),
    (
        "generic_secret",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\b"
            r"\s*[:=]\s*[\"']?((?!\[REDACTED:)[^\s\"',;&}]{4,})"
        ),
        1,
    ),
]

_HEX_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32,}(?![A-Za-z0-9])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")

_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|[_\-.])(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|"
    r"client_?secret|credentials?)$"
)


_WORDY_SEGMENT = re.compile(r"^(?:[A-Z][a-z]+|[a-z]{2,}|[A-Z]{2,}(?=[A-Z][a-z]|\d|$)|\d+)+$")


def _wordy(tok: str) -> bool:
    """True for path/identifier-like tokens made of dictionary-ish words (docs/TeamGuides/Intro2024).
    Long file paths (3+ segments) pass when at most one segment is not word-like (e.g. a hash dir)."""
    segs = [seg for seg in tok.split("/") if seg]
    if not segs:
        return False
    bad = sum(1 for seg in segs if not _WORDY_SEGMENT.match(seg))
    if bad == 0:
        return True
    return len(segs) >= 3 and bad == 1 and tok.count("/") >= 2 and all(len(seg) <= 40 for seg in segs)


def _entropy(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _exempt_hash(text: str, start: int) -> bool:
    return text[max(0, start - 7) : start].lower() == "sha256:"


def _high_entropy_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for m in _HEX_RE.finditer(text):
        tok = m.group(0)
        if _exempt_hash(text, m.start()):
            continue
        if re.search(r"[0-9]", tok) and re.search(r"[a-fA-F]", tok) and _entropy(tok) >= 3.0:
            spans.append((m.start(), m.end()))
    for m in _B64_RE.finditer(text):
        tok = m.group(0).rstrip("=")
        if _exempt_hash(text, m.start()):
            continue
        if any(s <= m.start() < e for s, e in spans):
            continue
        if (
            re.search(r"[0-9]", tok)
            and re.search(r"[a-z]", tok)
            and re.search(r"[A-Z]", tok)
            and _entropy(tok) >= 4.0
            and not _wordy(tok)
        ):
            spans.append((m.start(), m.end()))
    return spans


def _scan_copy(text: str) -> str:
    """D-034: scanning copy without format chars (Cf: zero-width space/joiners, BOM, bidi marks), NFKC."""
    return unicodedata.normalize("NFKC", "".join(c for c in text if unicodedata.category(c) != "Cf"))


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return (redacted_text, [detector names hit, in order]).

    D-034: the text is also scanned as a normalised copy (format chars stripped, NFKC). If the copy
    reveals a secret the original hid (e.g. a token split by U+200B), the redacted COPY is returned:
    the evasive original is never kept."""
    red, hits = _redact_raw(text)
    norm = _scan_copy(text)
    if norm != text:
        red_n, hits_n = _redact_raw(norm)
        if set(hits_n) - set(hits) or (hits_n and len(hits_n) > len(hits)):
            return red_n, list(dict.fromkeys(hits + hits_n))
    return red, hits


def _redact_raw(text: str) -> tuple[str, list[str]]:
    hits: list[str] = []
    for name, pattern, group in _PATTERNS:

        def _sub(m: re.Match[str], name: str = name, group: int = group) -> str:
            hits.append(name)
            if group == 0:
                return MARKER.format(name)
            s, e = m.span(group)
            base = m.start()
            whole = m.group(0)
            return whole[: s - base] + MARKER.format(name) + whole[e - base :]

        text = pattern.sub(_sub, text)
    spans = _high_entropy_spans(text)
    if spans:
        spans.sort()
        out: list[str] = []
        last = 0
        for s, e in spans:
            if s < last:
                continue
            out.append(text[last:s])
            out.append(MARKER.format("high_entropy"))
            hits.append("high_entropy")
            last = e
        out.append(text[last:])
        text = "".join(out)
    return text, hits


def _finding(detector: str, path: str) -> Finding:
    return Finding(
        code="SECRET_DETECTED",
        severity="critical",
        message=f"Possible secret ({detector}) detected; value redacted.",
        evidence_ref=path or None,
        detector=detector,
    )


def _walk(obj: Any, path: str, findings: list[Finding] | None, depth: int = 0) -> Any:
    if depth > 64:
        if findings is not None:
            findings.append(_finding("generic_secret", path))
        return MARKER.format("too_deep")
    if isinstance(obj, str):
        red, hits = redact_text(obj)
        if findings is not None:
            for h in dict.fromkeys(hits):
                findings.append(_finding(h, path))
        return red
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            if isinstance(k, str) and _SECRET_KEY_RE.search(k) and isinstance(v, str) and v:
                if v.startswith(_MARKER_PREFIX) and v.endswith("]"):
                    out[k] = v
                    continue
                if findings is not None:
                    findings.append(_finding("generic_secret", sub))
                out[k] = MARKER.format("generic_secret")
                continue
            out[k] = _walk(v, sub, findings, depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_walk(v, f"{path}[{i}]", findings, depth + 1) for i, v in enumerate(obj)]
    return obj


def scan(obj: Any, path: str = "") -> list[Finding]:
    findings: list[Finding] = []
    _walk(obj, path, findings)
    return findings


def redact(obj: Any) -> Any:
    return _walk(obj, "", None)


def scan_and_redact(obj: Any, path: str = "") -> tuple[Any, list[Finding]]:
    findings: list[Finding] = []
    red = _walk(obj, path, findings)
    return red, findings
