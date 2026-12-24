"""Structured JSON logging with correlation ids and secret masking.

- structlog JSON lines on stdout; stdlib loggers (uvicorn, sqlalchemy, ...) are routed
  through the same processors so every line is JSON and every line is masked.
- correlation_id comes from a contextvar set by the request middleware.
- mask_sensitive: any key matching token|secret|password|authorization|api_key
  (recursively, in nested dicts/lists) is replaced by "[REDACTED]". Every remaining
  string value goes through agentshield.detectors.secrets.redact when that module
  is importable, else through a small built-in fallback pattern set.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import sys
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from typing import Any

import structlog

correlation_id_var: ContextVar[str | None] = ContextVar("agentshield_correlation_id", default=None)

SENSITIVE_KEY_RE = re.compile(r"token|secret|password|passwd|authorization|api[_-]?key|cookie", re.IGNORECASE)
MASK = "[REDACTED]"
SAFE_ID_KEYS = frozenset(
    {
        "correlation_id",
        "request_id",
        "trace_id",
        "span_id",
        "action_hash",
        "decision_id",
        "approval_id",
        "event_id",
        "audit_event_id",
        "investigation_id",
        "evaluation_id",
        "policy_bundle_id",
    }
)
SAFE_ID_VALUE_RE = re.compile(
    r"(?:sha256:)?[0-9a-f]{16,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_MAX_DEPTH = 6

# Fallback only. The authoritative detector set is agentshield.detectors.secrets.
_FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("url_credentials", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
    ("bearer", re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{8,}")),
)
# key=value pairs in URLs / free text whose key looks sensitive (?api_key=..., password=...).
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)((?:token|secret|password|passwd|authorization|api[_-]?key)[A-Za-z0-9_-]*=)[^&\s\"']+"
)

_UNSET: Any = object()
_redactor: Any = _UNSET  # Callable[[str], str] | None once resolved


def _fallback_redact(text: str) -> str:
    for name, pattern in _FALLBACK_PATTERNS:
        text = pattern.sub(f"[REDACTED:{name}]", text)
    return _SENSITIVE_PARAM_RE.sub(r"\1[REDACTED]", text)


def _coerce_redacted(result: Any, original: str) -> str:
    """Accept the plausible return shapes of detectors.secrets.redact."""
    if isinstance(result, str):
        return result
    if isinstance(result, tuple | list) and result and isinstance(result[0], str):
        return result[0]
    for attr in ("text", "redacted", "value"):
        v = getattr(result, attr, None)
        if isinstance(v, str):
            return v
    # Unknown shape: do not trust it, use our own masking.
    return _fallback_redact(original)


def _resolve_redactor() -> Callable[[str], str] | None:
    global _redactor
    if _redactor is _UNSET:
        try:
            from agentshield.detectors.secrets import redact  # type: ignore[import-not-found]

            _redactor = redact
        except Exception:  # noqa: BLE001 - module may not exist yet
            _redactor = None
    return _redactor  # type: ignore[no-any-return]


def reset_redactor_cache() -> None:
    """Force a fresh import attempt of detectors.secrets (tests, late imports)."""
    global _redactor
    _redactor = _UNSET


def redact_text(text: str) -> str:
    """Redact secrets in a string. Never raises; always applies the fallback patterns too."""
    redactor = _resolve_redactor()
    out = text
    if redactor is not None:
        try:
            out = _coerce_redacted(redactor(text), text)
        except Exception:  # noqa: BLE001
            out = text
    return _fallback_redact(out)


def _scrub(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            k: (MASK if isinstance(k, str) and SENSITIVE_KEY_RE.search(k) else _scrub(v, depth + 1))
            for k, v in value.items()
        }
    if isinstance(value, list | tuple | set | frozenset):
        return [_scrub(v, depth + 1) for v in value]
    if isinstance(value, bytes | bytearray):
        return "[BYTES]"
    if isinstance(value, int | float | bool) or value is None:
        return value
    return redact_text(str(value))


def mask_sensitive(_logger: Any, _method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    """structlog processor: mask sensitive keys and redact secret-looking values."""
    out: dict[str, Any] = {}
    for key, value in event_dict.items():
        if key.startswith("_"):  # structlog internals (_record, _from_structlog)
            out[key] = value
        elif SENSITIVE_KEY_RE.search(key):
            out[key] = MASK
        elif key in SAFE_ID_KEYS and isinstance(value, str) and SAFE_ID_VALUE_RE.fullmatch(value):
            # Known identifiers (uuid / hex / sha256:hex) would otherwise trip high_entropy redaction.
            # Only exact ID-shaped values are exempt; anything else under these keys is still scrubbed.
            out[key] = value
        else:
            out[key] = _scrub(value)
    return out


def add_correlation_id(_logger: Any, _method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    cid = correlation_id_var.get()
    if cid and "correlation_id" not in event_dict:
        event_dict["correlation_id"] = cid
    return event_dict


def add_trace_ids(_logger: Any, _method: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    with contextlib.suppress(Exception):
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            event_dict.setdefault("trace_id", format(ctx.trace_id, "032x"))
            event_dict.setdefault("span_id", format(ctx.span_id, "016x"))
    return event_dict


def _shared_processors() -> list[Any]:
    return [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        add_correlation_id,
        add_trace_ids,
        structlog.processors.format_exc_info,
        # Masking runs last before rendering so nothing added above escapes it.
        mask_sensitive,
    ]


class _StdoutHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Writes to the *current* sys.stdout, so a swapped/closed stdout (pytest capture,
    atexit handlers in libraries) never makes logging raise "I/O operation on closed file"."""

    def __init__(self) -> None:
        super().__init__(sys.stdout)

    @property  # type: ignore[override]
    def stream(self) -> Any:
        return sys.stdout

    @stream.setter
    def stream(self, _value: Any) -> None:
        pass


_configured = False


def configure_logging(level: str | None = None, stream: Any = None, force: bool = False) -> None:
    """Idempotent. LOG_LEVEL env (default INFO). stream defaults to stdout."""
    global _configured
    if _configured and not force:
        return
    lvl = (level or os.environ.get("LOG_LEVEL", "INFO")).upper()
    shared = _shared_processors()

    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            *shared,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=not force,
    )
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )
    handler = logging.StreamHandler(stream) if stream is not None else _StdoutHandler()
    handler.setFormatter(formatter)
    root = logging.getLogger()
    for h in list(root.handlers):
        if getattr(h, "_agentshield", False):
            root.removeHandler(h)
    handler._agentshield = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(lvl)
    # uvicorn installs its own handlers; let its records flow to the root JSON handler.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    # The middleware writes one http_request line per request without the query string;
    # uvicorn's own access line includes the query string, so silence it.
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    # HTTP clients log full request URLs (with query strings) at INFO.
    for name in ("httpx", "httpx2", "httpcore", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    _configured = True


def get_logger(name: str | None = None) -> Any:
    return structlog.stdlib.get_logger(name)
