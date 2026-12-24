import io
import json
import logging

import pytest

from agentshield.observability import logging as obslog

# Canaries from Arjun's P0-005 list (synthetic values).
CANARIES = [
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_CANARYagentshieldDEMO000000000000000",
    "xoxb-000000000000-CANARY-agentshield",
    "postgres://demo:CANARY-pw-0000@db.acme.invalid/app",
    "-----BEGIN PRIVATE KEY-----\nQUdFTlRTSElFTEQtQ0FOQVJZLU5PVC1BLVJFQUwtS0VZ\n-----END PRIVATE KEY-----",
]


@pytest.fixture
def captured():
    buf = io.StringIO()
    obslog.configure_logging(level="DEBUG", stream=buf, force=True)
    yield buf
    obslog.configure_logging(level="INFO", force=True)


def _lines(buf: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


def test_sensitive_keys_are_masked_recursively():
    out = obslog.mask_sensitive(
        None,
        "info",
        {
            "event": "x",
            "password": "hunter2",
            "Authorization": "Bearer abc",
            "nested": {"api_key": "k", "ok": 1, "list": [{"client_secret": "s"}]},
            "refresh_token": "t",
        },
    )
    assert out["password"] == obslog.MASK
    assert out["Authorization"] == obslog.MASK
    assert out["refresh_token"] == obslog.MASK
    assert out["nested"]["api_key"] == obslog.MASK
    assert out["nested"]["ok"] == 1
    assert out["nested"]["list"][0]["client_secret"] == obslog.MASK


def test_secret_values_redacted_under_innocent_keys(captured):
    log = obslog.get_logger("test")
    for c in CANARIES:
        log.info("tool_call", arguments={"note": f"value {c} here"}, msg_text=c)
    logging.getLogger("uvicorn.error").warning("stdlib line with %s", CANARIES[0])
    text = captured.getvalue()
    for c in CANARIES:
        assert c not in text, f"canary leaked: {c[:12]}"
    assert "CANARY-pw-0000" not in text
    assert "[REDACTED:" in text


def test_correlation_id_contextvar_is_added(captured):
    tok = obslog.correlation_id_var.set("req-123")
    try:
        obslog.get_logger("test").info("hello")
    finally:
        obslog.correlation_id_var.reset(tok)
    rec = _lines(captured)[-1]
    assert rec["correlation_id"] == "req-123"
    assert rec["event"] == "hello"
    assert rec["level"] == "info"
    assert "timestamp" in rec


def test_uses_detectors_redact_when_available(monkeypatch):
    monkeypatch.setattr(obslog, "_redactor", lambda s: s.replace("plainsecret", "[REDACTED:custom]"))
    assert obslog.redact_text("x plainsecret y") == "x [REDACTED:custom] y"


def test_detector_tuple_return_shape_supported(monkeypatch):
    monkeypatch.setattr(obslog, "_redactor", lambda s: (s.replace("zzz", "[REDACTED:t]"), ["t"]))
    assert obslog.redact_text("a zzz") == "a [REDACTED:t]"


def test_detector_exception_falls_back(monkeypatch):
    def boom(_s):
        raise RuntimeError("bug")

    monkeypatch.setattr(obslog, "_redactor", boom)
    assert "AKIAIOSFODNN7EXAMPLE" not in obslog.redact_text("key AKIAIOSFODNN7EXAMPLE")


def test_missing_detectors_module_is_tolerated(monkeypatch):
    import sys

    obslog.reset_redactor_cache()
    monkeypatch.setitem(sys.modules, "agentshield.detectors.secrets", None)  # import -> ImportError
    try:
        assert obslog.redact_text("ghp_CANARYagentshieldDEMO000000000000000") == "[REDACTED:github_token]"
    finally:
        obslog.reset_redactor_cache()


def test_sensitive_query_params_masked():
    out = obslog.redact_text("GET /v1/x?api_key=abc123&limit=5&access_token=zz")
    assert "abc123" not in out and "zz" not in out
    assert "limit=5" in out


def test_safe_id_keys_survive_high_entropy_redaction(monkeypatch):
    # Simulate Meera's high_entropy detector (32+ hex run with letters and digits).
    import re

    hexrun = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{32,}\b")
    monkeypatch.setattr(obslog, "_redactor", lambda s: hexrun.sub("[REDACTED:high_entropy]", s))
    out = obslog.mask_sensitive(
        None,
        "info",
        {
            "correlation_id": "0af7651916cd43dd8448eb211c80319c",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            "action_hash": "sha256:" + "ab12" * 16,
            "note": "0af7651916cd43dd8448eb211c80319c",
            "correlation_id_extra": "x",
        },
    )
    assert out["correlation_id"] == "0af7651916cd43dd8448eb211c80319c"
    assert out["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert out["action_hash"] == "sha256:" + "ab12" * 16
    assert out["note"] == "[REDACTED:high_entropy]"  # same value under a non-ID key is still redacted


def test_secret_under_id_key_is_still_redacted():
    out = obslog.mask_sensitive(None, "info", {"correlation_id": "ghp_CANARYagentshieldDEMO000000000000000"})
    assert "ghp_CANARY" not in out["correlation_id"]
