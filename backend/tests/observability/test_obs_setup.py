import io
import json
import logging
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentshield.observability import (
    get_correlation_id,
    outbound_headers,
    record_decision,
    setup_observability,
    tracing,
)
from agentshield.observability import logging as obslog


@pytest.fixture
def app_and_log(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    app = FastAPI()
    seen: dict = {}

    @app.get("/v1/echo")
    def echo():
        seen["cid"] = get_correlation_id()
        seen["out"] = outbound_headers()
        return {"ok": True}

    setup_observability(app)
    setup_observability(app)  # idempotent
    buf = io.StringIO()
    obslog.configure_logging(level="INFO", stream=buf, force=True)
    yield app, seen, buf
    obslog.configure_logging(level="INFO", force=True)


def test_generates_correlation_id(app_and_log):
    app, seen, _ = app_and_log
    r = TestClient(app).get("/v1/echo")
    cid = r.headers["x-correlation-id"]
    assert uuid.UUID(cid)
    assert seen["cid"] == cid
    assert seen["out"] == {"X-Request-ID": cid}
    assert get_correlation_id() is None  # reset after request


def test_honours_safe_request_id(app_and_log):
    app, seen, _ = app_and_log
    r = TestClient(app).get("/v1/echo", headers={"X-Request-ID": "demo-run-42"})
    assert r.headers["x-correlation-id"] == "demo-run-42"
    assert seen["cid"] == "demo-run-42"


def test_rejects_unsafe_request_id(app_and_log):
    app, _, _ = app_and_log
    r = TestClient(app).get("/v1/echo", headers={"X-Request-ID": 'x" injected=1 ' + "a" * 200})
    assert r.headers["x-correlation-id"] != "x"
    assert uuid.UUID(r.headers["x-correlation-id"])


def test_access_log_line_has_no_query_string(app_and_log):
    app, _, buf = app_and_log
    TestClient(app).get("/v1/echo?api_key=SHOULDNOTAPPEAR", headers={"X-Request-ID": "q1"})
    lines = [json.loads(x) for x in buf.getvalue().splitlines() if x.strip()]
    access = [x for x in lines if x.get("event") == "http_request"]
    assert access and access[-1]["path"] == "/v1/echo"
    assert access[-1]["correlation_id"] == "q1"
    assert access[-1]["status"] == 200
    assert "SHOULDNOTAPPEAR" not in buf.getvalue()


def test_metrics_endpoint(app_and_log):
    app, _, _ = app_and_log
    record_decision("DENY", "secrets.get_raw", "POL-003", "tenant_acme", 0.002)
    r = TestClient(app).get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert (
        'agentshield_decisions_total{decision="DENY",rule_id="POL-003",tenant="tenant_acme",tool="secrets.get_raw"}'
        in r.text
    )


def test_tracing_is_noop_without_endpoint(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    assert tracing.setup_tracing(FastAPI()) is False


def test_tracing_with_unreachable_collector_does_not_block(monkeypatch):
    import time

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")  # discard port, nothing listens
    app = FastAPI()

    @app.get("/v1/ping")
    def ping():
        return {"ok": True}

    assert tracing.setup_tracing(app) is True
    client = TestClient(app)
    t0 = time.perf_counter()
    for _ in range(20):
        assert client.get("/v1/ping").status_code == 200
    assert time.perf_counter() - t0 < 2.0
    logging.getLogger("opentelemetry").setLevel(logging.CRITICAL)  # expected export errors
    tracing.shutdown_tracing(timeout_millis=100)
