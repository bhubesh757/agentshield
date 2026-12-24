"""OpenTelemetry setup. No-op unless OTEL_EXPORTER_OTLP_ENDPOINT is set.

Spans are exported by a BatchSpanProcessor on a background thread with short
timeouts and a bounded queue (spans are dropped when full), so a missing or slow
collector can never block or fail a request.
"""

from __future__ import annotations

import contextlib
import logging
import os
from typing import Any

_log = logging.getLogger("agentshield.observability.tracing")
_enabled = False
_provider: Any = None

EXCLUDED_URLS = "health,ready,metrics"


def tracing_enabled() -> bool:
    return _enabled


def setup_tracing(app: Any = None, service_name: str = "agentshield-api") -> bool:
    """Returns True if an exporter was configured. Never raises."""
    global _enabled, _provider
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        if not _enabled:
            resource = Resource.create({"service.name": os.environ.get("OTEL_SERVICE_NAME", service_name)})
            provider = TracerProvider(resource=resource)
            # The exporter reads OTEL_EXPORTER_OTLP_ENDPOINT itself (appends /v1/traces).
            exporter = OTLPSpanExporter(timeout=2)
            provider.add_span_processor(
                BatchSpanProcessor(
                    exporter,
                    max_queue_size=2048,
                    schedule_delay_millis=2000,
                    max_export_batch_size=256,
                    export_timeout_millis=2000,
                )
            )
            trace.set_tracer_provider(provider)
            _provider = provider
            _enabled = True
        if app is not None:
            from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

            FastAPIInstrumentor.instrument_app(app, excluded_urls=EXCLUDED_URLS)
        return True
    except Exception as exc:  # noqa: BLE001 - tracing is optional, never fatal
        _log.warning("otel_setup_failed: %s", type(exc).__name__)
        return False


def shutdown_tracing(timeout_millis: int = 2000) -> None:
    """Flush and stop the exporter thread (app shutdown, tests). Never raises."""
    with contextlib.suppress(Exception):  # observability must never break a request
        if _provider is not None:
            _provider.force_flush(timeout_millis)
            _provider.shutdown()


def get_tracer(name: str = "agentshield") -> Any:
    """A tracer; the API returns a no-op tracer when no provider is configured."""
    from opentelemetry import trace

    return trace.get_tracer(name)
