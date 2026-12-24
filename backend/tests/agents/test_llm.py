from __future__ import annotations

import json

import httpx
import pytest

from agentshield.agents.graphs import NarrativeOut
from agentshield.agents.llm import NoneProvider, OllamaProvider, resolve_provider

GOOD = {
    "summary": "Two denies.",
    "hypotheses": [{"text": "probing", "evidence_refs": ["evt-1"], "confidence": 0.4}],
}


def transport(handler):
    return httpx.MockTransport(handler)


async def test_none_provider_returns_none():
    assert await NoneProvider().generate(system="s", user="u", schema=NarrativeOut) is None


async def test_ollama_parses_schema_response_and_sends_json_schema_format():
    seen = {}

    def h(req: httpx.Request):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": json.dumps(GOOD)}})

    p = OllamaProvider(model="m", transport=transport(h))
    out = await p.generate(system="s", user="u", schema=NarrativeOut)
    assert isinstance(out, NarrativeOut) and out.hypotheses[0].evidence_refs == ["evt-1"]
    b = seen["body"]
    assert b["format"]["properties"]["summary"] and b["stream"] is False and b["options"]["temperature"] == 0
    assert "tools" not in b  # the model gets no tools
    assert p.calls == 1


async def test_ollama_retries_once_then_succeeds():
    n = {"i": 0}

    def h(req):
        n["i"] += 1
        if n["i"] == 1:
            raise httpx.ReadTimeout("slow", request=req)
        return httpx.Response(200, json={"message": {"content": json.dumps(GOOD)}})

    p = OllamaProvider(model="m", transport=transport(h))
    assert await p.generate(system="s", user="u", schema=NarrativeOut) is not None
    assert p.calls == 2 and p.failures == ["attempt1:ReadTimeout"]


async def test_ollama_falls_back_to_none_after_timeout_twice():
    def h(req):
        raise httpx.ReadTimeout("slow", request=req)

    p = OllamaProvider(model="m", transport=transport(h))
    assert await p.generate(system="s", user="u", schema=NarrativeOut) is None
    assert p.calls == 2  # exactly one retry


@pytest.mark.parametrize(
    "content", ["not json", json.dumps({"summary": "x", "evil_field": 1}), json.dumps({"hypotheses": []})]
)
async def test_ollama_invalid_output_returns_none(content):
    p = OllamaProvider(
        model="m", transport=transport(lambda r: httpx.Response(200, json={"message": {"content": content}}))
    )
    assert await p.generate(system="s", user="u", schema=NarrativeOut) is None


async def test_ollama_http_500_returns_none():
    p = OllamaProvider(model="m", transport=transport(lambda r: httpx.Response(500, text="boom")))
    assert await p.generate(system="s", user="u", schema=NarrativeOut) is None


async def test_resolve_default_is_none():
    p = await resolve_provider({})
    assert isinstance(p, NoneProvider) and p.label == "none"


async def test_resolve_ollama_healthy():
    t = transport(lambda r: httpx.Response(200, json={"models": [{"name": "qwen2.5:7b-instruct"}]}))
    p = await resolve_provider({"AGENTSHIELD_LLM": "ollama"}, transport=t)
    assert isinstance(p, OllamaProvider) and p.label == "ollama:qwen2.5:7b-instruct"


async def test_resolve_downgrades_when_model_not_pulled():
    t = transport(lambda r: httpx.Response(200, json={"models": []}))  # the real state of this laptop
    p = await resolve_provider({"AGENTSHIELD_LLM": "ollama", "LLM_MODEL": "llama3.1:8b"}, transport=t)
    assert isinstance(p, NoneProvider) and "not pulled" in p.label


async def test_resolve_downgrades_when_daemon_down():
    def h(req):
        raise httpx.ConnectError("refused", request=req)

    p = await resolve_provider(
        {"AGENTSHIELD_LLM": "ollama", "OLLAMA_BASE_URL": "http://127.0.0.1:1"}, transport=transport(h)
    )
    assert isinstance(p, NoneProvider) and "unreachable" in p.label


async def test_unknown_provider_value_downgrades():
    p = await resolve_provider({"AGENTSHIELD_LLM": "openai"})
    assert isinstance(p, NoneProvider)
