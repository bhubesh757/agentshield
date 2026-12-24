"""LLM provider abstraction (D-010).

* ``NoneProvider`` is the default (AGENTSHIELD_LLM=none): ``generate`` returns None and every
  node uses its deterministic template.
* ``OllamaProvider`` talks to a local Ollama over plain httpx: POST /api/chat with a JSON-schema
  ``format``, temperature 0, connect 2 s / read 60 s, exactly one retry, then None.
  ``resolve_provider`` health-checks it (GET /api/tags, model present) and downgrades to
  NoneProvider when the daemon is down or the model is not pulled.

The provider has NO tool interface: it can only return text that validates against the schema it
was given. Its output is always grounded in code before use and never reaches the policy engine.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from typing import Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

log = logging.getLogger(__name__)
M = TypeVar("M", bound=BaseModel)

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5:7b-instruct"


class LLMProvider(Protocol):
    name: str

    async def generate(
        self, *, system: str, user: str, schema: type[M], timeout_s: float = 60.0, max_tokens: int = 1000
    ) -> M | None: ...


@dataclass
class NoneProvider:
    reason: str = "AGENTSHIELD_LLM=none"
    name: str = "none"

    async def generate(
        self, *, system: str, user: str, schema: type[M], timeout_s: float = 60.0, max_tokens: int = 1000
    ) -> M | None:
        return None

    @property
    def label(self) -> str:
        return "none" if self.reason == "AGENTSHIELD_LLM=none" else f"none ({self.reason})"


class OllamaProvider:
    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_MODEL,
        transport: httpx.AsyncBaseTransport | None = None,
        connect_timeout_s: float = 2.0,
        read_timeout_s: float = 60.0,
        retries: int = 1,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._transport = transport
        self._connect = connect_timeout_s
        self._read = read_timeout_s
        self.retries = retries
        self.name = "ollama"
        self.calls = 0
        self.failures: list[str] = []

    @property
    def label(self) -> str:
        return f"ollama:{self.model}"

    def _client(self, read_timeout_s: float) -> httpx.AsyncClient:
        timeout = httpx.Timeout(connect=self._connect, read=read_timeout_s, write=10.0, pool=self._connect)
        return httpx.AsyncClient(base_url=self.base_url, timeout=timeout, transport=self._transport)

    async def health_check(self) -> tuple[bool, str]:
        try:
            async with self._client(5.0) as c:
                r = await c.get("/api/tags")
                r.raise_for_status()
                names = {m.get("name") for m in r.json().get("models", [])}
        except (httpx.HTTPError, ValueError) as e:
            return False, f"ollama unreachable: {type(e).__name__}"
        if self.model not in names and f"{self.model}:latest" not in names:
            return False, f"model {self.model} not pulled"
        return True, "ok"

    async def generate(
        self, *, system: str, user: str, schema: type[M], timeout_s: float = 60.0, max_tokens: int = 1000
    ) -> M | None:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "format": schema.model_json_schema(),
            "stream": False,
            "options": {"temperature": 0, "num_predict": max_tokens},
        }
        read = min(timeout_s, self._read)
        for attempt in range(self.retries + 1):
            self.calls += 1
            try:
                async with self._client(read) as c:
                    r = await c.post("/api/chat", json=body)
                    r.raise_for_status()
                    content = r.json()["message"]["content"]
                return schema.model_validate_json(content)
            except (
                httpx.HTTPError,
                KeyError,
                TypeError,
                ValueError,
                ValidationError,
                json.JSONDecodeError,
            ) as e:
                self.failures.append(f"attempt{attempt + 1}:{type(e).__name__}")
                log.warning("ollama generate failed (attempt %s): %s", attempt + 1, type(e).__name__)
        return None


async def resolve_provider(
    env: dict[str, str] | None = None, transport: httpx.AsyncBaseTransport | None = None
) -> NoneProvider | OllamaProvider:
    env = dict(os.environ) if env is None else env
    choice = env.get("AGENTSHIELD_LLM", "none").strip().lower()
    if choice in ("", "none"):
        return NoneProvider()
    if choice != "ollama":
        return NoneProvider(reason=f"unknown AGENTSHIELD_LLM={choice!r}")
    p = OllamaProvider(
        base_url=env.get("OLLAMA_BASE_URL")
        or env.get("OLLAMA_URL")
        or DEFAULT_OLLAMA_URL,  # OLLAMA_URL: compose name
        model=env.get("LLM_MODEL") or env.get("OLLAMA_MODEL") or DEFAULT_MODEL,
        transport=transport,
    )
    ok, why = await p.health_check()
    if not ok:
        log.warning("LLM provider downgraded to none: %s", why)
        return NoneProvider(reason=why)
    return p


def provider_label(p: object) -> str:
    return getattr(p, "label", getattr(p, "name", "unknown"))
