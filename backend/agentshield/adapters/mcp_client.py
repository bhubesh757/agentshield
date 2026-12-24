"""Minimal MCP client: JSON-RPC 2.0 over HTTP POST (initialize, tools/list, tools/call).

Only the gateway holds the bearer token for protected MCP servers. Every failure raises
McpError so callers fail closed. Tool outputs are untrusted data; callers scan + redact them.
"""

from __future__ import annotations

import asyncio
import itertools
import json
from typing import Any

import httpx

PROTOCOL_VERSION = "2025-06-18"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_ids = itertools.count(1)


class McpError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class McpClient:
    def __init__(self, http: httpx.AsyncClient, token: str, timeout: float = 10.0) -> None:
        self.http = http
        self.token = token
        self.timeout = timeout

    def with_token(self, token: str) -> McpClient:
        """Same connection pool, a different upstream credential (D-024: one token per upstream)."""
        return McpClient(self.http, token, self.timeout)

    def _headers(self, correlation_id: str | None) -> dict[str, str]:
        h = {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
             "Accept": "application/json", "MCP-Protocol-Version": PROTOCOL_VERSION}
        if correlation_id:
            h["X-Request-ID"] = correlation_id
        return h

    async def _rpc(self, url: str, method: str, params: dict[str, Any] | None, correlation_id: str | None,
                   notify: bool = False) -> Any:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            msg["id"] = next(_ids)
        try:
            # D-031: one total deadline for connect + send + the whole streamed body (not per read).
            async with asyncio.timeout(self.timeout):
                status, raw = await self._post_capped(url, msg, correlation_id)
        except TimeoutError:
            raise McpError("UPSTREAM_TIMEOUT", "MCP server timed out") from None
        except httpx.TimeoutException:
            raise McpError("UPSTREAM_TIMEOUT", "MCP server timed out") from None
        except httpx.HTTPError as exc:
            raise McpError("UPSTREAM_UNAVAILABLE", f"MCP server unreachable ({type(exc).__name__})") from None
        if notify:
            return None
        if status != 200:
            raise McpError("UPSTREAM_ERROR", f"MCP server returned HTTP {status}")
        try:
            body = json.loads(raw)
        except ValueError:
            raise McpError("UPSTREAM_ERROR", "MCP response is not JSON") from None
        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or body.get("id") != msg["id"]:
            raise McpError("UPSTREAM_ERROR", "Malformed JSON-RPC response")
        if "error" in body:
            err = body["error"] if isinstance(body["error"], dict) else {}
            raise McpError("UPSTREAM_RPC_ERROR", f"MCP error {err.get('code')}")
        return body.get("result")

    async def _post_capped(self, url: str, msg: dict[str, Any], correlation_id: str | None) -> tuple[int, bytes]:
        """Stream the response and stop reading at MAX_RESPONSE_BYTES (never buffer an unbounded body)."""
        async with self.http.stream("POST", url, json=msg, headers=self._headers(correlation_id),
                                    timeout=self.timeout) as resp:
            if resp.status_code != 200:
                return resp.status_code, b""
            declared = resp.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > MAX_RESPONSE_BYTES:
                raise McpError("UPSTREAM_ERROR", "MCP response too large")
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > MAX_RESPONSE_BYTES:
                    raise McpError("UPSTREAM_ERROR", "MCP response too large")
            return resp.status_code, bytes(buf)

    async def initialize(self, url: str, correlation_id: str | None = None) -> dict[str, Any]:
        result = await self._rpc(url, "initialize", {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "agentshield-gateway", "version": "0.1.0"},
        }, correlation_id)
        await self._rpc(url, "notifications/initialized", None, correlation_id, notify=True)
        return result if isinstance(result, dict) else {}

    async def list_tools(self, url: str, correlation_id: str | None = None, max_pages: int = 20) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        for _ in range(max_pages):
            result = await self._rpc(url, "tools/list", {"cursor": cursor} if cursor else {}, correlation_id)
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                raise McpError("UPSTREAM_ERROR", "tools/list returned no tool list")
            tools.extend(t for t in result["tools"] if isinstance(t, dict) and isinstance(t.get("name"), str))
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    async def call_tool(self, url: str, name: str, arguments: dict[str, Any],
                        correlation_id: str | None = None) -> dict[str, Any]:
        result = await self._rpc(url, "tools/call", {"name": name, "arguments": arguments}, correlation_id)
        if not isinstance(result, dict) or not isinstance(result.get("content", []), list):
            raise McpError("UPSTREAM_ERROR", "tools/call returned a malformed result")
        return {"content": result.get("content", []), "is_error": bool(result.get("isError", False))}
