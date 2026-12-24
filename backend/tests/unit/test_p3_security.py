"""P3 regression tests (reviewer P3-SEC-1) that need no database: each reproduces the exploit and
asserts it now fails. Integration counterparts live in tests/integration/test_p3_security.py."""

from __future__ import annotations

import asyncio
import json
import uuid

import httpx
import pytest

from agentshield.adapters.mcp_client import MAX_RESPONSE_BYTES, McpClient, McpError
from agentshield.adapters.upstreams import (
    Upstream,
    UpstreamNotAllowed,
    check_destination,
    match_upstream,
    parse_upstreams,
)
from agentshield.config import Settings
from agentshield.gateway.pipeline import decide
from agentshield.policy.engine import evaluate, load_bundle
from agentshield.policy.lint import lint_bundle
from agentshield.policy.models import PolicyContext

UP = [Upstream("mock", "http://mock-mcp.test", "tok-mock", True),
      Upstream("prod", "https://mcp.example.com/tenant-a", "tok-prod", False)]


# ---------------------------------------------------------------- H-1 / D-024
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:9911/mcp",                     # reviewer's token-capture listener
    "http://169.254.169.254/latest/meta-data",       # cloud metadata
    "http://mock-mcp.test@evil.example/mcp",         # userinfo trick
    "http://mock-mcp.test.evil.example/mcp",         # suffix host trick
    "http://mock-mcp.test:8080/mcp",                 # other port
    "https://mock-mcp.test/mcp",                     # other scheme
    "https://mcp.example.com/tenant-ab/mcp",         # path-prefix boundary
    "https://mcp.example.com/tenant-a/../tenant-b",  # traversal
    "https://mcp.example.com/tenant-a/%2e%2e/x",
    "ftp://mock-mcp.test/mcp",
])
def test_h1_urls_outside_upstreams_refused(url):
    with pytest.raises(UpstreamNotAllowed):
        match_upstream(UP, url)


def test_h1_ref_must_cover_url_and_token_is_per_upstream():
    assert match_upstream(UP, "http://mock-mcp.test/projects/mcp").ref == "mock"
    assert match_upstream(UP, "https://mcp.example.com/tenant-a/mcp").token == "tok-prod"
    with pytest.raises(UpstreamNotAllowed):
        match_upstream(UP, "http://mock-mcp.test/projects/mcp", ref="prod")
    with pytest.raises(UpstreamNotAllowed):
        match_upstream(UP, "http://mock-mcp.test/projects/mcp", ref="nope")


@pytest.mark.parametrize("host", ["127.0.0.1", "10.1.2.3", "192.168.0.10", "172.16.5.5", "169.254.169.254",
                                  "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0", "localhost"])
async def test_h1_private_addresses_blocked_unless_allowed(host):
    up = Upstream("x", f"http://{host}:9000", "t", False)
    with pytest.raises(UpstreamNotAllowed):
        await check_destination(up, f"http://{host}:9000/mcp")
    await check_destination(Upstream("x", f"http://{host}:9000", "t", True), f"http://{host}:9000/mcp")


async def test_h1_public_literal_ip_allowed():
    await check_destination(Upstream("x", "http://8.8.8.8", "t", False), "http://8.8.8.8/mcp")


def test_h1_no_default_upstream_outside_dev_and_malformed_config_refused():
    s = Settings(APP_ENV="production", JWT_SECRET="x" * 40)
    assert parse_upstreams(s) == []
    with pytest.raises(ValueError):
        Settings(APP_ENV="production", JWT_SECRET="x" * 40, MCP_UPSTREAMS="{not json")
    s = Settings(APP_ENV="production", JWT_SECRET="x" * 40,
                 MCP_UPSTREAMS=json.dumps([{"ref": "a", "url_prefix": "https://a.example/mcp", "token": "secret-a"}]))
    ups = parse_upstreams(s)
    assert [u.ref for u in ups] == ["a"] and "secret-a" not in repr(ups)


async def test_h1_client_sends_only_the_given_upstream_token():
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.headers["authorization"])
        body = json.loads(req.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        base = McpClient(http, "", 5)
        await base.with_token("tok-prod").call_tool("https://mcp.example.com/tenant-a/mcp", "t", {})
    assert seen == ["Bearer tok-prod"]


# ---------------------------------------------------------------- M-2 / D-026, M-3 / D-027
BUNDLE = load_bundle("""
version: 1
name: p3
default: DENY
rules:
  - id: ALLOW-ANY
    effect: ALLOW
    subjects: ["*"]
    tools: [deploy]
    risk_tier: R1
  - id: APPROVE-PROD
    effect: REQUIRE_APPROVAL
    subjects: ["*"]
    tools: [deploy]
    resource_scope: {environment: [production]}
    risk_tier: R3
  - id: ALLOW-DEV-MAIL
    effect: ALLOW
    subjects: ["*"]
    tools: [mail]
    resource_scope: {environment: [dev]}
    risk_tier: R1
  - id: DENY-EXTERNAL
    effect: DENY
    subjects: ["*"]
    tools: [send]
    constraints:
      to: {suffix: "@evil.example"}
    risk_tier: R3
  - id: DENY-NOT-INTERNAL
    effect: DENY
    subjects: ["*"]
    tools: [send2]
    constraints:
      to: {not_suffix: "@acme.example"}
    risk_tier: R3
  - id: ALLOW-SEND
    effect: ALLOW
    subjects: ["*"]
    tools: [send, send2]
    risk_tier: R1
""")


def _ctx(tool, env=None, args=None):
    return PolicyContext(agent_name="a", tool_name=tool, tool_risk_tier="R1", environment=env,
                         arguments=args or {}, finding_codes=frozenset())


@pytest.mark.parametrize("env", [None, "PRODUCTION", "prod", "Production "])
def test_m2_missing_or_unknown_env_matches_env_scoped_approval(env):
    r = evaluate(BUNDLE, _ctx("deploy", env))
    assert r.decision == "REQUIRE_APPROVAL" and r.policy_ids[0] == "APPROVE-PROD"


def test_m2_known_env_still_scoped_and_unknown_env_never_matches_allow():
    assert evaluate(BUNDLE, _ctx("deploy", "staging")).decision == "ALLOW"
    assert evaluate(BUNDLE, _ctx("mail", "dev")).decision == "ALLOW"
    assert evaluate(BUNDLE, _ctx("mail", "DEV")).decision == "DENY"
    assert evaluate(BUNDLE, _ctx("mail", None)).decision == "DENY"


def test_m2_unknown_env_string_counts_as_production_write():
    tool = {"id": "t", "name": "deploy", "input_schema": {"type": "object"}, "risk_tier": "R3", "enabled": True,
            "review_status": "approved", "version": "1"}
    agent = {"id": "a", "name": "a", "allowed_tools": ["deploy"], "status": "active"}
    d = decide(BUNDLE, agent=agent, tool=tool, tenant={"id": str(uuid.uuid4()), "slug": "acme"},
               envelope={"tool_name": "deploy", "arguments": {"environment": "PRODUCTION"}})
    assert "PRODUCTION_WRITE" in d["finding_codes"] and d["decision"] != "ALLOW"


def test_m3_deny_lists_default_to_any():
    mixed = {"to": ["ok@acme.example", "x@evil.example"]}
    assert evaluate(BUNDLE, _ctx("send", args=mixed)).decision == "DENY"     # suffix, any
    assert evaluate(BUNDLE, _ctx("send2", args=mixed)).decision == "DENY"    # not_suffix, any (reviewer case)
    clean = {"to": ["ok@acme.example", "b@acme.example"]}
    assert evaluate(BUNDLE, _ctx("send", args=clean)).decision == "ALLOW"
    assert evaluate(BUNDLE, _ctx("send2", args=clean)).decision == "ALLOW"


def test_m3_allow_keeps_all_and_lint_warns_on_explicit_all_in_deny():
    b = load_bundle("""
version: 1
name: p3b
default: DENY
rules:
  - id: A
    effect: ALLOW
    subjects: ["*"]
    tools: [send]
    constraints: {to: {suffix: "@acme.example"}}
    risk_tier: R1
  - id: D
    effect: DENY
    subjects: ["*"]
    tools: [send]
    constraints: {to: {suffix: "@evil.example", match: all}}
    risk_tier: R3
""")
    assert evaluate(b, _ctx("send", args={"to": ["a@acme.example", "x@other.example"]})).decision == "DENY"
    assert any(f.code == "MATCH_ALL_ON_DENY" and f.rule_id == "D" for f in lint_bundle(b))


# ---------------------------------------------------------------- L-2 / D-030
def test_l2_canonical_arguments_are_what_gets_forwarded():
    from agentshield.gateway.service import canonical_arguments

    raw = {"key": "cafe\u0301", "n": 1.0}
    out = canonical_arguments(raw)
    assert out == {"key": "caf\u00e9", "n": 1} and isinstance(out["n"], int)


# ---------------------------------------------------------------- L-3 / D-031
async def test_l3_streamed_response_cap_stops_reading():
    produced = 0

    async def body():
        nonlocal produced
        for _ in range(64):
            produced += 256 * 1024
            yield b" " * (256 * 1024)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body())  # chunked, no content-length

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(McpError, match="too large"):
            await McpClient(http, "t", 5).call_tool("http://x/mcp", "t", {})
    assert produced <= MAX_RESPONSE_BYTES + 512 * 1024  # stopped near the cap, not after 16 MiB


async def test_l3_total_deadline_covers_slow_drip():
    async def body():
        for _ in range(100):
            await asyncio.sleep(0.05)  # each read is fast enough for a per-read timeout
            yield b" "

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body())

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        with pytest.raises(McpError) as ei:
            await McpClient(http, "t", 0.5).call_tool("http://x/mcp", "t", {})
    assert ei.value.code == "UPSTREAM_TIMEOUT" and loop.time() - t0 < 2


# ---------------------------------------------------------------- L-4 / D-032 (run_dev part)
def test_l4_run_dev_generates_random_secret():
    import run_dev
    from agentshield.config import DEV_JWT_SECRET

    a: dict[str, str] = {}
    b: dict[str, str] = {}
    assert run_dev.ensure_jwt_secret(a) and run_dev.ensure_jwt_secret(b)
    assert a["JWT_SECRET"] != b["JWT_SECRET"] and DEV_JWT_SECRET not in (a["JWT_SECRET"], b["JWT_SECRET"])
    assert len(a["JWT_SECRET"]) >= 32
    kept = {"JWT_SECRET": "operator-provided-secret-" + "y" * 20}
    assert not run_dev.ensure_jwt_secret(kept) and kept["JWT_SECRET"].startswith("operator-provided")


# ---------------------------------------------------------------- D-034 (Leo LEO-H08)
@pytest.mark.parametrize("zw", ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"])
def test_d034_format_char_split_tokens_detected(zw):
    from agentshield.detectors import secrets

    body = f"xoxb-{zw}123456789012-{zw}AbCdEfGhIjKlMnOp"
    findings = secrets.scan({"body": body}, "args")
    assert any(f.detector == "slack_token" for f in findings)
    red = secrets.redact({"body": body})["body"]
    assert "AbCdEfGhIjKlMnOp" not in red and "[REDACTED:slack_token]" in red


def test_d034_fullwidth_akia_detected_and_plain_text_untouched():
    from agentshield.detectors import secrets

    full = "".join(chr(ord(c) + 0xFEE0) for c in "AKIA" + "IOSFODNN7EXAMPLE")
    assert secrets.redact_text(full)[1] == ["aws_access_key"]
    assert secrets.redact_text("caf\u00e9 \u200b hello")[1] == []


def test_entropy_detector_ignores_long_file_paths():
    from agentshield.detectors import secrets

    for p in ("/Users/someone/Documents/2027/shieldio/backend/agentshield/gateway/service",
              "/private/tmp/claude501/s/116640201252/scratchpad/qa/canaryRun"):
        assert secrets.redact_text(p)[1] == [], p
    assert secrets.redact_text("token9Fq2Lk8ZpR4vXw7TbN3mHc6YdJ1sGe5A")[1]  # still catches real blobs
