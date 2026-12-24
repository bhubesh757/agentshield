"""Static compose policy check (owner: kenji). Needs the docker CLI but NOT a running daemon.

Reads `docker compose config --format json` for all profiles and asserts the isolation and
hardening rules from P0-003. Complements the runtime bypass-check service.

Usage: python3 scripts/check_compose.py [--env-file .env.example]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

ISOLATED = {"mock-mcp": {"tools"}, "postgres": {"data"}}
TOKEN_HOLDERS = {"api", "mock-mcp"}
UPSTREAM_HOLDERS = {"api"}  # MCP_UPSTREAMS carries upstream credentials (D-024)
UPSTREAM_KEYS = {"ref", "url_prefix", "token"}
DEV_SEED_REF = "mock"  # backend agentshield.adapters.upstreams.DEV_UPSTREAM_REF
INTERNAL_NETWORKS = {"data", "tools"}
ROOT_EXCEPTIONS = {"ollama"}  # upstream image runs as root; caps dropped, rootfs read-only


def load(env_file: str) -> dict:
    out = subprocess.run(
        ["docker", "compose", "--env-file", env_file, "--profile", "*", "config", "--format", "json"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


def default_app_env(env_file: str) -> str | None:
    """APP_ENV the api gets when the env file does not set it (D-032: must not be development)."""
    with open(env_file) as fh:
        lines = [ln for ln in fh if not ln.lstrip().startswith("APP_ENV=")]
    fd, tmp = tempfile.mkstemp(suffix=".env")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.writelines(lines)
        env = dict(os.environ)
        env.pop("APP_ENV", None)
        out = subprocess.run(
            ["docker", "compose", "--env-file", tmp, "config", "--format", "json"],
            check=True, capture_output=True, text=True, env=env,
        ).stdout
        return json.loads(out)["services"]["api"]["environment"].get("APP_ENV")
    finally:
        os.unlink(tmp)


def check_upstreams(services: dict, errors: list[str]) -> None:
    raw = (services["api"].get("environment") or {}).get("MCP_UPSTREAMS")
    if not raw:
        errors.append("api must receive MCP_UPSTREAMS (D-024)")
        return
    try:
        ups = json.loads(raw)
    except ValueError as exc:
        errors.append(f"MCP_UPSTREAMS is not valid JSON ({exc.msg})")
        return
    if not isinstance(ups, list) or not ups:
        errors.append("MCP_UPSTREAMS must be a non-empty JSON list")
        return
    mock_token = (services["mock-mcp"].get("environment") or {}).get("MOCK_MCP_TOKEN")
    refs = set()
    for i, u in enumerate(ups):
        if not isinstance(u, dict) or not UPSTREAM_KEYS <= set(u):
            errors.append(f"MCP_UPSTREAMS[{i}] needs keys {sorted(UPSTREAM_KEYS)}")
            continue
        if u["ref"] in refs:
            errors.append(f"MCP_UPSTREAMS ref {u['ref']!r} is duplicated")
        refs.add(u["ref"])
        prefix = str(u["url_prefix"])
        if not prefix.startswith(("http://", "https://")) or not prefix.endswith("/"):
            errors.append(f"MCP_UPSTREAMS[{i}].url_prefix must be http(s) and end with '/' (got {prefix!r})")
        if prefix.startswith("http://mock-mcp:") and u["token"] != mock_token:
            errors.append(f"MCP_UPSTREAMS[{i}].token does not match mock-mcp MOCK_MCP_TOKEN")
        if prefix.startswith("http://mock-mcp:") and u["ref"] != DEV_SEED_REF:
            errors.append(f"MCP_UPSTREAMS[{i}].ref must be {DEV_SEED_REF!r} (seeded servers carry that ref)")
    urls = {n: (services[n].get("environment") or {}).get("MOCK_MCP_URL") for n in ("api", "migrate")}
    if urls["api"] != urls["migrate"]:
        errors.append(f"MOCK_MCP_URL differs between api and migrate: {urls}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env-file", default=".env.example")
    env_file = ap.parse_args().env_file
    cfg = load(env_file)
    services: dict = cfg["services"]
    errors: list[str] = []

    dflt = default_app_env(env_file)
    if dflt == "development":
        errors.append("APP_ENV defaults to development when unset; the default must be production (D-032)")
    check_upstreams(services, errors)

    for net in INTERNAL_NETWORKS:
        if not cfg["networks"].get(net, {}).get("internal"):
            errors.append(f"network {net} must be internal: true")

    for name, nets in ISOLATED.items():
        svc = services[name]
        if set(svc.get("networks", {})) != nets:
            errors.append(f"{name} networks {sorted(svc.get('networks', {}))} != {sorted(nets)}")
        if svc.get("ports"):
            errors.append(f"{name} must not publish ports")

    for name, svc in services.items():
        for p in svc.get("ports", []) or []:
            if p.get("host_ip") != "127.0.0.1":
                errors.append(f"{name} publishes {p.get('published')} on {p.get('host_ip') or '0.0.0.0'}")
        env = svc.get("environment") or {}
        if "MOCK_MCP_TOKEN" in env and name not in TOKEN_HOLDERS:
            errors.append(f"{name} must not receive MOCK_MCP_TOKEN")
        if "MCP_UPSTREAMS" in env and name not in UPSTREAM_HOLDERS:
            errors.append(f"{name} must not receive MCP_UPSTREAMS")
        if name not in ("migrate", "api") and any(k.endswith("DATABASE_URL") for k in env):
            errors.append(f"{name} must not receive a DATABASE_URL")
        for v in svc.get("volumes", []) or []:
            if "docker.sock" in str(v.get("source", "")):
                errors.append(f"{name} mounts docker.sock")
        if svc.get("privileged"):
            errors.append(f"{name} is privileged")
        if svc.get("cap_drop") != ["ALL"]:
            errors.append(f"{name} must cap_drop ALL")
        if not svc.get("read_only"):
            errors.append(f"{name} must be read_only")
        if "no-new-privileges:true" not in (svc.get("security_opt") or []):
            errors.append(f"{name} must set no-new-privileges")
        if not svc.get("mem_limit"):
            errors.append(f"{name} needs mem_limit")
        if svc.get("network_mode") == "host":
            errors.append(f"{name} uses host networking")

    for agent in ("demo-agent", "bypass-check"):
        if set(services[agent].get("networks", {})) != {"edge"}:
            errors.append(f"{agent} must be on the edge network only")

    for e in errors:
        print("FAIL", e)
    app_env = (services["api"].get("environment") or {}).get("APP_ENV")
    print(f"api APP_ENV from {env_file}: {app_env}; default when unset: {dflt}")
    print(f"checked {len(services)} services: {'PASS' if not errors else 'FAIL'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
