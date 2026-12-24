"""Operator-configured MCP upstreams (D-024).

Tenant admins can register MCP servers, but the gateway only ever talks to URLs under an
upstream the OPERATOR configured (env MCP_UPSTREAMS), and only with that upstream's token.
A URL that matches no upstream, or that resolves to a loopback / private / link-local address
while the upstream does not set allow_private, is refused (UPSTREAM_NOT_ALLOWED) and never
contacted. Residual risk: DNS can change between our check and httpx's own lookup (rebinding);
the url_prefix allowlist still bounds where the token can go.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

DEV_UPSTREAM_REF = "mock"


class UpstreamNotAllowed(Exception):
    """The URL is not under an allowed upstream (or resolves to a blocked address)."""


@dataclass(frozen=True)
class Upstream:
    ref: str
    url_prefix: str
    token: str = ""
    allow_private: bool = False

    def __repr__(self) -> str:  # never print the token
        return f"Upstream(ref={self.ref!r}, url_prefix={self.url_prefix!r}, allow_private={self.allow_private})"


@dataclass(frozen=True)
class _Url:
    scheme: str
    host: str
    port: int
    path: str


def _split(url: str) -> _Url:
    if not isinstance(url, str) or len(url) > 500 or any(c in url for c in "\\ \t\r\n"):
        raise UpstreamNotAllowed("malformed URL")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise UpstreamNotAllowed("URL must be http(s) with a host")
    if p.username is not None or p.password is not None or "@" in p.netloc:
        raise UpstreamNotAllowed("credentials in URL are not allowed")
    if p.fragment:
        raise UpstreamNotAllowed("fragment not allowed")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        raise UpstreamNotAllowed("bad port") from None
    path = p.path or "/"
    segments = unquote(path).split("/")
    if any(seg in (".", "..") for seg in segments) or "%2f" in path.lower() or "%5c" in path.lower():
        raise UpstreamNotAllowed("path traversal not allowed")
    return _Url(p.scheme, p.hostname.lower().rstrip("."), port, path)


def _under(prefix: _Url, url: _Url) -> bool:
    if (prefix.scheme, prefix.host, prefix.port) != (url.scheme, url.host, url.port):
        return False
    base = prefix.path.rstrip("/")
    return base == "" or url.path == base or url.path.startswith(base + "/")


def parse_upstreams(settings: Any) -> list[Upstream]:
    raw = getattr(settings, "MCP_UPSTREAMS", None)
    if not raw:
        if getattr(settings, "is_dev", False):
            return [Upstream(DEV_UPSTREAM_REF, settings.MOCK_MCP_BASE_URL.rstrip("/"), settings.MOCK_MCP_TOKEN, True)]
        return []
    try:
        items = json.loads(raw)
    except ValueError:
        raise ValueError("MCP_UPSTREAMS must be a JSON list") from None
    if not isinstance(items, list):
        raise ValueError("MCP_UPSTREAMS must be a JSON list")  # noqa: TRY004 - pydantic wants ValueError
    out: list[Upstream] = []
    refs: set[str] = set()
    for it in items:
        if not isinstance(it, dict) or not isinstance(it.get("ref"), str) or not isinstance(it.get("url_prefix"), str):
            raise ValueError("each MCP_UPSTREAMS entry needs string ref and url_prefix")  # noqa: TRY004
        if it["ref"] in refs:
            raise ValueError("duplicate MCP_UPSTREAMS ref")
        try:
            _split(it["url_prefix"])
        except UpstreamNotAllowed:
            raise ValueError("MCP_UPSTREAMS url_prefix is not a valid http(s) URL") from None
        refs.add(it["ref"])
        out.append(Upstream(it["ref"], it["url_prefix"].rstrip("/"), str(it.get("token") or ""),
                            it.get("allow_private") is True))
    return out


def match_upstream(upstreams: list[Upstream], url: str, ref: str | None = None) -> Upstream:
    """Pure check: the upstream (by ref if given, else longest matching prefix) that covers url."""
    u = _split(url)
    candidates = [up for up in upstreams if ref is None or up.ref == ref]
    if ref is not None and not candidates:
        raise UpstreamNotAllowed("unknown upstream ref")
    hits = [up for up in candidates if _under(_split(up.url_prefix), u)]
    if not hits:
        raise UpstreamNotAllowed("URL is not under an allowed upstream prefix")
    return max(hits, key=lambda up: len(up.url_prefix))


def _blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_global or ip.is_multicast


async def check_destination(upstream: Upstream, url: str) -> None:
    """Resolve the host; refuse loopback/RFC1918/link-local/reserved unless allow_private."""
    if upstream.allow_private:
        return
    host = _split(url).host
    try:
        addrs = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        try:
            infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None), timeout=5)
        except Exception:  # noqa: BLE001 - unresolvable -> fail closed
            raise UpstreamNotAllowed("host does not resolve") from None
        addrs = []
        for info in infos:
            try:
                addrs.append(ipaddress.ip_address(info[4][0].split("%")[0]))
            except ValueError:
                raise UpstreamNotAllowed("unparseable address") from None
    if not addrs or any(_blocked(a) for a in addrs):
        raise UpstreamNotAllowed("host resolves to a private, loopback or link-local address")


async def resolve_for_call(upstreams: list[Upstream], url: str, ref: str | None) -> Upstream:
    up = match_upstream(upstreams, url, ref)
    await check_destination(up, url)
    return up
