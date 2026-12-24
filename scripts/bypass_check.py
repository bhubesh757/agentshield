"""Bypass check (owner: kenji). Runs inside the compose `bypass-check` service on the EDGE network,
i.e. where an agent lives. Proves the protected tool server and the database are unreachable
except through the gateway.

Exit 0 only if:
  - positive control: the gateway (api:8000/health) IS reachable (so a failure below is real isolation,
    not a broken network), and
  - mock-mcp:9100 and postgres:5432 can neither be resolved nor connected to.
Standard library only.
"""

from __future__ import annotations

import socket
import sys
import urllib.request

GATEWAY = "http://api:8000/health"
FORBIDDEN = [("mock-mcp", 9100), ("postgres", 5432)]


def reachable(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS does not resolve ({exc.strerror})"
    last = "no addresses"
    for family, socktype, proto, _, addr in infos:
        s = socket.socket(family, socktype, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            return True, f"TCP connect to {addr} succeeded"
        except OSError as exc:
            last = f"resolves to {addr} but connect failed ({exc})"
        finally:
            s.close()
    return False, last


def main() -> int:
    ok = True
    try:
        with urllib.request.urlopen(GATEWAY, timeout=5) as r:
            print(f"PASS positive control: {GATEWAY} -> HTTP {r.status}")
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL positive control: gateway not reachable from edge ({exc}); check is inconclusive")
        ok = False
    for host, port in FORBIDDEN:
        hit, why = reachable(host, port)
        if hit:
            print(f"FAIL BYPASS: {host}:{port} reachable from the agent network: {why}")
            ok = False
        else:
            print(f"PASS isolation: {host}:{port} not reachable: {why}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
