"""Record read-only API responses from a running local AgentShield into a JSON
fixture for the static GitHub Pages demo (dashboard built with VITE_DEMO=1).

Only GET responses are recorded. No tokens or passwords are written. The data is
the synthetic seed plus whatever demo/demo_agent.py produced.

Usage:  python scripts/record_demo_fixtures.py [--base-url http://127.0.0.1:8000]
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from urllib.parse import urlencode

import httpx

ROLES = {"admin": "admin@acme.example", "approver": "approver@acme.example", "analyst": "analyst@acme.example"}
OUT = Path(__file__).resolve().parent.parent / "dashboard" / "src" / "demo" / "fixtures.json"


def key(path: str, query: dict | None = None) -> str:
    q = {k: str(v) for k, v in (query or {}).items() if v not in (None, "")}
    return path + ("?" + urlencode(sorted(q.items())) if q else "")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", default="http://127.0.0.1:8000")
    p.add_argument("--password", default=os.environ.get("DEV_SEED_PASSWORD", "agentshield-dev"))
    a = p.parse_args()
    c = httpx.Client(base_url=a.base_url, timeout=30)

    def login(email: str) -> dict:
        r = c.post("/v1/auth/login", json={"email": email, "password": a.password})
        r.raise_for_status()
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    # Make sure the investigation and evaluation pages have something to show.
    admin = login(ROLES["admin"])
    analyst = login(ROLES["analyst"])
    if not c.get("/v1/investigations", headers=analyst).json().get("items"):
        c.post("/v1/investigations", headers=analyst,
               json={"question": "Why was the production deploy held for approval?", "scope": {}})
    if not c.get("/v1/evaluations", headers=admin).json().get("items"):
        pols = c.get("/v1/policies", headers=admin, params={"limit": 100}).json()["items"]
        active = next((x for x in pols if x.get("status") == "active"), pols[0])
        for ds in ("tool_call_cases", "prompt_injection_cases"):
            c.post("/v1/evaluations", headers=admin, json={"policy_bundle_id": active["id"], "dataset": ds})
    time.sleep(4)  # let background runs finish

    out: dict[str, dict] = {"users": {}, "responses": {}}
    for role, email in ROLES.items():
        h = login(email)
        resp: dict[str, object] = {}

        def get(path: str, query: dict | None = None) -> object | None:
            r = c.get(path, headers=h, params={k: v for k, v in (query or {}).items() if v not in (None, "")})
            if r.status_code == 200:
                resp[key(path, query)] = r.json()
                return r.json()
            resp[key(path, query)] = {"__status": r.status_code, "body": r.json() if r.content else None}
            return None

        me = get("/v1/me")
        out["users"][email] = me
        get("/health")
        get("/ready")
        get("/v1/settings")
        get("/v1/graph")
        get("/v1/audit-events/verify")
        for w in ("1h", "24h", "7d", "30d"):
            get("/v1/stats/overview", {"window": w})
        for st in (None, "pending", "approved", "denied", "consumed", "expired"):
            lst = get("/v1/approvals", {"status": st, "limit": 100})
            for it in (lst or {}).get("items", []) if st is None else []:
                get(f"/v1/approvals/{it['id']}")
        aud = get("/v1/audit-events", {"limit": 100})
        for it in (aud or {}).get("items", []):
            get(f"/v1/audit-events/{it['id']}")
        for coll in ("agents", "tools", "mcp-servers", "policies", "investigations", "evaluations"):
            lst = get(f"/v1/{coll}", {"limit": 100})
            if coll == "mcp-servers":
                continue
            for it in (lst or {}).get("items", []):
                get(f"/v1/{coll}/{it['id']}")
        out["responses"][role] = resp
        print(f"{role}: {len(resp)} responses")

    out["recorded_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, separators=(",", ":")))
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
