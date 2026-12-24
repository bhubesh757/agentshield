# AgentShield runbook

Owner: kenji (SRE). Applies to the compose deployment; the commands assume the repo root.

SLOs (P0-003): decision latency p99 < 50 ms (excluding upstream tool time and approval wait); fail-closed correctness 100% (a failure never returns ALLOW); audit write success 100% for executed calls. Alerts live in `ops/prometheus/alerts.yml`, and the dashboard is Grafana "AgentShield Gateway" (`--profile observability`, http://127.0.0.1:3000).

General first steps:

```bash
docker compose ps
curl -s http://127.0.0.1:8000/health ; curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/ready
docker compose logs --since 15m api | grep -E '"level": "(error|warning)"'
curl -s http://127.0.0.1:8000/metrics | grep -E '^agentshield_(fail_closed|audit_write_failures|approvals)_total'
```

Every API response carries `X-Correlation-ID`. Search the logs for it to follow a single request: `docker compose logs api | grep <id>`.

## Fail closed: Postgres down

**Expected behaviour, by design.** The gateway writes the audit record before it executes anything. When Postgres is unreachable, every `evaluate`/`execute` returns DENY or a 503 error with a fail-closed finding (for example `DB_UNAVAILABLE`). No tool call runs, and there is no bypass switch. `/ready` returns 503, and `/health` stays 200 (the process is alive). The dashboard shows a degraded state.

Signals: `FailClosedSpike` alert; `agentshield_fail_closed_total{reason="DB_UNAVAILABLE"}` rising; api logs show connection errors; `docker compose ps` shows postgres as unhealthy or exited.

Steps:
1. `docker compose ps postgres` and `docker compose logs --tail 100 postgres`.
2. Disk full is the most likely cause on laptops: `docker system df`, and `df -h` on the host. Postgres stops accepting writes when its volume is full.
3. Restart: `docker compose restart postgres`, then wait until it is healthy. The api reconnects on its own, and `/ready` should return 200 again.
4. If the data directory is corrupt, **do not** run `down -v` in any environment that holds real audit data. Restore from the last `pg_dump`, then run `migrate`.
5. Afterwards, confirm that no ALLOW decisions were recorded during the outage window (fail-closed correctness): `GET /v1/audit-events?decision=ALLOW&since=<start>&until=<end>` should be empty. If not, it is a P0 incident.

Do not "temporarily allow" traffic to get past an outage. That breaks the core guarantee.

## Audit write failures

Signal: the `AuditWriteFailure` alert fires on any increase of `agentshield_audit_write_failures_total`. The SLO is 100%, so a single failure is an incident.

Meaning: the gateway could not append to `audit_events`, so it refused to execute the call (write-ahead audit). Agents see errors; nothing executed unaudited.

Steps:
1. Find the failing requests: `docker compose logs api | grep -i audit` and note the correlation ids.
2. Common causes:
   - Postgres down or full (see above).
   - Permission error: a migration revoked INSERT for the app role, or the api is connecting as the wrong role. Check with `docker compose exec postgres psql -U agentshield_owner -d agentshield -c '\dp audit_events'`. The app role needs INSERT and SELECT, and must **never** have UPDATE or DELETE.
   - The hash-chain advisory lock timed out under load. Check for long transactions with `SELECT pid, state, now()-xact_start FROM pg_stat_activity ORDER BY 3 DESC;`.
   - The immutability trigger fired: some code path tried to UPDATE or DELETE an audit row. That is a bug, so escalate to meera.
3. After the fix, run the chain verification `GET /v1/audit-events/verify` (admin) and expect `ok: true`. If `first_bad_seq` is set, treat it as possible tampering. Preserve the volume (no `down -v`), take a `pg_dump`, and escalate.

## Rotating JWT_SECRET

Effect: every issued token (user and agent) becomes invalid immediately. Users have to log in again, and agents need new tokens from `POST /v1/auth/agent-token`.

1. Generate a new secret: `python3 -c 'import secrets; print(secrets.token_urlsafe(48))'`.
2. Replace `JWT_SECRET` in `.env` (or in the secret manager).
3. `docker compose up -d api migrate` (this recreates the api with the new environment; migrate is a no-op when already at head).
4. Verify: an old token gets 401, and a new login works. Re-issue agent tokens and update the demo agent and any other agents.
5. Rotate right away if the secret was ever logged, committed or shared. gitleaks in CI should have caught a commit, but check the history anyway.

There is no dual-key rollover in the MVP (HS256 single key), so expect a short spike of 401 errors. A future OIDC/JWKS setup will support overlapping keys.

## Rotating MOCK_MCP_TOKEN

The token is shared by `api` (through `MCP_UPSTREAMS`) and `mock-mcp` only. A mismatch makes every tool execution fail, and the gateway reports an upstream error. Execution stops; nothing is allowed through without the token.

1. New value: `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. Put it in `.env` in **both** places: `MOCK_MCP_TOKEN=` and the `"token"` of the `mock` entry in `MCP_UPSTREAMS` (D-024). Check with `python3 scripts/check_compose.py --env-file .env`, which fails if the two differ.
2. Recreate both services together: `docker compose up -d mock-mcp api`. Expect a few seconds of failed executions while they restart.
3. Verify by running `docker compose --profile demo run --rm demo-agent --scenarios A`. Scenario A should execute.
4. Confirm that no other service holds the token: `python3 scripts/check_compose.py --env-file .env`.

## Approval queue stuck

Symptoms: approvals stay `pending`, approvers cannot approve, or an approved action never executes.

Checks, in order:
1. **Expired, not stuck:** approvals expire after their TTL (default 300 s, POL-002 uses 15 min). Expired items cannot be approved; the agent has to re-request. The dashboard countdown uses `server_now`, so check the host clock as well.
2. **Approver cannot approve:** `403 STEP_UP_REQUIRED` means the approver must step up (`POST /v1/auth/step-up`, valid for 5 min). `403 SELF_APPROVAL` means the requester tried to approve their own action, so a different approver is needed. `409 HASH_MISMATCH` means the action changed after the page loaded, so reload and review again.
3. **Approved but execution refused:** `409 ACTION_MODIFIED` means the agent changed the arguments (by design, a new approval is required). `APPROVAL_REPLAY` means it was already consumed once. `APPROVAL_EXPIRED` means it expired before execution. A DENY can also come from the policy being re-evaluated at execute time after a bundle change.
4. **Nothing updates in the UI:** the SSE stream may be down. The dashboard shows "live paused" and polls every 10 s. Check `docker compose logs dashboard` and make sure the nginx `/v1/events/stream` location is unbuffered.
5. **Database:** list pending items with `docker compose exec postgres psql -U agentshield_owner -d agentshield -c "select id, status, expires_at, now() from approval_requests where status='pending' order by created_at"`. If rows are past `expires_at` but still `pending`, the lazy expiry on read has not run yet. That is harmless, because the state machine treats them as expired. **Never** UPDATE approval rows by hand: it bypasses the audit trail and the hash binding.

Metrics: `agentshield_approvals_total{state=...}`. A rising `replay_blocked` count points to a misbehaving agent; investigate it through the audit trail.
