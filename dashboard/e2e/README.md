# Dashboard e2e (Playwright)

**These specs need the real stack running.** They do not mock the API.

1. Backend on :8000 with `APP_ENV=development`, migrated and seeded (demo identities from `docs/api-contract.md`), mock-mcp reachable by the API.
2. Dashboard: `npm run dev` (proxies `/v1`, `/health` to :8000) or compose nginx on :5173.
3. Once: `npx playwright install chromium`.
4. `E2E_PASSWORD=<DEV_SEED_PASSWORD> npm run e2e`

| Spec | Covers (P0-004 QA plan) |
|---|---|
| happy-path | scenario C: exact action + hash shown, step-up approve once, execute once, replay -> 409 APPROVAL_REPLAY |
| failure-approval-race | approval decided elsewhere while open -> 409 NOT_PENDING surfaced, controls disabled; HASH_MISMATCH |
| failure-degraded | SSE refused -> "Live paused" + 10 s polling; API down -> "API unreachable", no fake empty state |
| failure-rbac | analyst cannot decide (UI disabled + API 403); approver nav/page gating; STEP_UP_REQUIRED |
