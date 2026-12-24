# AgentShield deployment guide

Owner: kenji (SRE). Design: `team_logs/discussions.log` P0-003, decisions D-003, D-009, D-011, D-013, D-015, P1-HEAD-1.

AgentShield is self-hosted. There are two supported ways to run it on a laptop, and one direction for production.

| Path | Use it for | Network isolation (bypass control) |
|---|---|---|
| Local, no Docker (`make dev` / `scripts/dev.sh`) | day-to-day development | **None.** mock-mcp listens on 127.0.0.1:9100 and anything on the laptop can call it. |
| Docker Compose (`docker compose up`) | demo, integration, CI | **Yes.** Tools and database sit on internal networks that only the gateway joins. |

## 1. Local path (no Docker)

Requirements: Python 3.11, Node 20+ (Vite 8 needs >= 20.19), about 2 GB of free disk.

```bash
python3.11 -m venv backend/.venv
backend/.venv/bin/pip install -e "backend[dev]"
# dev.sh does not read .env (that file is compose config); export JWT_SECRET etc. in your shell to override
./scripts/dev.sh                # or: make dev
```

`scripts/dev.sh` starts three processes and stops all of them when you press Ctrl-C or when any one of them exits:

| Process | Command | URL |
|---|---|---|
| backend | `backend/run_dev.py` (starts a real PostgreSQL with `pgserver`, migrates, seeds, runs uvicorn) | http://127.0.0.1:8000 |
| mock-mcp | `backend/.venv/bin/uvicorn mock_mcp.app:app --host 127.0.0.1 --port 9100` (from the repo root) | http://127.0.0.1:9100 |
| dashboard | `npm run dev` in `dashboard/` (Vite proxies `/v1`, `/health`, `/ready` to :8000) | http://127.0.0.1:5173 |

Tests: `make test-unit` (no DB), `make test-integration` (real Postgres through pgserver, D-015; in CI a `postgres:16` service container through `AGENTSHIELD_TEST_DATABASE_URL`), `make test-obs`, `make test-mock`.

> On this machine `make` currently fails because the Xcode Command Line Tools are missing (`xcrun: error: invalid active developer path`). Run `xcode-select --install`, or run the commands listed in the `Makefile` directly.

## 2. Compose path

```bash
./scripts/gen-env.sh --demo      # .env (mode 600), random secrets, APP_ENV=development (explicit demo opt-in)
docker compose up -d --build --wait
open http://127.0.0.1:5173       # dashboard; API at http://127.0.0.1:8000
docker compose --profile demo run --rm demo-agent     # scenarios A-E
docker compose --profile test run --rm bypass-check   # proves isolation, see section 4
```

For a deployment-style run, use `./scripts/gen-env.sh` without `--demo`. That gives `APP_ENV=production`: no demo seed, no `/v1/auth/login`, no `/docs`, and `JWT_SECRET` must be at least 32 characters. Production mode currently has **no way for users to log in**, because only dev login exists until OIDC lands. It is useful for checking hardening, not for using the dashboard. It also has **no policy bundle** (only the dev seed installs one), so `/ready` returns 503 and every call fails closed until an operator path for installing bundles exists. CI's compose job therefore uses `--demo`.

### APP_ENV: never silently development (D-032)

- The compose default is `APP_ENV=${APP_ENV:-production}`, and `.env.example` ships `APP_ENV=production`.
- Development mode only happens when `.env` says so explicitly. `scripts/gen-env.sh --demo` (or `make env-demo`) writes it.
- The `migrate` service seeds demo data only when `APP_ENV=development`.
- `scripts/check_compose.py` fails if the default when `APP_ENV` is unset ever becomes `development`.
- `scripts/dev.sh` (the local runner) sets `APP_ENV=development` explicitly. It does not read the compose `.env`.
- I did not tie development mode to the `demo` profile. A profile can only add services; it cannot change the api's environment. An override file would have meant `docker compose up` no longer works on its own. So the opt-in is an explicit line in `.env`.

Start order (enforced with `depends_on` conditions): `postgres` (healthy) -> `migrate` (one-shot: `alembic upgrade head` then `python -m agentshield.seed`, completed successfully) and `mock-mcp` (healthy) -> `api` (healthy on `/ready`) -> `dashboard`.

### Services

| Service | Image | Networks | Host port | Notes |
|---|---|---|---|---|
| postgres | postgres:16-alpine | data | none | volume `pgdata`; `ops/postgres/initdb/10-app-role.sh` creates the restricted app role on first init |
| migrate | agentshield-api:local | data | none | runs as the owner role; exits |
| api | agentshield-api:local (`backend/Dockerfile`) | edge, data, tools, llm | 127.0.0.1:8000 | the only holder of `MOCK_MCP_TOKEN` and of a DB URL (app role) |
| mock-mcp | agentshield-mock-mcp:local (`mock_mcp/Dockerfile`) | tools | none | `uvicorn mock_mcp.app:app --host 0.0.0.0 --port 9100`; rejects calls without the token |
| dashboard | agentshield-dashboard:local (`dashboard/Dockerfile`) | edge | 127.0.0.1:5173 -> 8080 | unprivileged nginx serving the built bundle; proxies `/v1/`, `/health`, `/ready` to `api:8000`, SSE unbuffered, `/metrics` blocked |

### Profiles

| Profile | Services | Ports |
|---|---|---|
| (default) | postgres, migrate, mock-mcp, api, dashboard | 8000, 5173 |
| `demo` | demo-agent (`python demo/demo_agent.py --base-url http://api:8000`), edge network only, no tool token, no DB URL | none |
| `test` | bypass-check (`scripts/bypass_check.py`) | none |
| `observability` | prometheus (scrapes `api:8000/metrics`, alert rules in `ops/prometheus/alerts.yml`), grafana (provisioned datasource and the "AgentShield Gateway" dashboard, anonymous read-only) | 127.0.0.1:9090, 127.0.0.1:3000 |
| `ollama` | ollama (volume `ollama-models`, no model baked in, no published port). Set `AGENTSHIELD_LLM=ollama` and `OLLAMA_MODEL`, then `docker compose exec ollama ollama pull <model>` | none |

### Hardening applied to every service

Non-root user (postgres 70, api 10001, mock-mcp 10002, nginx 101, prometheus 65534, grafana 472; **exception: ollama runs as root upstream**), `read_only: true` with a size-limited `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges`, `mem_limit`/`cpus`/`pids_limit`, no `docker.sock` mount, no privileged mode, only `127.0.0.1` port bindings. `scripts/check_compose.py` enforces all of this from `docker compose config` (no daemon needed) and runs in CI.

Docker Desktop's VM on this laptop is set to 1 GiB of memory. The default stack fits (limits add up to about 1 GiB). The observability profile is tight, and the ollama profile needs the VM memory raised.

## 3. Environment variables

All variables come from `.env` (copy `.env.example`, or run `scripts/gen-env.sh`). `.env` is git-ignored and docker-ignored. Compose passes each variable only to the services that need it. It does not use `env_file`, so the demo agent never receives the tool token.

| Variable | Used by | Purpose |
|---|---|---|
| `APP_ENV` | api, migrate | default `production`; `development` (explicit opt-in) enables seed, `/v1/auth/login`, `/docs` |
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | postgres, migrate | owner role (migrations, seed) |
| `APP_DB_USER`, `APP_DB_PASSWORD` | postgres (init), api | restricted runtime role (no UPDATE/DELETE on `audit_events`; grants come from the migrations) |
| `DATABASE_URL` | api, migrate | composed by compose: app role for the api, owner role for migrate (`MIGRATION_DATABASE_URL` is also set for migrate) |
| `JWT_SECRET` | api, migrate | HS256 signing key |
| `MOCK_MCP_TOKEN` | api, mock-mcp only | gateway-to-tool credential (mock-mcp checks it) |
| `MCP_UPSTREAMS` | api only | D-024 operator allowlist, a one-line JSON list of `{ref, url_prefix, token, allow_private}`. A tenant can only register an MCP server whose URL starts with an upstream's `url_prefix` (ends with `/`); the gateway sends only that upstream's `token`. Private addresses are refused unless `allow_private: true`, which the compose `mock-mcp` upstream needs. For the bundled mock, `token` must equal `MOCK_MCP_TOKEN`: `gen-env.sh` writes both and `check_compose.py` verifies it. |
| `MOCK_MCP_URL` | api | `http://mock-mcp:9100` |
| `DEV_SEED_PASSWORD` | migrate, api, demo-agent | password of seeded demo users (development only) |
| `AGENTSHIELD_LLM`, `OLLAMA_MODEL` | api | `none` (default) or `ollama` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | api | tracing off unless set; export never blocks requests |
| `LOG_LEVEL` | api, migrate | default `INFO`; logs are JSON on stdout with secrets masked |
| `API_PORT`, `DASHBOARD_PORT` | compose | host ports, bound to 127.0.0.1 |
| `GRAFANA_ADMIN_PASSWORD` | grafana | admin login (anonymous users are read-only viewers) |

Compose fails fast (`${VAR:?}`) if a required secret is missing.

## 4. Network isolation: what the bypass guarantee covers

**Guarantee (compose deployment only):** an agent that runs on the `edge` network can reach the protected tool server and the database only through the gateway:

- `mock-mcp` is attached only to `tools`, and `postgres` only to `data`. Both networks are `internal: true`: they have no route to the host or the internet, and neither service publishes a port.
- Containers on `edge` (demo-agent, bypass-check, dashboard) cannot resolve or connect to `mock-mcp` or `postgres`.
- Only `api` holds the upstream credentials (`MOCK_MCP_TOKEN`, `MCP_UPSTREAMS`), so even code that ends up on the tools network still needs the gateway's credential.
- Since D-024, tenant admins cannot point the gateway at arbitrary URLs. An MCP server must match an operator-configured upstream, and the gateway sends only that upstream's token (this fixes P3-SEC-1 H-1, token exfiltration and SSRF).

**Proof:** `bypass-check` runs on `edge`. It first checks that the gateway is reachable (a positive control, so a broken network cannot produce a false pass), then asserts that `mock-mcp:9100` and `postgres:5432` neither resolve nor connect. CI runs it after `docker compose up --wait`, and also checks that ports 9100 and 5432 are closed on the host.

**Not covered (say so in demos and README):**
- The local no-Docker path. There, mock-mcp is reachable on 127.0.0.1:9100.
- An agent run outside compose that is given mock-mcp credentials or a container on the `tools` network.
- Anyone with access to the Docker daemon on the host, which can attach containers to any network.
- The api container itself. A compromised gateway can reach everything, which is why it is non-root, read-only and capability-free.
- Egress from `edge` and `llm`. These are normal bridges, so agents can reach the internet; only the tools and the data are fenced.

## 5. Production direction (not built yet)

- Same topology on one VM or a small managed container service. Kubernetes only when there is more than one service that needs it (P0-003).
- Images built and signed in CI from tags on protected `main`, pushed to GHCR, and deployed by digest. Add a Trivy scan that fails on fixable HIGH/CRITICAL findings (planned; not in CI yet).
- Managed Postgres 16 with TLS, PITR backups and separate owner and app roles. Migrations run as a separate one-shot job before the api rolls.
- Secrets from a secret manager (not `.env`). `JWT_SECRET` moves to asymmetric keys with OIDC (D-005 follow-up).
- TLS termination in front of nginx and the api. `/metrics` reachable only from the monitoring network.
- Ship logs (already JSON with correlation ids and secret masking) to the customer's SIEM. Prometheus alert rules in `ops/prometheus/alerts.yml` map to the SLOs.

## 6. Rollback

| Change | Rollback |
|---|---|
| Application image | `docker compose up -d api` with the previous image tag/digest (`image:` override). The api is stateless. |
| Migration | Every migration must have a tested `downgrade` (CI runs up/down/up, owner: meera). Run `docker compose run --rm migrate sh -c "cd /app/backend && alembic downgrade -1"` **before** rolling the api back. Take a `pg_dump` first: `docker compose exec postgres pg_dump -U agentshield_owner agentshield > backup.sql`. |
| Policy bundle | Activate the previous bundle version through the API (`POST /v1/policies/{id}/activate`; activator != author). Bundles are immutable, so nothing is lost. |
| Compose/infra config | Revert the commit and run `docker compose up -d`. Volumes are untouched. |
| Full reset (dev only) | `docker compose --profile '*' down -v` deletes `pgdata` and **all audit history**. Never in production. |

See `docs/runbook.md` for incident procedures.
