#!/usr/bin/env bash
# Create .env from .env.example with fresh random secrets. Refuses to overwrite an existing .env.
#   ./scripts/gen-env.sh          APP_ENV=production (deployment-style, no demo seed, no dev login)
#   ./scripts/gen-env.sh --demo   APP_ENV=development (explicit opt-in: seeded demo users, dev login)
set -euo pipefail
cd "$(dirname "$0")/.."
mode=production
case "${1:-}" in
  --demo) mode=development ;;
  "") ;;
  *) echo "usage: $0 [--demo]" >&2; exit 2 ;;
esac
if [[ -f .env ]]; then
  echo ".env already exists; not overwriting (current: $(grep -E '^APP_ENV=' .env || echo 'APP_ENV unset'))" >&2
  exit 0
fi
rand() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
mock_token="$(rand)"
upstreams="[{\"ref\":\"mock\",\"url_prefix\":\"http://mock-mcp:9100/\",\"token\":\"${mock_token}\",\"allow_private\":true}]"
umask 077
sed -e "s|^APP_ENV=.*|APP_ENV=${mode}|" \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand)|" \
    -e "s|^APP_DB_PASSWORD=.*|APP_DB_PASSWORD=$(rand)|" \
    -e "s|^JWT_SECRET=.*|JWT_SECRET=$(rand)|" \
    -e "s|^MOCK_MCP_TOKEN=.*|MOCK_MCP_TOKEN=${mock_token}|" \
    -e "s|^MCP_UPSTREAMS=.*|MCP_UPSTREAMS='${upstreams}'|" \
    -e "s|^GRAFANA_ADMIN_PASSWORD=.*|GRAFANA_ADMIN_PASSWORD=$(rand)|" \
    .env.example > .env
echo "wrote .env (mode 600) with random secrets, APP_ENV=${mode}"
