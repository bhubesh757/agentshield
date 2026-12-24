"""initial schema: tenants, users, registry, policies, decisions, approvals, audit chain, RLS

Revision ID: 0001
Revises:
Create Date: 2026-12-23
"""

from __future__ import annotations

import os
import re

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

APP_ROLE = os.environ.get("APP_DB_USER", "agentshield_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise RuntimeError("APP_DB_USER must be a plain lower-case identifier")

TENANT_TABLES = [
    "users", "agents", "mcp_servers", "tools", "policy_bundles", "tool_call_decisions",
    "approval_requests", "audit_events", "investigations", "evaluation_runs",
]

DDL = r"""
CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
  name text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  approval_ttl_seconds integer CHECK (approval_ttl_seconds BETWEEN 30 AND 86400),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  email text NOT NULL UNIQUE,
  display_name text,
  role text NOT NULL CHECK (role IN ('admin','approver','analyst')),
  password_hash text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);

CREATE TABLE agents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  owner text,
  trust_level text NOT NULL DEFAULT 'standard',
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','quarantined')),
  allowed_tools text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id)
);

CREATE TABLE mcp_servers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  url text NOT NULL,
  transport text NOT NULL DEFAULT 'http' CHECK (transport IN ('http')),
  status text NOT NULL DEFAULT 'active',
  last_discovered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id)
);

CREATE TABLE tools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  server_id uuid,
  name text NOT NULL,
  description text,
  version text NOT NULL DEFAULT '1.0.0',
  input_schema jsonb,
  schema_sha256 text,
  risk_tier text NOT NULL CHECK (risk_tier IN ('R0','R1','R2','R3','R4')),
  data_classification text NOT NULL DEFAULT 'internal',
  owner text,
  target_field text,
  annotations jsonb,
  enabled boolean NOT NULL DEFAULT false,
  review_status text NOT NULL DEFAULT 'pending_review'
    CHECK (review_status IN ('approved','pending_review','needs_review','rejected')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, server_id) REFERENCES mcp_servers(tenant_id, id)
);

CREATE TABLE policy_bundles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  version integer NOT NULL,
  name text,
  status text NOT NULL CHECK (status IN ('draft','active','retired')),
  yaml_source text NOT NULL,
  sha256 text NOT NULL,
  author_id uuid,
  author_label text NOT NULL,
  reviewer_id uuid,
  lint_report jsonb NOT NULL DEFAULT '[]',
  created_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  UNIQUE (tenant_id, version),
  UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX policy_bundles_one_active ON policy_bundles (tenant_id) WHERE status = 'active';

CREATE TABLE tool_call_decisions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  kind text NOT NULL CHECK (kind IN ('evaluate','execute')),
  agent_id uuid,
  agent_name text,
  user_id text,
  session_id text,
  task_id text,
  tool_id uuid,
  tool_name text,
  environment text,
  action_hash text,
  canonical_action jsonb,
  decision text NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL')),
  risk_tier text NOT NULL,
  policy_bundle_id uuid,
  policy_version text,
  matched_rules jsonb NOT NULL DEFAULT '[]',
  policy_ids text[] NOT NULL DEFAULT '{}',
  findings jsonb NOT NULL DEFAULT '[]',
  finding_codes text[] NOT NULL DEFAULT '{}',
  reason text NOT NULL,
  evaluated_rule_count integer NOT NULL DEFAULT 0,
  approval_id uuid,
  correlation_id text,
  latency_ms double precision,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id)
);
CREATE INDEX tcd_tenant_created ON tool_call_decisions (tenant_id, created_at DESC);
CREATE INDEX tcd_tenant_agent ON tool_call_decisions (tenant_id, agent_id);
CREATE INDEX tcd_tenant_decision ON tool_call_decisions (tenant_id, decision);
CREATE INDEX tcd_correlation ON tool_call_decisions (correlation_id);

CREATE TABLE approval_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  decision_id uuid NOT NULL,
  action_hash text NOT NULL,
  canonical_action jsonb NOT NULL,
  agent_id uuid NOT NULL,
  agent_name text NOT NULL,
  requested_by_user text,
  tool_name text NOT NULL,
  environment text,
  policy_rule_id text,
  policy_version text,
  policy_bundle_id uuid,
  risk_tier text NOT NULL,
  reason text NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected','expired','consumed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_by uuid,
  decided_by_email text,
  decided_at timestamptz,
  decision_note text,
  step_up_at timestamptz,
  consumed_at timestamptz,
  consumed_by_decision_id uuid,
  correlation_id text,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, decision_id) REFERENCES tool_call_decisions(tenant_id, id),
  FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id)
);
CREATE INDEX approvals_tenant_status ON approval_requests (tenant_id, status, created_at DESC);

CREATE TABLE audit_events (
  seq bigserial NOT NULL UNIQUE,
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  event_type text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('agent','user','system')),
  actor_id text,
  agent_id text,
  tool_name text,
  decision text,
  risk_tier text,
  policy_ids text[] NOT NULL DEFAULT '{}',
  finding_codes text[] NOT NULL DEFAULT '{}',
  action_hash text,
  correlation_id text,
  payload jsonb NOT NULL DEFAULT '{}',
  prev_hash text NOT NULL,
  hash text NOT NULL,
  ts timestamptz NOT NULL
);
CREATE INDEX audit_tenant_seq ON audit_events (tenant_id, seq);
CREATE INDEX audit_tenant_ts ON audit_events (tenant_id, ts DESC);
CREATE INDEX audit_tenant_type ON audit_events (tenant_id, event_type);
CREATE INDEX audit_correlation ON audit_events (correlation_id);

CREATE TABLE investigations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  requester_id uuid NOT NULL,
  question text NOT NULL,
  scope jsonb NOT NULL DEFAULT '{}',
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed')),
  report jsonb,
  evidence_event_ids text[] NOT NULL DEFAULT '{}',
  review_status text NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','accepted','rejected')),
  review_note text,
  reviewed_by uuid,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz
);
CREATE INDEX investigations_tenant ON investigations (tenant_id, created_at DESC);

CREATE TABLE evaluation_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  policy_bundle_id uuid NOT NULL,
  dataset text NOT NULL,
  requested_by uuid,
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed')),
  passed boolean,
  summary jsonb,
  confusion jsonb,
  cases jsonb,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  FOREIGN KEY (tenant_id, policy_bundle_id) REFERENCES policy_bundles(tenant_id, id)
);
CREATE INDEX evaluation_runs_tenant ON evaluation_runs (tenant_id, created_at DESC);

-- Append-only audit: no UPDATE / DELETE / TRUNCATE, for any role (superusers must disable the
-- trigger explicitly, which is itself visible in the server log).
CREATE FUNCTION agentshield_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only (% blocked)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION agentshield_audit_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION agentshield_audit_immutable();

-- Decisions are immutable too.
CREATE TRIGGER tool_call_decisions_no_update_delete BEFORE UPDATE OR DELETE ON tool_call_decisions
  FOR EACH ROW EXECUTE FUNCTION agentshield_audit_immutable();

-- Login needs a user lookup before the tenant is known; RLS would hide it. This SECURITY
-- DEFINER function returns exactly one user by email and nothing else.
CREATE FUNCTION agentshield_login_lookup(p_email text)
RETURNS TABLE (id uuid, tenant_id uuid, email text, role text, password_hash text, status text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.id, u.tenant_id, u.email, u.role, u.password_hash, u.status FROM users u WHERE u.email = lower(p_email)
$$;

-- /ready needs to know whether any tenant has an active bundle without reading tenant data.
CREATE FUNCTION agentshield_active_bundle_count() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT count(*) FROM policy_bundles WHERE status = 'active'
$$;
"""

RLS_TEMPLATE = """
ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON {t}
  USING ({col} = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK ({col} = nullif(current_setting('app.tenant_id', true), '')::uuid);
"""


def upgrade() -> None:
    op.execute(DDL)
    op.execute(RLS_TEMPLATE.format(t="tenants", col="id"))
    for t in TENANT_TABLES:
        op.execute(RLS_TEMPLATE.format(t=t, col="tenant_id"))

    # Restricted application role: not the owner (so RLS applies), no UPDATE/DELETE on audit.
    password = os.environ.get("AGENTSHIELD_APP_DB_PASSWORD", "agentshield_app_dev").replace("'", "''")
    op.execute(f"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
    CREATE ROLE {APP_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '{password}';
  END IF;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'cannot create role {APP_ROLE}; app must then run as owner (RLS bypassed)';
END $$;
""")
    op.execute(f"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO {APP_ROLE}', current_database());
    GRANT USAGE ON SCHEMA public TO {APP_ROLE};
    GRANT SELECT ON tenants, alembic_version TO {APP_ROLE};
    GRANT SELECT, INSERT, UPDATE ON users, agents, mcp_servers, tools, policy_bundles,
      approval_requests, investigations, evaluation_runs TO {APP_ROLE};
    GRANT SELECT, INSERT ON tool_call_decisions, audit_events TO {APP_ROLE};
    GRANT USAGE, SELECT ON SEQUENCE audit_events_seq_seq TO {APP_ROLE};
    GRANT EXECUTE ON FUNCTION agentshield_login_lookup(text), agentshield_active_bundle_count() TO {APP_ROLE};
  END IF;
END $$;
""")


def downgrade() -> None:
    op.execute(f"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}');
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {APP_ROLE}');
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM {APP_ROLE}');
    EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM {APP_ROLE}', current_database());
    EXECUTE format('REVOKE USAGE ON SCHEMA public FROM {APP_ROLE}');
  END IF;
END $$;
""")
    op.execute("""
DROP TABLE IF EXISTS evaluation_runs, investigations, audit_events, approval_requests, tool_call_decisions,
  policy_bundles, tools, mcp_servers, agents, users, tenants CASCADE;
DROP FUNCTION IF EXISTS agentshield_audit_immutable() CASCADE;
DROP FUNCTION IF EXISTS agentshield_login_lookup(text);
DROP FUNCTION IF EXISTS agentshield_active_bundle_count();
""")
