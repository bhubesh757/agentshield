"""P3 security fixes: mcp_servers.upstream_ref (D-024), evaluation_runs.bundle_sha256 (D-025)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Column-level additions only; the app role's table-level grants from 0001 cover them.
    op.execute("ALTER TABLE mcp_servers ADD COLUMN upstream_ref text")
    op.execute("ALTER TABLE evaluation_runs ADD COLUMN bundle_sha256 text")


def downgrade() -> None:
    op.execute("ALTER TABLE evaluation_runs DROP COLUMN IF EXISTS bundle_sha256")
    op.execute("ALTER TABLE mcp_servers DROP COLUMN IF EXISTS upstream_ref")
