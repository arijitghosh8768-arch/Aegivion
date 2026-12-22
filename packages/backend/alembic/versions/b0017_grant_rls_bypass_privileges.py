"""grant table privileges to the RLS bypass role

Revision ID: b0017_grant_bypass_privileges
Revises: b0016_protect_legacy_unscoped
"""
from alembic import op

revision = "b0017_grant_bypass_privileges"
down_revision = "b0016_protect_legacy_unscoped"
branch_labels = None
depends_on = None

ROLE = "aegivion_rls_bypass"


def upgrade() -> None:
    # SET LOCAL ROLE swaps privileges to this role, so it needs its own grants.
    op.execute(f"GRANT USAGE ON SCHEMA public TO {ROLE};")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {ROLE};")
    op.execute(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {ROLE};")
    op.execute(f"REVOKE ALL ON alembic_version FROM {ROLE};")
    op.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {ROLE};")
    op.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {ROLE};")


def downgrade() -> None:
    op.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {ROLE};")
    op.execute(f"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {ROLE};")
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {ROLE};")
    op.execute(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {ROLE};")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {ROLE};")
