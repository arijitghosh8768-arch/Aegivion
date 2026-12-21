"""add automation, history, cloud_identities, and legacy_relationships tables with RLS

Revision ID: b0013_automation_and_history
Revises: b0012_cloud_accounts_sync_cols
Create Date: 2026-12-21 11:30:00.000000

"""
from typing import Sequence, Union
try:
    from alembic import op
except ImportError:
    op = None
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "b0013_automation_and_history"
down_revision: Union[str, None] = "b0012_cloud_accounts_sync_cols"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RLS_TABLES = [
    "runbooks",
    "agent_heartbeats",
    "response_executions",
    "pending_approvals",
    "finding_suppressions",
    "security_changes",
    "sync_quality",
    "evaluation_results",
    "cloud_identities",
    "legacy_relationships",
]


def upgrade() -> None:
    op.create_table(
        "runbooks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=1000), nullable=True),
        sa.Column("provider", sa.String(length=50), server_default="MULTI_CLOUD", nullable=False),
        sa.Column("trigger_type", sa.String(length=150), server_default="Finding detected", nullable=False),
        sa.Column("trigger_conditions", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("severity", sa.String(length=50), server_default="medium", nullable=False),
        sa.Column("mode", sa.String(length=50), server_default="APPROVAL_REQUIRED", nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("status", sa.String(length=50), server_default="ACTIVE", nullable=False),
        sa.Column("safety_policy", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("trigger", sa.String(length=150), nullable=True),
        sa.Column("action", sa.String(length=150), nullable=True),
        sa.Column("runs", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_run", sa.String(length=100), nullable=True),
        sa.Column("target_url", sa.String(length=200), nullable=True),
        sa.Column("accent", sa.String(length=100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_runbooks_organization_id", "runbooks", ["organization_id"], if_not_exists=True)

    op.create_table(
        "agent_heartbeats",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("worker", sa.String(length=100), nullable=False),
        sa.Column("status", sa.String(length=50), nullable=False),
        sa.Column("last_heartbeat", sa.DateTime(timezone=True), nullable=False),
        sa.Column("current_activity", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_agent_heartbeats_organization_id", "agent_heartbeats", ["organization_id"], if_not_exists=True)

    op.create_table(
        "response_executions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("runbook_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("asset_id", sa.String(length=300), nullable=True),
        sa.Column("provider", sa.String(length=50), nullable=True),
        sa.Column("action_type", sa.String(length=150), nullable=False),
        sa.Column("status", sa.String(length=50), nullable=False),
        sa.Column("verification_status", sa.String(length=50), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_response_executions_organization_id", "response_executions", ["organization_id"], if_not_exists=True)

    op.create_table(
        "pending_approvals",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("candidate_id", sa.String(length=150), nullable=True),
        sa.Column("runbook_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action_type", sa.String(length=150), nullable=True),
        sa.Column("status", sa.String(length=50), server_default="PENDING", nullable=False),
        sa.Column("risk_score", sa.Float(), server_default="0", nullable=False),
        sa.Column("confidence", sa.Float(), server_default="0", nullable=False),
        sa.Column("business_impact", sa.String(length=50), server_default="LOW", nullable=False),
        sa.Column("blast_radius", sa.String(length=50), server_default="LOW", nullable=False),
        sa.Column("reviewed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_pending_approvals_organization_id", "pending_approvals", ["organization_id"], if_not_exists=True)

    op.create_table(
        "finding_suppressions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("approved_by", sa.String(length=200), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=50), server_default="ACTIVE", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_finding_suppressions_organization_id", "finding_suppressions", ["organization_id"], if_not_exists=True)

    op.create_table(
        "security_changes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("change_type", sa.String(length=100), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_security_changes_organization_id", "security_changes", ["organization_id"], if_not_exists=True)

    op.create_table(
        "sync_quality",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("score", sa.Integer(), server_default="100", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_sync_quality_organization_id", "sync_quality", ["organization_id"], if_not_exists=True)

    op.create_table(
        "evaluation_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.create_index("ix_evaluation_results_organization_id", "evaluation_results", ["organization_id"], if_not_exists=True)

    op.create_table(
        "cloud_identities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("cloud_account_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"), nullable=True),
        sa.Column("account_id", sa.String(length=200), nullable=True),
        sa.Column("provider", sa.String(length=50), server_default="aws", nullable=False),
        sa.Column("identity_id", sa.String(length=200), nullable=True),
        sa.Column("native_id", sa.String(length=500), nullable=True),
        sa.Column("identity_type", sa.String(length=100), nullable=True),
        sa.Column("name", sa.String(length=300), nullable=True),
        sa.Column("privilege_level", sa.String(length=50), nullable=True),
        sa.Column("privileges", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=True),
        sa.Column("mfa_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS cloud_account_id UUID REFERENCES cloud_accounts_v2(id) ON DELETE SET NULL;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS account_id VARCHAR(200);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS identity_id VARCHAR(200);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS native_id VARCHAR(500);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS identity_type VARCHAR(100);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS name VARCHAR(300);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS privilege_level VARCHAR(50);")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS privileges JSONB DEFAULT '[]'::jsonb;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN DEFAULT false;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS metadata_json JSONB DEFAULT '{}'::jsonb;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS first_seen TIMESTAMPTZ;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT true;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS created_by UUID;")
    op.execute("ALTER TABLE cloud_identities ADD COLUMN IF NOT EXISTS updated_by UUID;")
    op.create_index("ix_cloud_identities_organization_id", "cloud_identities", ["organization_id"], if_not_exists=True)
    op.create_index("ix_cloud_identities_native_id", "cloud_identities", ["native_id"], if_not_exists=True)

    op.create_table(
        "legacy_relationships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True),
        sa.Column("source_id", sa.String(length=300), nullable=False),
        sa.Column("target_id", sa.String(length=300), nullable=False),
        sa.Column("type", sa.String(length=100), nullable=False),
        sa.Column("target_type", sa.String(length=100), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        if_not_exists=True,
    )
    op.execute(
        "ALTER TABLE legacy_relationships ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE;"
    )
    op.create_index("ix_legacy_relationships_organization_id", "legacy_relationships", ["organization_id"], if_not_exists=True)

    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")
        policy_name = f"tenant_isolation_{table}"
        op.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table};")
        op.execute(
            f"""
            CREATE POLICY {policy_name} ON {table}
            FOR ALL
            USING (
                NULLIF(current_setting('app.current_org_id', true), '') IS NULL
                OR current_setting('app.current_org_id', true) = 'bypass'
                OR organization_id = current_setting('app.current_org_id', true)::uuid
            )
            WITH CHECK (
                NULLIF(current_setting('app.current_org_id', true), '') IS NULL
                OR current_setting('app.current_org_id', true) = 'bypass'
                OR organization_id = current_setting('app.current_org_id', true)::uuid
            );
            """
        )


def downgrade() -> None:
    for table in reversed(RLS_TABLES):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table};")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")
    op.drop_index("ix_legacy_relationships_organization_id", table_name="legacy_relationships", if_exists=True)
    op.drop_table("legacy_relationships", if_exists=True)
    op.drop_index("ix_cloud_identities_native_id", table_name="cloud_identities", if_exists=True)
    op.drop_index("ix_cloud_identities_organization_id", table_name="cloud_identities", if_exists=True)
    op.drop_table("cloud_identities", if_exists=True)
    for table in reversed([t for t in RLS_TABLES if t not in ("cloud_identities", "legacy_relationships")]):
        op.drop_index(f"ix_{table}_organization_id", table_name=table, if_exists=True)
        op.drop_table(table, if_exists=True)
