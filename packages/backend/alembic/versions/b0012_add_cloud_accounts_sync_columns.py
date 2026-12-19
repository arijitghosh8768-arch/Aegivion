"""add provider_account_id and sync tracking columns to cloud_accounts

Revision ID: b0012_cloud_accounts_sync_cols
Revises: b0011_enable_rls_policies
Create Date: 2026-12-20 00:46:30.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "b0012_cloud_accounts_sync_cols"
down_revision: Union[str, None] = "b0011_enable_rls_policies"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE cloud_accounts
            ADD COLUMN IF NOT EXISTS provider_account_id VARCHAR(100),
            ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS last_success_at TIMESTAMPTZ,
            ADD COLUMN IF NOT EXISTS last_error TEXT;
        """
    )
    op.execute(
        """
        ALTER TABLE cloud_accounts
            ALTER COLUMN id SET DEFAULT gen_random_uuid(),
            ALTER COLUMN created_at SET DEFAULT now(),
            ALTER COLUMN updated_at SET DEFAULT now();
        """
    )
    op.create_index(
        "ix_cloud_accounts_provider_account_id",
        "cloud_accounts",
        ["provider_account_id"],
        if_not_exists=True,
    )
    # Refresh PostgREST schema cache so Supabase API sees the new columns immediately
    op.execute("NOTIFY pgrst, 'reload schema';")


def downgrade() -> None:
    op.drop_index("ix_cloud_accounts_provider_account_id", table_name="cloud_accounts", if_exists=True)
    op.drop_column("cloud_accounts", "last_error")
    op.drop_column("cloud_accounts", "last_success_at")
    op.drop_column("cloud_accounts", "last_sync_at")
    op.drop_column("cloud_accounts", "provider_account_id")
    op.execute("NOTIFY pgrst, 'reload schema';")
