"""protect legacy unscoped tables conversations and knowledge_base with fail-closed RLS

Revision ID: b0016_protect_legacy_unscoped_tables
Revises: b0015_legacy_persistence_rls
Create Date: 2026-12-21 22:20:00.000000

"""
from typing import Sequence, Union

try:
    from alembic import op
except ImportError:
    op = None

revision: str = "b0016_protect_legacy_unscoped"
down_revision: Union[str, None] = "b0015_legacy_persistence_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _enable_force_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")


def upgrade() -> None:
    # 1. conversations: organization-level isolation via user_id -> users.organization_id
    # Note: any future conversation API must additionally filter by authenticated user_id.
    _enable_force_rls("conversations")
    op.execute("DROP POLICY IF EXISTS tenant_isolation_conversations ON conversations;")
    op.execute(
        """
        CREATE POLICY tenant_isolation_conversations ON conversations
        FOR ALL
        USING (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = conversations.user_id
                  AND u.organization_id = aegivion_current_org_id()
            )
        )
        WITH CHECK (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = conversations.user_id
                  AND u.organization_id = aegivion_current_org_id()
            )
        );
        """
    )

    # 2. knowledge_base: deprecated global table with no active callers -> bypass-only
    _enable_force_rls("knowledge_base")
    for op_name in ("select", "insert", "update", "delete"):
        op.execute(f"DROP POLICY IF EXISTS system_only_knowledge_base_{op_name} ON knowledge_base;")
    op.execute(
        """
        CREATE POLICY system_only_knowledge_base_select ON knowledge_base
        FOR SELECT USING (aegivion_is_rls_bypass());
        """
    )
    op.execute(
        """
        CREATE POLICY system_only_knowledge_base_insert ON knowledge_base
        FOR INSERT WITH CHECK (aegivion_is_rls_bypass());
        """
    )
    op.execute(
        """
        CREATE POLICY system_only_knowledge_base_update ON knowledge_base
        FOR UPDATE USING (aegivion_is_rls_bypass()) WITH CHECK (aegivion_is_rls_bypass());
        """
    )
    op.execute(
        """
        CREATE POLICY system_only_knowledge_base_delete ON knowledge_base
        FOR DELETE USING (aegivion_is_rls_bypass());
        """
    )


def downgrade() -> None:
    for op_name in ("select", "insert", "update", "delete"):
        op.execute(f"DROP POLICY IF EXISTS system_only_knowledge_base_{op_name} ON knowledge_base;")
    op.execute("ALTER TABLE knowledge_base NO FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE knowledge_base DISABLE ROW LEVEL SECURITY;")

    op.execute("DROP POLICY IF EXISTS tenant_isolation_conversations ON conversations;")
    op.execute("ALTER TABLE conversations NO FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE conversations DISABLE ROW LEVEL SECURITY;")
