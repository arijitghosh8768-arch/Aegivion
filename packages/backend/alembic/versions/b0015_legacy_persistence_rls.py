"""enforce fail-closed RLS on the six legacy persistence engine tables

Revision ID: b0015_legacy_persistence_rls
Revises: b0014_fail_closed_rls
Create Date: 2026-12-21 21:55:00.000000

"""
from typing import Sequence, Union

try:
    from alembic import op
except ImportError:
    op = None

revision: str = "b0015_legacy_persistence_rls"
down_revision: Union[str, None] = "b0014_fail_closed_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Tenant-owned legacy persistence tables and their tenant identifier column.
# These columns are VARCHAR in 9f0bc4b64e3c; keeping VARCHAR preserves legacy records
# non-destructively while comparing against strict UUID-validated aegivion_current_org_id()::text.
TENANT_LEGACY_TABLES = [
    ("persistent_events", "org_id", False),
    ("requeue_records", "org_id", True),  # immutable audit history for UPDATE
    ("agent_states", "organization_id", False),
    ("detection_contexts", "org_id", False),
    ("attack_states", "org_id", False),
]

SYSTEM_ONLY_LEGACY_TABLES = [
    "worker_states",
]


def _drop_policies(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table};")
    for op_name in ("select", "insert", "update", "delete"):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table}_{op_name} ON {table};")
        op.execute(f"DROP POLICY IF EXISTS system_only_{table}_{op_name} ON {table};")


def _enable_force_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")


def upgrade() -> None:
    # Ensure tables exist cleanly without modifying or deleting existing records;
    # 9f0bc4b64e3c creates all 6 tables earlier in the Alembic revision chain.
    for table, tenant_col, immutable_update in TENANT_LEGACY_TABLES:
        _enable_force_rls(table)
        _drop_policies(table)

        expr = f"(aegivion_is_rls_bypass() OR {tenant_col} = aegivion_current_org_id()::text)"
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_select ON {table}
            FOR SELECT USING {expr};
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_insert ON {table}
            FOR INSERT WITH CHECK {expr};
            """
        )
        if immutable_update:
            # Recovery audit trail rows cannot be modified by ordinary tenant sessions
            op.execute(
                f"""
                CREATE POLICY tenant_isolation_{table}_update ON {table}
                FOR UPDATE USING (aegivion_is_rls_bypass()) WITH CHECK (aegivion_is_rls_bypass());
                """
            )
        else:
            op.execute(
                f"""
                CREATE POLICY tenant_isolation_{table}_update ON {table}
                FOR UPDATE USING {expr} WITH CHECK {expr};
                """
            )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_delete ON {table}
            FOR DELETE USING {expr};
            """
        )

    # worker_states stores global infrastructure worker lifecycle (no tenant key);
    # ordinary tenant sessions must never read or mutate it.
    for table in SYSTEM_ONLY_LEGACY_TABLES:
        _enable_force_rls(table)
        _drop_policies(table)
        for op_name in ("select", "delete"):
            op.execute(
                f"""
                CREATE POLICY system_only_{table}_{op_name} ON {table}
                FOR {op_name.upper()} USING (aegivion_is_rls_bypass());
                """
            )
        op.execute(
            f"""
            CREATE POLICY system_only_{table}_insert ON {table}
            FOR INSERT WITH CHECK (aegivion_is_rls_bypass());
            """
        )
        op.execute(
            f"""
            CREATE POLICY system_only_{table}_update ON {table}
            FOR UPDATE USING (aegivion_is_rls_bypass()) WITH CHECK (aegivion_is_rls_bypass());
            """
        )


def downgrade() -> None:
    # Non-destructive downgrade: drops RLS policies and disables RLS without deleting any records or tables.
    for table in reversed(SYSTEM_ONLY_LEGACY_TABLES):
        _drop_policies(table)
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    for table, _col, _immutable in reversed(TENANT_LEGACY_TABLES):
        _drop_policies(table)
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")
