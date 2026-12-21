"""enforce fail-closed RLS across all tenant tables and harden schema consistency

Revision ID: b0014_fail_closed_rls
Revises: b0013_automation_and_history
Create Date: 2026-12-21 18:45:00.000000

"""
from typing import Sequence, Union

try:
    from alembic import op
except ImportError:
    op = None
import sqlalchemy as sa

revision: str = "b0014_fail_closed_rls"
down_revision: Union[str, None] = "b0013_automation_and_history"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Existing 15 RLS tables from b0011 + b0013 (updated from fail-open to fail-closed)
PREVIOUSLY_RLS_TABLES = [
    "cloud_accounts",
    "cloud_accounts_v2",
    "findings",
    "incidents",
    "remediation_plans",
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

# Standard strict single-tenant tables newly protected by RLS
NEW_STRICT_TENANT_TABLES = [
    "asset_relationships",
    "asset_snapshots",
    "compliance_results",
    "generated_reports",
    "scan_jobs",
    "security_risk_snapshots",
    "security_snapshots",
    "remediation_actions",
    "vulnerabilities",
    "security_events",
    "users",
    "organization_members",
]

# Audit tables: tenant-scoped SELECT/INSERT/DELETE, immutable UPDATE unless system bypass
AUDIT_IMMUTABLE_TABLES = [
    "audit_logs",
    "remediation_audit_logs",
]

# Special multi-tenant / parent-scoped / alternate-key tables
SPECIAL_RLS_TABLES = [
    "invitations",
    "roles",
    "knowledge_documents",
    "knowledge_chunks",
    "organizations",
    "sessions",
    "cloud_assets",
    "ec2_instances",
    "iam_users",
    "s3_buckets",
    "security_groups",
]

ALL_NEW_RLS_TABLES = NEW_STRICT_TENANT_TABLES + AUDIT_IMMUTABLE_TABLES + SPECIAL_RLS_TABLES

# Naive timestamps created in 810b / 8f0a safely normalized to TIMESTAMPTZ (UTC)
TZ_FIX_COLUMNS = [
    ("organizations", ["trial_ends_at", "subscription_ends_at", "created_at", "updated_at"]),
    ("roles", ["created_at", "updated_at"]),
    ("users", ["email_verified_at", "last_login_at", "locked_until", "created_at", "updated_at"]),
    ("audit_logs", ["created_at", "updated_at"]),
    ("findings", ["resolved_at", "created_at", "updated_at"]),
    ("cloud_accounts", ["last_scan_at", "created_at", "updated_at"]),
    ("cloud_assets", ["created_at", "updated_at"]),
    ("ec2_instances", ["created_at", "updated_at"]),
    ("iam_users", ["last_active", "created_at", "updated_at"]),
    ("s3_buckets", ["created_at", "updated_at"]),
    ("security_groups", ["created_at", "updated_at"]),
]


def _drop_all_policies(table: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table};")
    for op_name in ("select", "insert", "update", "delete"):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table}_{op_name} ON {table};")


def _enable_force_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;")


def upgrade() -> None:
    # 0. Dedicated non-login, non-inherit capability role for controlled RLS bypass.
    # Ordinary application roles (e.g. aegivion_app) MUST NOT own tenant tables and MUST NOT be members of this role.
    op.execute(
        """
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegivion_rls_bypass') THEN
                CREATE ROLE aegivion_rls_bypass NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS;
            END IF;
        END $$;
        """
    )

    # 1. Fail-closed PostgreSQL helper functions (invalid/empty org UUIDs return NULL safely)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION aegivion_current_org_id() RETURNS uuid
        LANGUAGE sql STABLE AS $$
            SELECT CASE
                WHEN NULLIF(current_setting('app.current_org_id', true), '') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                THEN current_setting('app.current_org_id', true)::uuid
                ELSE NULL
            END;
        $$;
        """
    )
    # Database-enforced bypass check: relies strictly on PostgreSQL role activation,
    # NEVER on user-settable custom GUCs (app.rls_bypass or app.current_org_id = 'bypass').
    op.execute(
        """
        CREATE OR REPLACE FUNCTION aegivion_is_rls_bypass() RETURNS boolean
        LANGUAGE sql STABLE AS $$
            SELECT current_user = 'aegivion_rls_bypass'
                OR pg_has_role(current_user, 'aegivion_rls_bypass', 'USAGE');
        $$;
        """
    )

    # 2. Non-destructive DDL idempotency & TIMESTAMPTZ normalization for 810b/8f0a tables
    op.execute("ALTER TABLE cloud_accounts ADD COLUMN IF NOT EXISTS role_arn VARCHAR(300);")
    op.execute("ALTER TABLE cloud_accounts ADD COLUMN IF NOT EXISTS external_id VARCHAR(500);")
    op.execute("ALTER TABLE cloud_accounts_v2 ADD COLUMN IF NOT EXISTS role_arn VARCHAR(300);")
    op.execute("ALTER TABLE cloud_accounts_v2 ADD COLUMN IF NOT EXISTS external_id VARCHAR(500);")
    op.execute("ALTER TABLE cloud_assets ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;")
    op.execute("ALTER TABLE cloud_assets ADD COLUMN IF NOT EXISTS current_hash VARCHAR(64);")

    for tbl_name, cols in TZ_FIX_COLUMNS:
        for col_name in cols:
            op.execute(
                f"""
                DO $$ BEGIN
                    IF EXISTS (
                        SELECT 1 FROM information_schema.columns
                        WHERE table_name = '{tbl_name}'
                          AND column_name = '{col_name}'
                          AND data_type = 'timestamp without time zone'
                    ) THEN
                        ALTER TABLE {tbl_name}
                        ALTER COLUMN {col_name} TYPE TIMESTAMPTZ
                        USING {col_name} AT TIME ZONE 'UTC';
                    END IF;
                END $$;
                """
            )

    # 3. Group A: Fail-closed strict tenant policies (all 15 existing + 12 new tables)
    for table in PREVIOUSLY_RLS_TABLES + NEW_STRICT_TENANT_TABLES:
        _enable_force_rls(table)
        _drop_all_policies(table)
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table} ON {table}
            FOR ALL
            USING (
                aegivion_is_rls_bypass()
                OR organization_id = aegivion_current_org_id()
            )
            WITH CHECK (
                aegivion_is_rls_bypass()
                OR organization_id = aegivion_current_org_id()
            );
            """
        )

    # 4. Group B: Audit log tables (tenant-scoped SELECT/INSERT/DELETE; immutable UPDATE)
    for table in AUDIT_IMMUTABLE_TABLES:
        _enable_force_rls(table)
        _drop_all_policies(table)
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_select ON {table}
            FOR SELECT USING (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_insert ON {table}
            FOR INSERT WITH CHECK (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_update ON {table}
            FOR UPDATE USING (aegivion_is_rls_bypass()) WITH CHECK (aegivion_is_rls_bypass());
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_delete ON {table}
            FOR DELETE USING (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
            """
        )

    # 5. Group C: invitations (uses org_id instead of organization_id)
    _enable_force_rls("invitations")
    _drop_all_policies("invitations")
    op.execute(
        """
        CREATE POLICY tenant_isolation_invitations ON invitations
        FOR ALL
        USING (aegivion_is_rls_bypass() OR org_id = aegivion_current_org_id())
        WITH CHECK (aegivion_is_rls_bypass() OR org_id = aegivion_current_org_id());
        """
    )

    # 6. Group D: roles (global system roles readable by authenticated tenants; mutations isolated)
    _enable_force_rls("roles")
    _drop_all_policies("roles")
    op.execute(
        """
        CREATE POLICY tenant_isolation_roles_select ON roles
        FOR SELECT USING (
            aegivion_is_rls_bypass()
            OR (organization_id IS NULL AND aegivion_current_org_id() IS NOT NULL)
            OR organization_id = aegivion_current_org_id()
        );
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_roles_insert ON roles
        FOR INSERT WITH CHECK (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_roles_update ON roles
        FOR UPDATE USING (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id())
        WITH CHECK (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_roles_delete ON roles
        FOR DELETE USING (aegivion_is_rls_bypass() OR organization_id = aegivion_current_org_id());
        """
    )

    # 7. Group E: knowledge_documents & knowledge_chunks (GLOBAL/SYSTEM read; ORGANIZATION write)
    for table in ("knowledge_documents", "knowledge_chunks"):
        _enable_force_rls(table)
        _drop_all_policies(table)
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_select ON {table}
            FOR SELECT USING (
                aegivion_is_rls_bypass()
                OR (scope::text IN ('GLOBAL', 'SYSTEM') AND organization_id IS NULL AND aegivion_current_org_id() IS NOT NULL)
                OR organization_id = aegivion_current_org_id()
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_insert ON {table}
            FOR INSERT WITH CHECK (
                aegivion_is_rls_bypass()
                OR (scope::text = 'ORGANIZATION' AND organization_id = aegivion_current_org_id())
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_update ON {table}
            FOR UPDATE USING (
                aegivion_is_rls_bypass()
                OR (scope::text = 'ORGANIZATION' AND organization_id = aegivion_current_org_id())
            )
            WITH CHECK (
                aegivion_is_rls_bypass()
                OR (scope::text = 'ORGANIZATION' AND organization_id = aegivion_current_org_id())
            );
            """
        )
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table}_delete ON {table}
            FOR DELETE USING (
                aegivion_is_rls_bypass()
                OR (scope::text = 'ORGANIZATION' AND organization_id = aegivion_current_org_id())
            );
            """
        )

    # 8. Group F: organizations (own org SELECT/UPDATE; creation/deletion requires explicit bypass)
    _enable_force_rls("organizations")
    _drop_all_policies("organizations")
    op.execute(
        """
        CREATE POLICY tenant_isolation_organizations_select ON organizations
        FOR SELECT USING (aegivion_is_rls_bypass() OR id = aegivion_current_org_id());
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_organizations_insert ON organizations
        FOR INSERT WITH CHECK (aegivion_is_rls_bypass());
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_organizations_update ON organizations
        FOR UPDATE USING (aegivion_is_rls_bypass() OR id = aegivion_current_org_id())
        WITH CHECK (aegivion_is_rls_bypass() OR id = aegivion_current_org_id());
        """
    )
    op.execute(
        """
        CREATE POLICY tenant_isolation_organizations_delete ON organizations
        FOR DELETE USING (aegivion_is_rls_bypass());
        """
    )

    # 9. Group G: sessions (scoped via user_id -> users.organization_id)
    _enable_force_rls("sessions")
    _drop_all_policies("sessions")
    op.execute(
        """
        CREATE POLICY tenant_isolation_sessions ON sessions
        FOR ALL
        USING (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = sessions.user_id
                  AND u.organization_id = aegivion_current_org_id()
            )
        )
        WITH CHECK (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = sessions.user_id
                  AND u.organization_id = aegivion_current_org_id()
            )
        );
        """
    )

    # 10. Group H: cloud_assets & child asset detail tables
    _enable_force_rls("cloud_assets")
    _drop_all_policies("cloud_assets")
    op.execute(
        """
        CREATE POLICY tenant_isolation_cloud_assets ON cloud_assets
        FOR ALL
        USING (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM cloud_accounts_v2 ca2
                WHERE ca2.id = cloud_assets.account_id
                  AND ca2.organization_id = aegivion_current_org_id()
            )
            OR EXISTS (
                SELECT 1 FROM cloud_accounts ca1
                WHERE ca1.id = cloud_assets.account_id
                  AND ca1.organization_id = aegivion_current_org_id()
            )
        )
        WITH CHECK (
            aegivion_is_rls_bypass()
            OR EXISTS (
                SELECT 1 FROM cloud_accounts_v2 ca2
                WHERE ca2.id = cloud_assets.account_id
                  AND ca2.organization_id = aegivion_current_org_id()
            )
            OR EXISTS (
                SELECT 1 FROM cloud_accounts ca1
                WHERE ca1.id = cloud_assets.account_id
                  AND ca1.organization_id = aegivion_current_org_id()
            )
        );
        """
    )

    for child in ("ec2_instances", "iam_users", "s3_buckets", "security_groups"):
        _enable_force_rls(child)
        _drop_all_policies(child)
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{child} ON {child}
            FOR ALL
            USING (
                aegivion_is_rls_bypass()
                OR EXISTS (
                    SELECT 1 FROM cloud_assets a
                    WHERE a.id = {child}.asset_id
                      AND (
                          EXISTS (
                              SELECT 1 FROM cloud_accounts_v2 ca2
                              WHERE ca2.id = a.account_id AND ca2.organization_id = aegivion_current_org_id()
                          )
                          OR EXISTS (
                              SELECT 1 FROM cloud_accounts ca1
                              WHERE ca1.id = a.account_id AND ca1.organization_id = aegivion_current_org_id()
                          )
                      )
                )
            )
            WITH CHECK (
                aegivion_is_rls_bypass()
                OR EXISTS (
                    SELECT 1 FROM cloud_assets a
                    WHERE a.id = {child}.asset_id
                      AND (
                          EXISTS (
                              SELECT 1 FROM cloud_accounts_v2 ca2
                              WHERE ca2.id = a.account_id AND ca2.organization_id = aegivion_current_org_id()
                          )
                          OR EXISTS (
                              SELECT 1 FROM cloud_accounts ca1
                              WHERE ca1.id = a.account_id AND ca1.organization_id = aegivion_current_org_id()
                          )
                      )
                )
            );
            """
        )


def downgrade() -> None:
    for table in reversed(ALL_NEW_RLS_TABLES):
        _drop_all_policies(table)
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")

    # Restore previous b0011/b0013 policy definition on the 15 prior RLS tables
    for table in PREVIOUSLY_RLS_TABLES:
        _drop_all_policies(table)
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table} ON {table}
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

    op.execute("DROP FUNCTION IF EXISTS aegivion_is_rls_bypass();")
    op.execute("DROP FUNCTION IF EXISTS aegivion_current_org_id();")
    op.execute(
        """
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegivion_rls_bypass') THEN
                DROP ROLE aegivion_rls_bypass;
            END IF;
        EXCEPTION WHEN dependent_objects_still_exist THEN NULL;
        END $$;
        """
    )
