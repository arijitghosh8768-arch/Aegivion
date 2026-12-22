import os
import uuid
import pytest
from sqlalchemy import text
from app.database.session import PrivilegedSessionLocal, SessionLocal, set_session_tenant, set_system_rls_bypass
from app.models.organization import Organization
from app.models.finding import Finding, FindingSeverity, FindingStatus
from app.models.cloud import CloudAccount

ROLE_INITIALIZED = False

def ensure_test_role(db):
    """
    Ensure an unprivileged role without BYPASSRLS exists and is granted to current user.
    In PostgreSQL, superusers and roles with BYPASSRLS always bypass RLS policies even with FORCE RLS.
    Switching to a non-bypass role via SET ROLE allows testing real tenant isolation.
    """
    global ROLE_INITIALIZED
    bind = db.get_bind()
    if bind and bind.dialect.name == "postgresql":
        try:
            db.execute(text("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'test_app_user') THEN CREATE ROLE test_app_user WITH LOGIN INHERIT; END IF; END $$;"))
            db.execute(text("GRANT test_app_user TO postgres;"))
            db.execute(text("GRANT ALL ON ALL TABLES IN SCHEMA public TO test_app_user;"))
            db.execute(text("GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO test_app_user;"))
            db.execute(text("GRANT ALL ON SCHEMA public TO test_app_user;"))
            db.commit()
            ROLE_INITIALIZED = True
        except Exception:
            db.rollback()

def open_app_session(priv_db):
    """Session that runs as a non-bypass role (aegivion_app or test_app_user)."""
    if priv_db.get_bind().dialect.name != "postgresql":
        return SessionLocal(), None
    is_super = priv_db.execute(
        text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
    ).scalar()
    if not is_super:
        return SessionLocal(), None
    assert ROLE_INITIALIZED, "could not create test_app_user; RLS cannot be tested"
    conn = priv_db.get_bind().connect()
    conn.execute(text("SET SESSION AUTHORIZATION test_app_user"))
    conn.commit()
    return SessionLocal(bind=conn), conn


def close_app_session(db, conn):
    db.close()
    if conn is not None:
        conn.rollback()
        conn.execute(text("RESET SESSION AUTHORIZATION"))
        conn.commit()
        conn.close()


def test_rls_tenant_isolation_select_and_insert():
    """
    Test PostgreSQL Row-Level Security:
    1. Create Org A and Org B with associated CloudAccounts and Findings.
    2. Switch session context to Org A using set_session_tenant().
    3. Querying findings should ONLY return Org A's findings. Org B findings must be invisible.
    4. Attempting to insert an Org B finding while in Org A's context must be rejected by RLS.
    """
    priv_db = PrivilegedSessionLocal() if PrivilegedSessionLocal is not None else SessionLocal()
    ensure_test_role(priv_db)
    db, app_conn = open_app_session(priv_db)

    org_a_id = uuid.uuid4()
    org_a_slug = f"org-a-{uuid.uuid4().hex[:8]}"
    org_a = Organization(id=org_a_id, name="Tenant Org A", slug=org_a_slug)

    org_b_id = uuid.uuid4()
    org_b_slug = f"org-b-{uuid.uuid4().hex[:8]}"
    org_b = Organization(id=org_b_id, name="Tenant Org B", slug=org_b_slug)

    set_system_rls_bypass(priv_db, True)
    priv_db.add_all([org_a, org_b])
    priv_db.commit()

    finding_a_id = uuid.uuid4()
    finding_b_id = uuid.uuid4()

    # Create findings for Org A and Org B in explicit system bypass mode
    set_system_rls_bypass(priv_db, True)

    finding_a = Finding(
        id=finding_a_id,
        organization_id=org_a_id,
        title="Org A Open S3 Bucket",
        description="Public access granted in Org A",
        severity=FindingSeverity.HIGH,
        status=FindingStatus.OPEN,
        resource_id="arn:aws:s3:::org-a-data",
        resource_name="org-a-data",
        resource_type="s3_bucket",
        cloud_provider="aws",
        rule_id="RULE-S3-001",
        rule_name="S3 Public Access"
    )

    finding_b = Finding(
        id=finding_b_id,
        organization_id=org_b_id,
        title="Org B SSH Exposed",
        description="Port 22 open in Org B",
        severity=FindingSeverity.CRITICAL,
        status=FindingStatus.OPEN,
        resource_id="arn:aws:ec2:::instance/i-org-b-01",
        resource_name="i-org-b-01",
        resource_type="ec2_instance",
        cloud_provider="aws",
        rule_id="RULE-EC2-001",
        rule_name="EC2 SSH Public"
    )

    priv_db.add_all([finding_a, finding_b])
    priv_db.commit()

    # Expire and detach so expired attribute loader doesn't attempt to reload across tenants
    db.expunge_all()

    try:
        # Switch to non-bypass role for testing RLS enforcement
        if ROLE_INITIALIZED:
            db.execute(text("SET LOCAL ROLE test_app_user;"))

        # --- TEST 0: Missing / Invalid context must fail CLOSED ---
        set_session_tenant(db, None)
        assert db.execute(
            text("SELECT id FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall() == []

        set_session_tenant(db, "not-a-valid-uuid")
        assert db.execute(
            text("SELECT id FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall() == []

        # --- TEST 0b: Forged user-settable custom GUCs MUST NOT grant bypass ---
        db.execute(text("SELECT set_config('app.rls_bypass', 'on', true)"))
        assert db.execute(
            text("SELECT id FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall() == []

        db.execute(text("SELECT set_config('app.current_org_id', 'bypass', true)"))
        assert db.execute(
            text("SELECT id FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall() == []

        # Ordinary application role without membership cannot activate aegivion_rls_bypass
        if ROLE_INITIALIZED:
            with pytest.raises(Exception):
                db.execute(text("SET LOCAL ROLE aegivion_rls_bypass"))
            db.rollback()
            db.execute(text("SET LOCAL ROLE test_app_user;"))

        # --- TEST 1: Tenant Org A Context ---
        db.rollback()
        set_session_tenant(db, str(org_a_id))

        # Query findings via direct SQL
        res = db.execute(
            text("SELECT id, organization_id, title FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall()
        visible_finding_ids = [r[0] for r in res]
        visible_org_ids = {r[1] for r in res}

        # Assert Org A sees its own finding, but Org B finding is completely hidden by RLS
        assert finding_a_id in visible_finding_ids
        assert finding_b_id not in visible_finding_ids
        assert visible_org_ids == {org_a_id}

        # Query via ORM
        orm_findings = db.query(Finding).filter(Finding.id.in_([finding_a_id, finding_b_id])).all()
        orm_finding_ids = [f.id for f in orm_findings]
        assert finding_a_id in orm_finding_ids
        assert finding_b_id not in orm_finding_ids

        # --- TEST 2: Tenant Cross-Org INSERT Protection ---
        # Attempt to insert a record belonging to Org B while in Org A's context
        illegal_finding = Finding(
            id=uuid.uuid4(),
            organization_id=org_b_id,
            title="Illegal Cross-Tenant Finding",
            description="Trying to inject finding into Org B",
            severity=FindingSeverity.LOW,
            status=FindingStatus.OPEN,
            resource_id="arn:aws:s3:::org-b-fake",
            resource_name="org-b-fake",
            resource_type="s3_bucket",
            cloud_provider="aws",
            rule_id="RULE-S3-002",
            rule_name="Illegal S3"
        )
        db.add(illegal_finding)

        with pytest.raises(Exception) as exc_info:
            db.commit()

        # Confirm the failure is due to RLS policy violation check
        err_str = str(exc_info.value).lower()
        assert "row-level security" in err_str or "policy" in err_str or "check" in err_str
        db.rollback()

        # Re-apply non-bypass role after rollback (since rollback resets connection role in PostgreSQL)
        if ROLE_INITIALIZED:
            db.execute(text("SET LOCAL ROLE test_app_user;"))

        # --- TEST 3: Tenant Org B Context ---
        set_session_tenant(db, str(org_b_id))
        res_b = db.execute(
            text("SELECT id, organization_id, title FROM findings WHERE id IN (:fa, :fb);"),
            {"fa": str(finding_a_id), "fb": str(finding_b_id)}
        ).fetchall()
        visible_b_ids = [r[0] for r in res_b]

        assert finding_b_id in visible_b_ids
        assert finding_a_id not in visible_b_ids

    finally:
        # Reset to bypass mode for clean teardown
        close_app_session(db, app_conn)
        set_system_rls_bypass(priv_db, True)
        priv_db.execute(text("DELETE FROM findings WHERE id IN (:fa, :fb)"), {"fa": str(finding_a_id), "fb": str(finding_b_id)})
        priv_db.execute(text("DELETE FROM organizations WHERE id IN (:oa, :ob)"), {"oa": str(org_a_id), "ob": str(org_b_id)})
        priv_db.commit()
        set_system_rls_bypass(priv_db, False)
        priv_db.close()

def test_rls_cloud_accounts_isolation():
    """Verify cloud_accounts table respects RLS."""
    priv_db = PrivilegedSessionLocal() if PrivilegedSessionLocal is not None else SessionLocal()
    ensure_test_role(priv_db)
    db, app_conn = open_app_session(priv_db)

    org_a_id = uuid.uuid4()
    org_a_slug = f"org-cloud-a-{uuid.uuid4().hex[:8]}"
    org_a = Organization(id=org_a_id, name="Cloud Org A", slug=org_a_slug)

    org_b_id = uuid.uuid4()
    org_b_slug = f"org-cloud-b-{uuid.uuid4().hex[:8]}"
    org_b = Organization(id=org_b_id, name="Cloud Org B", slug=org_b_slug)

    set_system_rls_bypass(priv_db, True)
    priv_db.add_all([org_a, org_b])
    priv_db.commit()

    acc_a_id = uuid.uuid4()
    acc_b_id = uuid.uuid4()

    set_system_rls_bypass(priv_db, True)

    acc_a = CloudAccount(
        id=acc_a_id,
        name="Org A AWS Account",
        provider="AWS",
        organization_id=org_a_id
    )
    acc_b = CloudAccount(
        id=acc_b_id,
        name="Org B AWS Account",
        provider="AWS",
        organization_id=org_b_id
    )
    priv_db.add_all([acc_a, acc_b])
    priv_db.commit()

    db.expunge_all()

    try:
        if ROLE_INITIALIZED:
            db.execute(text("SET LOCAL ROLE test_app_user;"))

        db.rollback()
        set_session_tenant(db, str(org_a_id))
        res = db.execute(
            text("SELECT id, organization_id FROM cloud_accounts WHERE id IN (:aa, :ab);"),
            {"aa": str(acc_a_id), "ab": str(acc_b_id)}
        ).fetchall()
        acc_ids = [r[0] for r in res]

        assert acc_a_id in acc_ids
        assert acc_b_id not in acc_ids

    finally:
        close_app_session(db, app_conn)
        set_system_rls_bypass(priv_db, True)
        priv_db.execute(text("DELETE FROM cloud_accounts WHERE id IN (:aa, :ab)"), {"aa": str(acc_a_id), "ab": str(acc_b_id)})
        priv_db.execute(text("DELETE FROM organizations WHERE id IN (:oa, :ob)"), {"oa": str(org_a_id), "ob": str(org_b_id)})
        priv_db.commit()
        set_system_rls_bypass(priv_db, False)
        priv_db.close()
