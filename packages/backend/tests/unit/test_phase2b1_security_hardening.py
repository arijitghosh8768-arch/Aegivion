import uuid
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud import CloudAccount, CloudAsset, ScanJob, ScanStatus
from app.models.cloud_account import CloudAccountV2
from app.models.finding import Finding
from app.models.invitation import Invitation
from app.core.security import SecurityService


def _open_priv_db():
    import pytest
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)
    return db


def _close_priv_db(db):
    from app.database.session import set_system_rls_bypass
    set_system_rls_bypass(db, False)
    db.close()


def _create_org_with_user(db, role_name="organization_admin", member_role="ORG_ADMIN", prefix="P2B1"):
    org = Organization(name=f"{prefix} {uuid.uuid4().hex[:6]}", slug=f"p2b1-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        role = Role(name=role_name, organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"{prefix.lower()}_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Test",
        last_name="User",
        password_hash="fakehash",
        status="active",
        organization_id=org.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    db.add(OrganizationMember(user_id=user.id, organization_id=org.id, role=member_role))
    db.commit()

    token = SecurityService().create_access_token(
        user_id=str(user.id), org_id=str(org.id), role=role_name
    )
    client = TestClient(app)
    client.headers.update({"Authorization": f"Bearer {token}"})
    return org, user, client


def _cleanup_org(db, org_id):
    try:
        db.query(Invitation).filter(Invitation.org_id == org_id).delete(synchronize_session=False)
        db.query(ScanJob).filter(ScanJob.organization_id == org_id).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.organization_id == org_id).delete(synchronize_session=False)
        v2_ids = [r[0] for r in db.query(CloudAccountV2.id).filter(CloudAccountV2.organization_id == org_id).all()]
        if v2_ids:
            db.query(CloudAsset).filter(CloudAsset.account_id.in_(v2_ids)).delete(synchronize_session=False)
        db.query(CloudAccount).filter(CloudAccount.organization_id == org_id).delete(synchronize_session=False)
        db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org_id).delete(synchronize_session=False)
        db.query(Organization).filter(Organization.id == org_id).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()


def test_unauthenticated_requests_return_401():
    anon = TestClient(app)
    rand_id = str(uuid.uuid4())
    assert anon.get(f"/api/v1/scans/{rand_id}").status_code == 401
    assert anon.get("/api/v1/dashboard/overview").status_code == 401
    assert anon.post("/api/v1/scans/start", json={"cloud_account_id": rand_id}).status_code == 401
    assert anon.post("/api/v1/billing/upgrade", json={"tier": "enterprise"}).status_code == 401
    assert anon.get(f"/api/v1/orgs/{rand_id}/invitations").status_code == 401


def test_integration_scans_and_overview_enforce_tenant_isolation():
    db = _open_priv_db()
    org_a, _, client_a = _create_org_with_user(db, prefix="IntOrgA")
    org_b, _, _ = _create_org_with_user(db, prefix="IntOrgB")

    try:
        acc_b_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_b_id,
                organization_id=org_b.id,
                provider="AWS",
                provider_account_id="999900001111",
                name="Org B Secret Account",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        db.flush()
        scan_b = ScanJob(
            id=uuid.uuid4(),
            cloud_account_id=acc_b_id,
            organization_id=org_b.id,
            status=ScanStatus.COMPLETED,
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            assets_discovered=7,
            findings_generated=3,
        )
        db.add(scan_b)
        db.add(
            Finding(
                id=uuid.uuid4(),
                organization_id=org_b.id,
                title="Org B Critical",
                description="Private",
                severity="critical",
                status="open",
                source="cspm",
                resource_id=f"arn:aws:s3:::org-b-{uuid.uuid4().hex[:6]}",
                resource_name="org-b-bucket",
                resource_type="s3_bucket",
                resource_region="ap-south-1",
                cloud_provider="AWS",
                rule_id="AWS-S3-001",
                rule_name="S3 Public",
                risk_score=90.0,
            )
        )
        db.commit()

        # Cross-tenant scan status -> 404
        assert client_a.get(f"/api/v1/scans/{scan_b.id}").status_code == 404
        # Invalid scan ID -> 400 (no mock fallback)
        assert client_a.get("/api/v1/scans/not-a-uuid").status_code == 400
        # Cross-tenant scan start -> 404
        assert client_a.post("/api/v1/scans/start", json={"cloud_account_id": str(acc_b_id)}).status_code == 404
        # Invalid account ID -> 400 (no fabricated uuid4 org)
        assert client_a.post("/api/v1/scans/start", json={"cloud_account_id": "invalid-id"}).status_code == 400

        # Dashboard overview for Org A must NOT leak Org B's accounts or findings
        ov_res = client_a.get("/api/v1/dashboard/overview")
        assert ov_res.status_code == 200, ov_res.text
        ov = ov_res.json()
        assert ov["critical_findings"] == 0
        assert ov["total_assets"] == 0
        assert ov["accounts"] == []
        assert ov["trend_data"] == []
    finally:
        _cleanup_org(db, org_a.id)
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)


def test_billing_upgrade_rbac_and_admin_policy():
    db = _open_priv_db()
    org, _, admin_client = _create_org_with_user(db, role_name="organization_admin", member_role="ORG_ADMIN", prefix="BillAdmin")

    try:
        viewer_role = db.query(Role).filter(Role.name == "viewer").first()
        if not viewer_role:
            viewer_role = Role(name="viewer", organization_id=org.id)
            db.add(viewer_role)
            db.flush()

        viewer = User(
            email=f"bill_viewer_{uuid.uuid4().hex[:6]}@example.com",
            first_name="View",
            last_name="Only",
            password_hash="fakehash",
            status="active",
            organization_id=org.id,
            role_id=viewer_role.id,
        )
        db.add(viewer)
        db.flush()
        db.add(OrganizationMember(user_id=viewer.id, organization_id=org.id, role="VIEWER"))
        db.commit()

        viewer_token = SecurityService().create_access_token(
            user_id=str(viewer.id), org_id=str(org.id), role="viewer"
        )
        viewer_client = TestClient(app)
        viewer_client.headers.update({"Authorization": f"Bearer {viewer_token}"})

        # Viewer must get 403
        assert viewer_client.post("/api/v1/billing/upgrade", json={"tier": "enterprise"}).status_code == 403

        # Admin can switch to valid tier, invalid tier returns 400
        assert admin_client.post("/api/v1/billing/upgrade", json={"tier": "invalid"}).status_code == 400
        ok = admin_client.post("/api/v1/billing/upgrade", json={"tier": "pro"})
        assert ok.status_code == 200, ok.text
        assert ok.json()["subscription_plan"] == "pro"
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_invitations_list_rbac_and_org_settings_uuid():
    db = _open_priv_db()
    org_a, _, admin_a = _create_org_with_user(db, role_name="organization_admin", member_role="ORG_ADMIN", prefix="InvAdminA")
    org_b, _, _ = _create_org_with_user(db, role_name="organization_admin", member_role="ORG_ADMIN", prefix="InvAdminB")

    try:
        viewer_role = db.query(Role).filter(Role.name == "viewer").first()
        if not viewer_role:
            viewer_role = Role(name="viewer", organization_id=org_a.id)
            db.add(viewer_role)
            db.flush()

        viewer = User(
            email=f"inv_viewer_{uuid.uuid4().hex[:6]}@example.com",
            first_name="View",
            last_name="Only",
            password_hash="fakehash",
            status="active",
            organization_id=org_a.id,
            role_id=viewer_role.id,
        )
        db.add(viewer)
        db.flush()
        db.add(OrganizationMember(user_id=viewer.id, organization_id=org_a.id, role="VIEWER"))
        db.commit()

        viewer_token = SecurityService().create_access_token(
            user_id=str(viewer.id), org_id=str(org_a.id), role="viewer"
        )
        viewer_client = TestClient(app)
        viewer_client.headers.update({"Authorization": f"Bearer {viewer_token}"})

        # Viewer gets 403 listing invitations
        assert viewer_client.get(f"/api/v1/orgs/{org_a.id}/invitations").status_code == 403
        # Admin gets 200 for own org, 403 for other org
        assert admin_a.get(f"/api/v1/orgs/{org_a.id}/invitations").status_code == 200
        assert admin_a.get(f"/api/v1/orgs/{org_b.id}/invitations").status_code == 403

        # Settings rejects hardcoded "org-1", allows real org UUID
        assert admin_a.get("/api/v1/orgs/org-1/settings").status_code in (400, 403)
        assert admin_a.get(f"/api/v1/orgs/{org_a.id}/settings").status_code == 200
    finally:
        _cleanup_org(db, org_a.id)
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)
