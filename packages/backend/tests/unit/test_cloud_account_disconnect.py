import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import SecurityService
from app.database import get_db
from app.database.base import BaseModel
from app.main import app
from app.models.cloud import CloudAccount, CloudAsset, ScanJob
from app.models.cloud_account import CloudAccountV2
from app.models.finding import Finding
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.reports import GeneratedReport
from app.models.role import Role
from app.models.user import User


@pytest.fixture
def isolated_disconnect_env():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    BaseModel.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()

    org_a = Organization(id=uuid.uuid4(), name="Org A", slug=f"disc-a-{uuid.uuid4().hex[:6]}")
    org_b = Organization(id=uuid.uuid4(), name="Org B", slug=f"disc-b-{uuid.uuid4().hex[:6]}")
    db.add_all([org_a, org_b])
    db.flush()

    role_admin = Role(id=uuid.uuid4(), name="organization_admin", organization_id=org_a.id)
    role_viewer = Role(id=uuid.uuid4(), name="viewer", organization_id=org_a.id)
    role_analyst = Role(id=uuid.uuid4(), name="security_analyst", organization_id=org_a.id)
    db.add_all([role_admin, role_viewer, role_analyst])
    db.flush()

    user_a = User(
        id=uuid.uuid4(),
        email="admin_a@example.com",
        first_name="Admin",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_admin.id,
    )
    viewer_a = User(
        id=uuid.uuid4(),
        email="viewer_a@example.com",
        first_name="Viewer",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_viewer.id,
    )
    analyst_a = User(
        id=uuid.uuid4(),
        email="analyst_a@example.com",
        first_name="Analyst",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_analyst.id,
    )
    user_b = User(
        id=uuid.uuid4(),
        email="admin_b@example.com",
        first_name="Admin",
        last_name="B",
        password_hash="pw",
        status="active",
        organization_id=org_b.id,
        role_id=role_admin.id,
    )
    db.add_all([user_a, viewer_a, analyst_a, user_b])
    db.flush()

    db.add_all([
        OrganizationMember(user_id=user_a.id, organization_id=org_a.id, role="ORG_ADMIN"),
        OrganizationMember(user_id=viewer_a.id, organization_id=org_a.id, role="VIEWER"),
        OrganizationMember(user_id=analyst_a.id, organization_id=org_a.id, role="ANALYST"),
        OrganizationMember(user_id=user_b.id, organization_id=org_b.id, role="ORG_ADMIN"),
    ])

    acc_id = uuid.uuid4()
    pending_id = uuid.uuid4()
    acc_v1 = CloudAccount(
        id=acc_id,
        organization_id=org_a.id,
        name="My AWS",
        provider="AWS",
        provider_account_id="556501832657",
        aws_access_key_id="AKIATESTDUMMY123",
        aws_secret_access_key="secret-dummy-value",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnly",
        external_id="aegivion-ext-12345678",
        status="connected",
    )
    acc_v2 = CloudAccountV2(
        id=acc_id,
        organization_id=org_a.id,
        provider="aws",
        account_id="556501832657",
        account_name="My AWS",
        name="My AWS",
        connection_status="connected",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnly",
        external_id="aegivion-ext-12345678",
    )
    pending_v2 = CloudAccountV2(
        id=pending_id,
        organization_id=org_a.id,
        provider="aws",
        account_id=f"pending-{org_a.id}",
        account_name="Pending AWS Connection",
        connection_status="pending",
        external_id="aegivion-pending-keep",
    )
    asset_a = CloudAsset(
        id=uuid.uuid4(),
        account_id=acc_id,
        resource_id="sg:sg-079a235d409757761",
        name="aegivion-test-ssh-open-temp",
        type="security_group",
        region="ap-south-1",
        provider="AWS",
        internet_exposed=True,
    )
    scan_job_a = ScanJob(
        id=uuid.uuid4(),
        cloud_account_id=acc_id,
        organization_id=org_a.id,
        status="completed",
        assets_discovered=1,
        findings_generated=1,
    )
    finding_a = Finding(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        rule_id="AWS-SG-001",
        rule_name="Public SSH",
        resource_id="sg:sg-079a235d409757761",
        resource_name="aegivion-test-ssh-open-temp",
        resource_type="security_group",
        cloud_provider="AWS",
        title="SSH open",
        description="Port 22 exposed",
        severity="high",
        status="open",
        source="cspm",
    )
    report_a = GeneratedReport(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        cloud_account_id=acc_id,
        report_type="EXECUTIVE",
        title="Executive Report",
        status="COMPLETED",
        content={"summary": "Snapshot report"},
    )
    db.add_all([acc_v1, acc_v2, pending_v2, asset_a, scan_job_a, finding_a, report_a])
    db.commit()

    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    sec = SecurityService()
    yield {
        "client": TestClient(app),
        "db": db,
        "org_a": org_a,
        "acc_id": acc_id,
        "pending_id": pending_id,
        "token_admin_a": sec.create_access_token(user_id=str(user_a.id), org_id=str(org_a.id), role="organization_admin"),
        "token_viewer_a": sec.create_access_token(user_id=str(viewer_a.id), org_id=str(org_a.id), role="viewer"),
        "token_analyst_a": sec.create_access_token(user_id=str(analyst_a.id), org_id=str(org_a.id), role="security_analyst"),
        "token_admin_b": sec.create_access_token(user_id=str(user_b.id), org_id=str(org_b.id), role="organization_admin"),
    }
    app.dependency_overrides.clear()
    db.close()


def test_disconnect_requires_admin_rbac_and_enforces_tenant_isolation(isolated_disconnect_env, monkeypatch):
    from app.repositories.organization_repository import OrganizationRepository

    orig_get_membership = OrganizationRepository.get_membership
    monkeypatch.setattr(
        OrganizationRepository,
        "get_membership",
        lambda self, user_id, organization_id: orig_get_membership(self, uuid.UUID(str(user_id)), uuid.UUID(str(organization_id))),
    )

    client = isolated_disconnect_env["client"]
    acc_id = str(isolated_disconnect_env["acc_id"])
    pending_id = str(isolated_disconnect_env["pending_id"])

    # Unauthenticated -> 401
    assert client.delete(f"/api/v1/cloud-accounts/{acc_id}").status_code == 401

    # Viewer & Analyst -> 403
    assert (
        client.delete(
            f"/api/v1/cloud-accounts/{acc_id}",
            headers={"Authorization": f"Bearer {isolated_disconnect_env['token_viewer_a']}"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/cloud-accounts/{acc_id}",
            headers={"Authorization": f"Bearer {isolated_disconnect_env['token_analyst_a']}"},
        ).status_code
        == 403
    )

    # Cross-tenant Org B admin -> 404
    assert (
        client.delete(
            f"/api/v1/cloud-accounts/{acc_id}",
            headers={"Authorization": f"Bearer {isolated_disconnect_env['token_admin_b']}"},
        ).status_code
        == 404
    )

    # Pending setup External ID row cannot be deleted as an active account -> 404
    assert (
        client.delete(
            f"/api/v1/cloud-accounts/{pending_id}",
            headers={"Authorization": f"Bearer {isolated_disconnect_env['token_admin_a']}"},
        ).status_code
        == 404
    )


def test_disconnect_scrubs_credentials_preserves_data_and_never_calls_aws(isolated_disconnect_env, monkeypatch):
    from app.repositories.organization_repository import OrganizationRepository

    orig_get_membership = OrganizationRepository.get_membership
    monkeypatch.setattr(
        OrganizationRepository,
        "get_membership",
        lambda self, user_id, organization_id: orig_get_membership(self, uuid.UUID(str(user_id)), uuid.UUID(str(organization_id))),
    )

    client = isolated_disconnect_env["client"]
    db = isolated_disconnect_env["db"]
    org_a = isolated_disconnect_env["org_a"]
    acc_id = isolated_disconnect_env["acc_id"]
    pending_id = isolated_disconnect_env["pending_id"]
    admin_headers = {"Authorization": f"Bearer {isolated_disconnect_env['token_admin_a']}"}

    # Confirm listed before disconnect
    before_list = client.get("/api/v1/cloud-accounts", headers=admin_headers)
    assert before_list.status_code == 200
    assert len(before_list.json()["data"]) == 1

    with patch("boto3.client") as mock_boto_client, patch("boto3.Session") as mock_boto_session:
        res = client.delete(f"/api/v1/cloud-accounts/{acc_id}", headers=admin_headers)
        assert mock_boto_client.call_count == 0
        assert mock_boto_session.call_count == 0

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["success"] is True
    assert body["status"] == "disconnected"
    assert body["aws_resources_modified"] is False
    assert body["preserved_records"] == {
        "assets": 1,
        "findings": 1,
        "scan_jobs": 1,
        "reports": 1,
    }

    # Disconnected account no longer returned in Cloud Accounts list
    after_list = client.get("/api/v1/cloud-accounts", headers=admin_headers)
    assert after_list.status_code == 200
    assert after_list.json()["data"] == []

    # Dependent assets, findings, scan_jobs, and reports remain preserved
    assert db.query(CloudAsset).filter(CloudAsset.account_id == acc_id).count() == 1
    assert db.query(ScanJob).filter(ScanJob.organization_id == org_a.id).count() == 1
    assert db.query(Finding).filter(Finding.organization_id == org_a.id).count() == 1
    assert db.query(GeneratedReport).filter(GeneratedReport.organization_id == org_a.id).count() == 1

    # Stored credentials wiped on both V1 and V2 rows; pending setup row untouched
    db.expire_all()
    v1_row = db.query(CloudAccount).filter(CloudAccount.id == acc_id).first()
    v2_row = db.query(CloudAccountV2).filter(CloudAccountV2.id == acc_id).first()
    pending_row = db.query(CloudAccountV2).filter(CloudAccountV2.id == pending_id).first()

    assert v1_row.status == "disconnected" and v1_row.is_active is False
    assert v1_row.role_arn is None and v1_row.external_id is None
    assert v1_row.aws_access_key_id is None and v1_row.aws_secret_access_key is None

    assert v2_row.connection_status == "disconnected" and v2_row.is_active is False
    assert v2_row.role_arn is None and v2_row.external_id is None

    assert pending_row.connection_status == "pending" and pending_row.external_id == "aegivion-pending-keep"

    # Syncing disconnected account fails cleanly; second disconnect returns 404
    sync_res = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync", headers=admin_headers)
    assert sync_res.status_code == 400
    repeat_res = client.delete(f"/api/v1/cloud-accounts/{acc_id}", headers=admin_headers)
    assert repeat_res.status_code == 404
