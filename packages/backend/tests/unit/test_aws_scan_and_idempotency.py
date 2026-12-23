import uuid
from unittest.mock import MagicMock, patch
import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud import CloudAccount, CloudAsset
from app.models.cloud_account import CloudAccountV2
from app.core.security import SecurityService
from app.cloud.aws.sync import AWSCloudSync
from app.cloud.aws.client import AWSSessionError


@pytest.fixture
def scan_org_client():
    from app.database.session import PrivilegedSessionLocal, set_session_tenant, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    set_system_rls_bypass(db, True)
    org = Organization(name="Scan Org", slug=f"scan-org-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"scanner_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Scan",
        last_name="Admin",
        password_hash="fakehash",
        status="active",
        organization_id=org.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    db.add(OrganizationMember(user_id=user.id, organization_id=org.id, role="ORG_ADMIN"))

    acc_id = uuid.uuid4()
    v2 = CloudAccountV2(
        id=acc_id,
        organization_id=org.id,
        provider="aws",
        account_id="556501832657",
        account_name="My AWS",
        name="My AWS",
        default_region="us-east-1",
        connection_status="connected",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        external_id="aegivion-test-ext-1234",
    )
    v1 = CloudAccount(
        id=acc_id,
        organization_id=org.id,
        provider="AWS",
        provider_account_id="556501832657",
        name="My AWS",
        aws_region="us-east-1",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        external_id="aegivion-test-ext-1234",
        status="connected",
    )
    db.add_all([v2, v1])
    db.commit()

    token = SecurityService().create_access_token(
        user_id=str(user.id), org_id=str(org.id), role="organization_admin"
    )
    set_system_rls_bypass(db, False)
    set_session_tenant(db, org.id)
    client = TestClient(app)
    client.headers.update({"Authorization": f"Bearer {token}"})

    yield {"client": client, "db": db, "org": org, "acc_id": acc_id}

    try:
        set_system_rls_bypass(db, True)
        db.query(CloudAsset).filter(CloudAsset.account_id == acc_id).delete(synchronize_session=False)
        db.query(CloudAccount).filter(CloudAccount.organization_id == org.id).delete(synchronize_session=False)
        db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org.id).delete(synchronize_session=False)
        db.delete(org)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        set_system_rls_bypass(db, False)
        db.close()


def test_successful_scan_persists_assets_and_updates_last_success(scan_org_client):
    client = scan_org_client["client"]
    db = scan_org_client["db"]
    acc_id = scan_org_client["acc_id"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "556501832657",
        "Arn": "arn:aws:sts::556501832657:assumed-role/AegivionReadOnlyAuditRole/AegivionCloudSession",
    }
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    sample_ec2 = [{"asset_id": "arn:aws:ec2:us-east-1:556501832657:instance/i-001", "name": "web-1", "region": "us-east-1"}]
    sample_s3 = [{"asset_id": "arn:aws:s3:::aegivion-test-bucket", "name": "aegivion-test-bucket", "region": "us-east-1", "internet_exposed": True}]

    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table, \
         patch("app.cloud.aws.sync.EC2Collector.collect", return_value=sample_ec2), \
         patch("app.cloud.aws.sync.S3Collector.collect", return_value=sample_s3), \
         patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]):
        mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
        res = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync")

    assert res.status_code == 200, res.text
    body = res.json()
    assert body["success"] is True
    assert body["status"] == "HEALTHY"
    assert body["assets_discovered"] == 2

    db.expire_all()
    assets = db.query(CloudAsset).filter(CloudAsset.account_id == acc_id).all()
    assert len(assets) == 2
    v1 = db.query(CloudAccount).filter(CloudAccount.id == acc_id).first()
    assert v1.status == "HEALTHY"
    assert v1.last_success_at is not None


def test_sync_fails_on_assume_role_error(scan_org_client):
    client = scan_org_client["client"]
    acc_id = scan_org_client["acc_id"]

    with patch("app.cloud.aws.client.get_aws_session", side_effect=AWSSessionError("TRUST_POLICY_MISMATCH", "Trust policy rejected", 403)), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table:
        mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
        res = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync")

    assert res.status_code == 403
    assert "Trust policy rejected" in res.json()["detail"]


def test_sync_fails_on_discovery_permission_denied(scan_org_client):
    client = scan_org_client["client"]
    acc_id = scan_org_client["acc_id"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {"Account": "556501832657", "Arn": "arn:aws:sts::556501832657:assumed-role/R/S"}
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table, \
         patch("app.cloud.aws.sync.EC2Collector.collect", side_effect=ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "DescribeInstances")):
        mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
        res = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync")

    assert res.status_code == 403
    assert "DISCOVERY_PERMISSION_DENIED" in res.json()["detail"]


def test_sync_fails_on_unexpected_discovery_and_db_persistence_error(scan_org_client):
    client = scan_org_client["client"]
    acc_id = scan_org_client["acc_id"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {"Account": "556501832657", "Arn": "arn:aws:sts::556501832657:assumed-role/R/S"}
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    # 1. Unexpected discovery error
    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table, \
         patch("app.cloud.aws.sync.EC2Collector.collect", side_effect=RuntimeError("Collector crash")):
        mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
        res = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync")
    assert res.status_code == 502

    # 2. DB persistence error
    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table, \
         patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[{"asset_id": "i-1"}]), \
         patch("app.cloud.aws.sync.S3Collector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]), \
         patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]), \
         patch.object(AWSCloudSync, "_persist_assets", side_effect=RuntimeError("column does not exist")):
        mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
        res_db = client.post(f"/api/v1/cloud-accounts/{acc_id}/sync")
    assert res_db.status_code == 502
    assert "Database persistence failed" in res_db.json()["detail"]


def test_idempotent_cloud_account_creation_prevents_duplicates(scan_org_client):
    client = scan_org_client["client"]
    db = scan_org_client["db"]
    org = scan_org_client["org"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {"Account": "556501832657"}
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.api.v1.cloud_accounts.AWSCloudSync") as mock_sync_cls, \
         patch("app.api.v1.cloud_accounts.supabase.table") as mock_table:
        mock_sync_cls.return_value.run_sync.return_value = True
        mock_sync_cls.return_value.last_assets_discovered = 3

        res = client.post("/api/v1/cloud-accounts", json={
            "name": "My AWS Updated",
            "provider": "aws",
            "role_arn": "arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            "external_id": "aegivion-test-ext-1234",
        })

    assert res.status_code == 200
    assert res.json().get("reused_existing") is True
    mock_table.return_value.insert.assert_not_called()

    db.expire_all()
    count_v1 = db.query(CloudAccount).filter(CloudAccount.organization_id == org.id).count()
    assert count_v1 == 1

    # Also verify list_cloud_accounts never returns "None" for account_id
    listed = client.get("/api/v1/cloud-accounts").json()["data"]
    assert len(listed) == 1
    assert listed[0]["account_id"] == "556501832657"
