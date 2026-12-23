import pytest
import uuid
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember

@pytest.fixture
def auth_client():
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)
    org = Organization(name="Cloud Account Test Org", slug=f"ca-org-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"cloud_tester_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Cloud",
        last_name="Admin",
        password_hash="fakehash",
        status="active",
        organization_id=org.id,
        role_id=role.id
    )
    db.add(user)
    db.flush()

    member = OrganizationMember(user_id=user.id, organization_id=org.id, role="ORG_ADMIN")
    db.add(member)
    db.commit()

    from app.core.security import SecurityService
    token = SecurityService().create_access_token(user_id=str(user.id), org_id=str(org.id), role="organization_admin")

    client = TestClient(app)
    client.headers.update({"Authorization": f"Bearer {token}"})

    payload = {
        "client": client,
        "org_id": str(org.id),
        "db": db
    }
    set_system_rls_bypass(db, False)
    from app.database.session import set_session_tenant
    set_session_tenant(db, org.id)
    yield payload

    try:
        set_system_rls_bypass(db, True)
        db.delete(org)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        set_system_rls_bypass(db, False)
        db.close()

def test_add_cloud_account_with_iam_role(auth_client):
    """Verify backend accepts role_arn and external_id, calls STS caller identity, and saves account."""
    client = auth_client["client"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {"Account": "123456789012"}
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.AWSCloudSync.run_sync", return_value=True), \
         patch("app.api.v1.cloud_accounts.supabase.table") as mock_table:

        mock_insert = MagicMock()
        mock_insert.execute.return_value = MagicMock(data=[{
            "id": "acc-uuid-1",
            "name": "Prod AWS Account",
            "provider": "aws",
            "provider_account_id": "123456789012",
            "role_arn": "arn:aws:iam::123456789012:role/AegivionScanner",
            "external_id": "aegivion-ext-12345"
        }])
        mock_table.return_value.insert.return_value = mock_insert

        payload = {
            "name": "Prod AWS Account",
            "provider": "aws",
            "role_arn": "arn:aws:iam::123456789012:role/AegivionScanner",
            "external_id": "aegivion-ext-12345"
        }

        res = client.post("/api/v1/cloud-accounts", json=payload)
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["provider_account_id"] == "123456789012"
        assert data["status"] == "HEALTHY"

        # Verify CloudAccount SQLAlchemy model also persists provider_account_id
        from app.models.cloud import CloudAccount
        db = auth_client["db"]
        db.expire_all()
        saved_acc = db.query(CloudAccount).filter(
            CloudAccount.organization_id == uuid.UUID(auth_client["org_id"]),
            CloudAccount.provider_account_id == "123456789012",
        ).first()
        assert saved_acc is not None
        assert saved_acc.provider_account_id == "123456789012"


def test_add_cloud_account_reuses_preverified_session_for_sync(auth_client):
    """Ensure add_cloud_account does not perform a redundant second STS AssumeRole call."""
    client = auth_client["client"]

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "556501832657",
        "Arn": "arn:aws:sts::556501832657:assumed-role/AegivionReadOnlyAuditRole/session",
    }
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session) as mock_get_session, \
         patch("app.cloud.aws.sync.AWSCloudSync.run_sync", return_value=True), \
         patch("app.api.v1.cloud_accounts.supabase.table") as mock_table:

        mock_insert = MagicMock()
        mock_insert.execute.return_value = MagicMock(data=[{
            "id": str(uuid.uuid4()),
            "name": "Audit AWS",
            "provider": "aws",
            "provider_account_id": "556501832657",
            "role_arn": "arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            "external_id": "aegivion-aimgLPaR8WG0bHURNrNwKrBe",
        }])
        mock_table.return_value.insert.return_value = mock_insert

        payload = {
            "name": "Audit AWS",
            "provider": "aws",
            "role_arn": "arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            "external_id": "aegivion-aimgLPaR8WG0bHURNrNwKrBe",
        }

        res = client.post("/api/v1/cloud-accounts", json=payload)
        assert res.status_code == 200, res.text
        data = res.json()
        assert data["status"] == "HEALTHY"
        assert mock_get_session.call_count == 1


def test_sync_cloud_account_falls_back_to_v1_role_and_external_id(auth_client):
    """Ensure manual sync falls back to V1 role_arn/external_id if V2 fields are null."""
    from app.models.cloud import CloudAccount
    from app.models.cloud_account import CloudAccountV2

    client = auth_client["client"]
    db = auth_client["db"]
    org_uuid = uuid.UUID(auth_client["org_id"])
    acc_uuid = uuid.uuid4()

    db.add(CloudAccount(
        id=acc_uuid,
        organization_id=org_uuid,
        name="Fallback AWS",
        provider="AWS",
        provider_account_id="556501832657",
        role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
        external_id="aegivion-ext-fallback-123",
        status="HEALTHY",
    ))
    db.add(CloudAccountV2(
        id=acc_uuid,
        organization_id=org_uuid,
        provider="aws",
        account_id="556501832657",
        account_name="Fallback AWS",
        name="Fallback AWS",
        default_region="ap-south-1",
        connection_status="connected",
        role_arn=None,
        external_id=None,
    ))
    db.commit()

    captured = {}

    class DummySync:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.last_assets_discovered = 5
            self.per_service_counts = {}
            self.last_normalized_assets = []
            self.last_error = None
            self.last_error_code = None

        def run_sync(self):
            return True

    with patch("app.api.v1.cloud_accounts.AWSCloudSync", side_effect=DummySync):
        res = client.post(f"/api/v1/cloud-accounts/{acc_uuid}/sync")
        assert res.status_code == 200, res.text
        assert captured["role_arn"] == "arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole"
        assert captured["external_id"] == "aegivion-ext-fallback-123"

