import uuid
from unittest.mock import MagicMock, patch
import pytest
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud_account import CloudAccountV2
from app.core.security import SecurityService
from app.cloud.aws.client import (
    AWSSessionError,
    get_base_aws_identity,
    verify_and_create_aws_session,
)


def _create_org_client(db, label: str):
    org = Organization(name=f"ExtID Org {label}", slug=f"ext-org-{label}-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"ext_{label}_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Ext",
        last_name="Tester",
        password_hash="fakehash",
        status="active",
        organization_id=org.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()

    member = OrganizationMember(user_id=user.id, organization_id=org.id, role="ORG_ADMIN")
    db.add(member)
    db.commit()

    token = SecurityService().create_access_token(
        user_id=str(user.id), org_id=str(org.id), role="organization_admin"
    )
    client = TestClient(app)
    client.headers.update({"Authorization": f"Bearer {token}"})
    return client, org


@pytest.fixture
def two_org_clients():
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)
    client_a, org_a = _create_org_client(db, "a")
    client_b, org_b = _create_org_client(db, "b")

    payload = {
        "db": db,
        "client_a": client_a,
        "org_a": org_a,
        "client_b": client_b,
        "org_b": org_b,
    }
    set_system_rls_bypass(db, False)
    yield payload

    try:
        set_system_rls_bypass(db, True)
        db.query(CloudAccountV2).filter(CloudAccountV2.organization_id.in_([org_a.id, org_b.id])).delete(synchronize_session=False)
        db.delete(org_a)
        db.delete(org_b)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        set_system_rls_bypass(db, False)
        db.close()


def test_external_id_stable_across_modal_reopen_and_org_isolation(two_org_clients):
    """
    1. External ID remains unchanged when the setup endpoint is called repeatedly (modal reopen).
    3. External ID is persisted and retrieved correctly via EncryptedString in CloudAccountV2.
    4. Different organizations receive different External IDs.
    """
    client_a = two_org_clients["client_a"]
    client_b = two_org_clients["client_b"]
    org_a = two_org_clients["org_a"]
    db = two_org_clients["db"]

    with patch("app.api.v1.cloud_accounts.get_base_aws_identity", return_value={
        "configured": True,
        "account_id": "111122223333",
        "arn": "arn:aws:iam::111122223333:user/aegivion-scanner",
    }):
        res_a1 = client_a.get("/api/v1/cloud-accounts/aws/setup")
        res_a2 = client_a.get("/api/v1/cloud-accounts/aws/setup")
        res_b1 = client_b.get("/api/v1/cloud-accounts/aws/setup")

    assert res_a1.status_code == 200
    assert res_a2.status_code == 200
    assert res_b1.status_code == 200

    ext_a1 = res_a1.json()["external_id"]
    ext_a2 = res_a2.json()["external_id"]
    ext_b1 = res_b1.json()["external_id"]

    assert ext_a1.startswith("aegivion-")
    assert ext_a1 == ext_a2
    assert ext_a1 != ext_b1

    # Verify encrypted persistence in PostgreSQL
    org_a_id = org_a.id
    from app.database.session import set_session_tenant
    set_session_tenant(db, org_a_id)
    try:
        db.expire_all()
        pending = db.query(CloudAccountV2).filter(
            CloudAccountV2.organization_id == org_a_id,
            CloudAccountV2.connection_status == "pending",
        ).first()
    finally:
        set_session_tenant(db, None)
    assert pending is not None
    assert pending.external_id == ext_a1

    # Pending record must not appear in connected accounts list
    list_res = client_a.get("/api/v1/cloud-accounts")
    assert list_res.status_code == 200
    assert all(acc["id"] != str(pending.id) for acc in list_res.json()["data"])


def test_external_id_stable_across_retries_and_blocks_cross_tenant_reuse(two_org_clients):
    """
    2. External ID remains unchanged across failed connection retries.
    4. Org A cannot submit Org B's External ID.
    5. Exact stored External ID reaches sts.assume_role().
    """
    client_a = two_org_clients["client_a"]
    client_b = two_org_clients["client_b"]

    with patch("app.api.v1.cloud_accounts.get_base_aws_identity", return_value={"configured": True, "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:user/scanner"}):
        ext_a = client_a.get("/api/v1/cloud-accounts/aws/setup").json()["external_id"]
        ext_b = client_b.get("/api/v1/cloud-accounts/aws/setup").json()["external_id"]

    # Attempt to use Org B's External ID from Org A -> rejected
    cross_res = client_a.post("/api/v1/cloud-accounts", json={
        "name": "Cross Tenant Attempt",
        "provider": "aws",
        "role_arn": "arn:aws:iam::999888777666:role/CustomerRole",
        "external_id": ext_b,
    })
    assert cross_res.status_code == 400
    assert "External ID mismatch" in cross_res.json()["detail"]

    # Failed connection retry still keeps the exact same External ID
    mock_sts_fail = MagicMock()
    mock_sts_fail.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/scanner"}
    mock_sts_fail.assume_role.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "User is not authorized to perform: sts:AssumeRole"}},
        "AssumeRole",
    )
    mock_base_session = MagicMock()
    mock_base_session.client.return_value = mock_sts_fail

    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_base_session):
        fail_res = client_a.post("/api/v1/cloud-accounts", json={
            "name": "Retry AWS",
            "provider": "aws",
            "role_arn": "arn:aws:iam::999888777666:role/CustomerRole",
            "external_id": ext_a,
        })
    assert fail_res.status_code == 403
    assert "STS AssumeRole denied" in fail_res.json()["detail"]

    # Setup endpoint still returns the exact same External ID after failure
    with patch("app.api.v1.cloud_accounts.get_base_aws_identity", return_value={"configured": True}):
        assert client_a.get("/api/v1/cloud-accounts/aws/setup").json()["external_id"] == ext_a

    # Retry succeeds and passes exact stored External ID to sts.assume_role()
    mock_base_sts = MagicMock()
    mock_base_sts.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/scanner"}
    mock_base_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIA_TEMP_KEY",
            "SecretAccessKey": "TEMP_SECRET",
            "SessionToken": "TEMP_TOKEN",
        }
    }
    mock_assumed_sts = MagicMock()
    mock_assumed_sts.get_caller_identity.return_value = {
        "Account": "999888777666",
        "Arn": "arn:aws:sts::999888777666:assumed-role/CustomerRole/AegivionCloudSession",
    }

    mock_base = MagicMock()
    mock_base.client.return_value = mock_base_sts
    mock_assumed = MagicMock()
    mock_assumed.client.return_value = mock_assumed_sts

    with patch("app.cloud.aws.client.boto3.Session", side_effect=[mock_base, mock_assumed]), \
         patch("app.api.v1.cloud_accounts.AWSCloudSync") as mock_sync_cls, \
         patch("app.api.v1.cloud_accounts.supabase.table") as mock_table:
        mock_sync_cls.return_value.run_sync.return_value = True
        mock_insert = MagicMock()
        mock_insert.execute.return_value = MagicMock(data=[{"id": str(uuid.uuid4()), "provider_account_id": "999888777666", "status": "SYNCING"}])
        mock_table.return_value.insert.return_value = mock_insert

        ok_res = client_a.post("/api/v1/cloud-accounts", json={
            "name": "Retry AWS",
            "provider": "aws",
            "role_arn": "arn:aws:iam::999888777666:role/CustomerRole",
        })

    assert ok_res.status_code == 200
    assert ok_res.json()["status"] == "HEALTHY"
    mock_base_sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::999888777666:role/CustomerRole",
        RoleSessionName="AegivionCloudSession",
        ExternalId=ext_a,
    )


def test_legacy_role_without_external_id_handled_safely():
    """
    8. Legacy roles without External ID omit ExternalId cleanly instead of generating a random one.
    6. Base AWS identity and assumed identity are both verified via GetCallerIdentity.
    """
    mock_base_sts = MagicMock()
    mock_base_sts.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/scanner"}
    mock_base_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIA_TEMP",
            "SecretAccessKey": "TEMP_SEC",
            "SessionToken": "TEMP_TOK",
        }
    }
    mock_assumed_sts = MagicMock()
    mock_assumed_sts.get_caller_identity.return_value = {"Account": "999888777666", "Arn": "arn:aws:sts::999888777666:assumed-role/Legacy/AegivionCloudSession"}

    mock_base = MagicMock()
    mock_base.client.return_value = mock_base_sts
    mock_assumed = MagicMock()
    mock_assumed.client.return_value = mock_assumed_sts

    with patch("app.cloud.aws.client.boto3.Session", side_effect=[mock_base, mock_assumed]):
        session, meta = verify_and_create_aws_session(
            role_arn="arn:aws:iam::999888777666:role/LegacyRole",
            external_id=None,
        )

    assert session is not None
    assert meta["account_id"] == "999888777666"
    assert meta["base_identity"]["Arn"] == "arn:aws:iam::111122223333:user/scanner"
    mock_base_sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::999888777666:role/LegacyRole",
        RoleSessionName="AegivionCloudSession",
    )


@pytest.mark.parametrize(
    "stage,err_code,err_msg,expected_code,expected_status",
    [
        ("base", "InvalidClientTokenId", "Invalid token", "INVALID_CLIENT_TOKEN_ID", 400),
        ("base", "SignatureDoesNotMatch", "Bad signature", "SIGNATURE_DOES_NOT_MATCH", 400),
        ("base", "ExpiredToken", "Token expired", "EXPIRED_TOKEN", 400),
        ("base", "AccessDenied", "Access denied", "ACCESS_DENIED", 403),
        ("assume", "AccessDenied", "User is not authorized to perform: sts:AssumeRole on resource", "ASSUME_ROLE_ACCESS_DENIED", 403),
        ("assume", "AccessDenied", "Trust policy principal mismatch", "TRUST_POLICY_MISMATCH", 403),
        ("assume", "AccessDenied", "ExternalId condition failed", "EXTERNAL_ID_MISMATCH", 403),
        ("assume", "MalformedPolicyDocument", "Malformed", "INVALID_ROLE_ARN", 400),
    ],
)
def test_aws_error_mapping_distinguishes_all_failure_modes(stage, err_code, err_msg, expected_code, expected_status):
    """
    7. Invalid credentials, trust policy, ExternalId mismatch, and ARN errors are clearly distinguished.
    """
    mock_sts = MagicMock()
    if stage == "base":
        mock_sts.get_caller_identity.side_effect = ClientError(
            {"Error": {"Code": err_code, "Message": err_msg}}, "GetCallerIdentity"
        )
    else:
        mock_sts.get_caller_identity.return_value = {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:user/scanner"}
        mock_sts.assume_role.side_effect = ClientError(
            {"Error": {"Code": err_code, "Message": err_msg}}, "AssumeRole"
        )

    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts

    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_session):
        with pytest.raises(AWSSessionError) as exc_info:
            verify_and_create_aws_session(
                role_arn="arn:aws:iam::999888777666:role/CustomerRole",
                external_id="aegivion-test-ext",
            )

    assert exc_info.value.code == expected_code
    assert exc_info.value.http_status == expected_status


def test_invalid_role_arn_missing_creds_and_network_errors():
    """Verify invalid Role ARN format, NoCredentialsError, and EndpointConnectionError."""
    with pytest.raises(AWSSessionError) as arn_err:
        verify_and_create_aws_session(role_arn="not-an-arn", external_id="aegivion-test")
    assert arn_err.value.code == "INVALID_ROLE_ARN"
    assert arn_err.value.http_status == 400

    mock_sts_nocreds = MagicMock()
    mock_sts_nocreds.get_caller_identity.side_effect = NoCredentialsError()
    mock_session_nocreds = MagicMock()
    mock_session_nocreds.client.return_value = mock_sts_nocreds
    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_session_nocreds):
        with pytest.raises(AWSSessionError) as nocreds_err:
            verify_and_create_aws_session(role_arn="arn:aws:iam::999888777666:role/CustomerRole")
    assert nocreds_err.value.code == "MISSING_AWS_CREDENTIALS"
    assert nocreds_err.value.http_status == 503

    mock_sts_net = MagicMock()
    mock_sts_net.get_caller_identity.side_effect = EndpointConnectionError(endpoint_url="https://sts.amazonaws.com")
    mock_session_net = MagicMock()
    mock_session_net.client.return_value = mock_sts_net
    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_session_net):
        with pytest.raises(AWSSessionError) as net_err:
            verify_and_create_aws_session(role_arn="arn:aws:iam::999888777666:role/CustomerRole")
    assert net_err.value.code == "AWS_NETWORK_ERROR"
    assert net_err.value.http_status == 502


def test_malformed_external_id_and_explicit_rotation(two_org_clients):
    """
    Verify malformed External IDs are rejected (400) and explicit rotation updates the persisted External ID.
    """
    client_a = two_org_clients["client_a"]

    bad_res = client_a.post("/api/v1/cloud-accounts", json={
        "name": "Bad Ext",
        "provider": "aws",
        "role_arn": "arn:aws:iam::999888777666:role/CustomerRole",
        "external_id": "bad external id with spaces!",
    })
    assert bad_res.status_code == 400
    assert "Malformed External ID" in bad_res.json()["detail"]

    with patch("app.api.v1.cloud_accounts.get_base_aws_identity", return_value={"configured": True}):
        initial_ext = client_a.get("/api/v1/cloud-accounts/aws/setup").json()["external_id"]
        rot_res = client_a.post("/api/v1/cloud-accounts/aws/setup/rotate")
        assert rot_res.status_code == 200
        rotated_ext = rot_res.json()["external_id"]
        assert rotated_ext != initial_ext
        after_ext = client_a.get("/api/v1/cloud-accounts/aws/setup").json()["external_id"]
        assert after_ext == rotated_ext


def test_wrong_base_account_role_not_found_and_wrong_target_account(monkeypatch):
    """
    Verify WRONG_BASE_AWS_ACCOUNT, ROLE_NOT_FOUND (NoSuchEntity), and ACCOUNT_ID_MISMATCH.
    """
    # 1. Wrong base AWS account
    monkeypatch.setenv("AWS_EXPECTED_ACCOUNT_ID", "556501832657")
    mock_sts_wrong = MagicMock()
    mock_sts_wrong.get_caller_identity.return_value = {"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:user/other"}
    mock_sess_wrong = MagicMock()
    mock_sess_wrong.client.return_value = mock_sts_wrong

    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_sess_wrong):
        with pytest.raises(AWSSessionError) as err:
            verify_and_create_aws_session(role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole")
    assert err.value.code == "WRONG_BASE_AWS_ACCOUNT"
    monkeypatch.delenv("AWS_EXPECTED_ACCOUNT_ID", raising=False)

    # 2. Target role not found (NoSuchEntity)
    mock_sts_nosuch = MagicMock()
    mock_sts_nosuch.get_caller_identity.return_value = {"Account": "556501832657", "Arn": "arn:aws:iam::556501832657:user/aegivion-sts-caller"}
    mock_sts_nosuch.assume_role.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity", "Message": "Role not found"}}, "AssumeRole"
    )
    mock_sess_nosuch = MagicMock()
    mock_sess_nosuch.client.return_value = mock_sts_nosuch
    with patch("app.cloud.aws.client.boto3.Session", return_value=mock_sess_nosuch):
        with pytest.raises(AWSSessionError) as nosuch_err:
            verify_and_create_aws_session(role_arn="arn:aws:iam::556501832657:role/MissingRole")
    assert nosuch_err.value.code == "ROLE_NOT_FOUND"
    assert nosuch_err.value.http_status == 404

    # 3. Wrong target account returned by assumed identity
    mock_base_sts = MagicMock()
    mock_base_sts.get_caller_identity.return_value = {"Account": "556501832657", "Arn": "arn:aws:iam::556501832657:user/aegivion-sts-caller"}
    mock_base_sts.assume_role.return_value = {
        "Credentials": {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"}
    }
    mock_assumed_sts = MagicMock()
    mock_assumed_sts.get_caller_identity.return_value = {"Account": "999999999999", "Arn": "arn:aws:sts::999999999999:assumed-role/R/S"}
    mock_base = MagicMock()
    mock_base.client.return_value = mock_base_sts
    mock_assumed = MagicMock()
    mock_assumed.client.return_value = mock_assumed_sts

    with patch("app.cloud.aws.client.boto3.Session", side_effect=[mock_base, mock_assumed]):
        with pytest.raises(AWSSessionError) as mismatch_err:
            verify_and_create_aws_session(role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole")
    assert mismatch_err.value.code == "ACCOUNT_ID_MISMATCH"
    assert mismatch_err.value.http_status == 400


def test_failed_cloud_discovery_reports_permission_denied():
    """Verify AWSCloudSync.run_sync() catches AccessDenied and records DISCOVERY_PERMISSION_DENIED."""
    from app.cloud.aws.sync import AWSCloudSync

    mock_session = MagicMock()
    with patch("app.cloud.aws.client.get_aws_session", return_value=mock_session), \
         patch("app.cloud.aws.sync.supabase.table") as mock_table:
        sync = AWSCloudSync(organization_id="org-1", cloud_account_id="acc-1", role_arn="arn:aws:iam::556501832657:role/R")
        failing_collector = MagicMock()
        failing_collector.collect.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Not authorized"}}, "DescribeInstances"
        )
        sync.collectors = [failing_collector]

        ok = sync.run_sync()

    assert ok is False
    assert sync.last_error is not None
    assert "DISCOVERY_PERMISSION_DENIED" in sync.last_error
