import uuid
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud import CloudAccount, CloudAsset, AssetRelationship
from app.models.cloud_account import CloudAccountV2
from app.core.security import SecurityService
from app.cloud.aws.sync import AWSCloudSync
from app.repositories.asset_repository import AssetRepository


def _open_priv_db():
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


def _create_org_with_admin(db, name_prefix="Mapping Org"):
    org = Organization(name=f"{name_prefix} {uuid.uuid4().hex[:6]}", slug=f"map-org-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"map_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Map",
        last_name="Admin",
        password_hash="fakehash",
        status="active",
        organization_id=org.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    db.add(OrganizationMember(user_id=user.id, organization_id=org.id, role="ORG_ADMIN"))
    db.commit()

    token = SecurityService().create_access_token(
        user_id=str(user.id), org_id=str(org.id), role="organization_admin"
    )
    client = TestClient(app)
    client.headers.update({"Authorization": f"Bearer {token}"})
    return org, user, client


def _cleanup_org(db, org_id, resource_ids=None):
    try:
        v2_ids = [r[0] for r in db.query(CloudAccountV2.id).filter(CloudAccountV2.organization_id == org_id).all()]
        if v2_ids:
            db.query(CloudAsset).filter(CloudAsset.account_id.in_(v2_ids)).delete(synchronize_session=False)
        if resource_ids:
            db.query(CloudAsset).filter(CloudAsset.resource_id.in_(resource_ids)).delete(synchronize_session=False)
        db.query(AssetRelationship).filter(AssetRelationship.organization_id == org_id).delete(synchronize_session=False)
        db.query(CloudAccount).filter(CloudAccount.organization_id == org_id).delete(synchronize_session=False)
        db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org_id).delete(synchronize_session=False)
        db.query(Organization).filter(Organization.id == org_id).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()


def _make_mock_aws_session(account_id: str = "556501832657"):
    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": account_id,
        "Arn": f"arn:aws:sts::{account_id}:assumed-role/AegivionReadOnlyAuditRole/AegivionCloudSession",
    }
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts
    return mock_session


def _make_fake_collector(resource_id: str, name: str = "test-vpc"):
    collector = MagicMock()
    collector.resource_type = "vpc"
    collector.collect.return_value = [
        {
            "asset_id": resource_id,
            "name": name,
            "resource_type": "aws_vpc",
            "region": "ap-south-1",
            "metadata_json": {"vpc_id": resource_id},
            "internet_exposed": False,
        }
    ]
    return collector


def test_v1_exists_v2_missing_provisions_v2_reusing_v1_uuid_and_links_assets():
    """When only a V1 CloudAccount exists, sync provisions V2 reusing V1 UUID and persists non-NULL account_id."""
    db = _open_priv_db()
    org, _, _ = _create_org_with_admin(db, "V1 Only Org")
    v1_id = uuid.uuid4()
    res_id = f"vpc-{uuid.uuid4().hex[:8]}"

    try:
        v1 = CloudAccount(
            id=v1_id,
            organization_id=org.id,
            provider="AWS",
            provider_account_id="556501832657",
            name="Canonical AWS",
            aws_region="ap-south-1",
            role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            external_id="aegivion-ext-1234",
            status="HEALTHY",
        )
        db.add(v1)
        db.commit()

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("556501832657")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            sync = AWSCloudSync(
                organization_id=str(org.id),
                cloud_account_id=str(v1_id),
                default_region="ap-south-1",
                role_arn=v1.role_arn,
                external_id=v1.external_id,
                db=db,
            )
            sync.collectors = [_make_fake_collector(res_id)]
            assert sync.run_sync() is True

        v2 = db.query(CloudAccountV2).filter(
            CloudAccountV2.organization_id == org.id,
            CloudAccountV2.provider == "aws",
            CloudAccountV2.account_id == "556501832657",
        ).first()
        assert v2 is not None
        assert v2.id == v1_id
        assert v2.connection_status == "connected"

        assets = AssetRepository(db).get_by_organization(org.id)
        assert len(assets) == 1
        assert assets[0].resource_id == res_id
        assert assets[0].account_id == v1_id
    finally:
        _cleanup_org(db, org.id, [res_id])
        _close_priv_db(db)


def test_pending_v2_preserved_and_duplicate_connect_idempotent():
    """Connecting and reconnecting preserves pending V2 initiation record and does not create duplicate accounts."""
    db = _open_priv_db()
    org, _, client = _create_org_with_admin(db, "Pending Preserve Org")
    pending_id = uuid.uuid4()
    pending_ext_id = f"aegivion-pending-{uuid.uuid4().hex[:8]}"

    try:
        pending_v2 = CloudAccountV2(
            id=pending_id,
            organization_id=org.id,
            provider="aws",
            account_id=f"pending-{org.id}",
            account_name="Pending AWS Connection",
            name="Pending AWS Connection",
            default_region="us-east-1",
            connection_status="pending",
            external_id=pending_ext_id,
        )
        db.add(pending_v2)
        db.commit()

        mock_session = _make_mock_aws_session("556501832657")
        created_v1_id = str(uuid.uuid4())
        mock_insert_exec = MagicMock(
            data=[{
                "id": created_v1_id,
                "organization_id": str(org.id),
                "provider": "aws",
                "provider_account_id": "556501832657",
                "name": "My AWS",
                "status": "SYNCING",
            }]
        )

        payload = {
            "provider": "aws",
            "name": "My AWS",
            "role_arn": "arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            "external_id": pending_ext_id,
            "default_region": "ap-south-1",
        }

        with (
            patch("app.api.v1.cloud_accounts.aws_client.get_aws_session", return_value=mock_session),
            patch("app.api.v1.cloud_accounts.supabase.table") as mock_table,
            patch("app.api.v1.cloud_accounts.AWSCloudSync.run_sync", return_value=True),
        ):
            mock_table.return_value.insert.return_value.execute.return_value = mock_insert_exec
            r1 = client.post("/api/v1/cloud-accounts", json=payload)
            assert r1.status_code == 200, r1.text

            r2 = client.post("/api/v1/cloud-accounts", json=payload)
            assert r2.status_code == 200, r2.text
            assert r2.json().get("reused_existing") is True

        db.expire_all()

        # Pending V2 record must remain intact
        refreshed_pending = db.query(CloudAccountV2).filter(CloudAccountV2.id == pending_id).first()
        assert refreshed_pending is not None
        assert refreshed_pending.connection_status == "pending"
        assert refreshed_pending.account_id == f"pending-{org.id}"
        assert refreshed_pending.external_id == pending_ext_id

        # Connected V2 record must exist with the V1 UUID and no duplicates
        connected_v2s = db.query(CloudAccountV2).filter(
            CloudAccountV2.organization_id == org.id,
            CloudAccountV2.account_id == "556501832657",
        ).all()
        assert len(connected_v2s) == 1
        assert str(connected_v2s[0].id) == created_v1_id
        assert connected_v2s[0].connection_status == "connected"

        v1_rows = db.query(CloudAccount).filter(CloudAccount.organization_id == org.id).all()
        assert len(v1_rows) == 1
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_null_account_id_asset_backfilled_and_repeated_scans_idempotent():
    """Existing NULL account_id AWS assets are safely linked and repeated scans do not create duplicates."""
    db = _open_priv_db()
    org, _, _ = _create_org_with_admin(db, "Backfill Idempotent Org")
    acc_id = uuid.uuid4()
    res_id = f"sg-{uuid.uuid4().hex[:8]}"

    try:
        v1 = CloudAccount(
            id=acc_id,
            organization_id=org.id,
            provider="AWS",
            provider_account_id="556501832657",
            name="My AWS",
            aws_region="ap-south-1",
            role_arn="arn:aws:iam::556501832657:role/AegivionReadOnlyAuditRole",
            external_id="aegivion-ext-5678",
            status="HEALTHY",
        )
        v2 = CloudAccountV2(
            id=acc_id,
            organization_id=org.id,
            provider="aws",
            account_id="556501832657",
            account_name="My AWS",
            name="My AWS",
            default_region="ap-south-1",
            connection_status="connected",
        )
        null_asset = CloudAsset(
            id=uuid.uuid4(),
            account_id=None,
            resource_id=res_id,
            name="default-sg",
            type="aws_security_group",
            region="ap-south-1",
            provider="AWS",
            metadata_json={},
            internet_exposed=False,
        )
        db.add_all([v1, v2, null_asset])
        db.commit()

        collector = MagicMock()
        collector.resource_type = "security_group"
        collector.collect.return_value = [
            {
                "asset_id": res_id,
                "name": "default-sg",
                "resource_type": "aws_security_group",
                "region": "ap-south-1",
                "metadata_json": {"group_id": res_id},
                "internet_exposed": True,
                "relationships": [{"target_id": "vpc-123", "type": "MEMBER_OF"}],
            }
        ]

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("556501832657")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            sync = AWSCloudSync(
                organization_id=str(org.id),
                cloud_account_id=str(acc_id),
                default_region="ap-south-1",
                role_arn=v1.role_arn,
                external_id=v1.external_id,
                db=db,
            )
            sync.collectors = [collector]
            assert sync.run_sync() is True
            assert sync.run_sync() is True

        rows = db.query(CloudAsset).filter(CloudAsset.resource_id == res_id).all()
        assert len(rows) == 1
        assert rows[0].account_id == acc_id
        assert rows[0].internet_exposed is True
        assert rows[0].last_seen_at is not None

        rels = db.query(AssetRelationship).filter(
            AssetRelationship.organization_id == org.id,
            AssetRelationship.source_asset_id == res_id,
        ).all()
        assert len(rels) == 1
        assert rels[0].cloud_account_id == acc_id
    finally:
        _cleanup_org(db, org.id, [res_id])
        _close_priv_db(db)


def test_cross_tenant_asset_access_rejected_and_isolated():
    """Assets linked to Org A cannot be read by Org B, and Org B sync cannot claim Org A's account."""
    db = _open_priv_db()
    org_a, _, _ = _create_org_with_admin(db, "Org A")
    org_b, _, _ = _create_org_with_admin(db, "Org B")
    acc_a_id = uuid.uuid4()
    res_a_id = f"bucket-{uuid.uuid4().hex[:8]}"

    try:
        v2_a = CloudAccountV2(
            id=acc_a_id,
            organization_id=org_a.id,
            provider="aws",
            account_id="111122223333",
            account_name="Org A AWS",
            name="Org A AWS",
            default_region="us-east-1",
            connection_status="connected",
        )
        db.add(v2_a)
        db.commit()

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("111122223333")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            sync_a = AWSCloudSync(
                organization_id=str(org_a.id),
                cloud_account_id=str(acc_a_id),
                default_region="us-east-1",
                db=db,
            )
            sync_a.collectors = [_make_fake_collector(res_a_id, "org-a-bucket")]
            assert sync_a.run_sync() is True

        repo = AssetRepository(db)
        assert len(repo.get_by_organization(org_a.id)) == 1
        assert len(repo.get_by_organization(org_b.id)) == 0

        # Org B trying to sync using Org A's cloud_account_id must fail loudly without associating Org A's account
        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("111122223333")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            sync_b = AWSCloudSync(
                organization_id=str(org_b.id),
                cloud_account_id=str(acc_a_id),
                default_region="us-east-1",
                db=db,
            )
            sync_b.collectors = [_make_fake_collector(f"vpc-b-{uuid.uuid4().hex[:6]}")]
            assert sync_b.run_sync() is False
            assert sync_b.last_error_code == "ACCOUNT_MAPPING_ERROR"
    finally:
        _cleanup_org(db, org_a.id, [res_a_id])
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)


def test_account_mapping_failure_aborts_persistence_without_null_assets():
    """If no V1 or V2 account mapping can be resolved, persistence aborts loudly and writes zero NULL assets."""
    db = _open_priv_db()
    org, _, _ = _create_org_with_admin(db, "Unmapped Org")
    missing_acc_id = uuid.uuid4()
    res_id = f"ec2-{uuid.uuid4().hex[:8]}"

    try:
        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("999988887777")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            sync = AWSCloudSync(
                organization_id=str(org.id),
                cloud_account_id=str(missing_acc_id),
                default_region="us-east-1",
                db=db,
            )
            sync.collectors = [_make_fake_collector(res_id)]
            assert sync.run_sync() is False
            assert sync.last_error_code == "ACCOUNT_MAPPING_ERROR"

        assert db.query(CloudAsset).filter(CloudAsset.resource_id == res_id).count() == 0
    finally:
        _cleanup_org(db, org.id, [res_id])
        _close_priv_db(db)
