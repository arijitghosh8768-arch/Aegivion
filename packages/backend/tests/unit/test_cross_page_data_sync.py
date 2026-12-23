import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud_account import CloudAccountV2
from app.models.cloud import CloudAsset, AssetRelationship
from app.models.finding import Finding, FindingSeverity, FindingStatus
from app.core.security import SecurityService


def _setup_tenant(db, label: str):
    org = Organization(name=f"Sync Org {label}", slug=f"sync-org-{label}-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"sync_{label}_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Sync",
        last_name="Tester",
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
    return client, org


@pytest.fixture
def sync_tenants():
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    set_system_rls_bypass(db, True)
    client_a, org_a = _setup_tenant(db, "a")
    client_b, org_b = _setup_tenant(db, "b")

    acc = CloudAccountV2(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        provider="aws",
        account_id="556501832657",
        account_name="Sandbox AWS",
        connection_status="connected",
    )
    db.add(acc)
    db.flush()

    asset_1 = CloudAsset(
        id=uuid.uuid4(),
        account_id=acc.id,
        resource_id="arn:aws:s3:::sandbox-public-bucket",
        name="sandbox-public-bucket",
        type="s3_bucket",
        region="us-east-1",
        provider="AWS",
        internet_exposed=True,
    )
    asset_2 = CloudAsset(
        id=uuid.uuid4(),
        account_id=acc.id,
        resource_id="arn:aws:ec2:us-east-1:556501832657:security-group/sg-1234",
        name="open-ssh-sg",
        type="security_group",
        region="us-east-1",
        provider="AWS",
        internet_exposed=True,
    )
    db.add_all([asset_1, asset_2])
    db.flush()

    rel = AssetRelationship(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        cloud_account_id=acc.id,
        source_asset_id=asset_2.resource_id,
        target_asset_id=asset_1.resource_id,
        relationship_type="ALLOWS_ACCESS",
    )
    db.add(rel)

    finding = Finding(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        title="Public S3 Bucket",
        description="Bucket allows public access",
        severity=FindingSeverity.CRITICAL,
        status=FindingStatus.OPEN,
        resource_id=asset_1.resource_id,
        resource_name=asset_1.name,
        resource_type="s3_bucket",
        cloud_provider="aws",
        rule_id="AWS-S3-001",
        rule_name="S3 Public Access",
        risk_score=92.0,
    )
    db.add(finding)
    db.commit()

    payload = {"client_a": client_a, "client_b": client_b, "org_a": org_a, "org_b": org_b}
    set_system_rls_bypass(db, False)
    yield payload

    try:
        set_system_rls_bypass(db, True)
        db.query(AssetRelationship).filter(AssetRelationship.organization_id == org_a.id).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.organization_id == org_a.id).delete(synchronize_session=False)
        db.query(CloudAsset).filter(CloudAsset.account_id == acc.id).delete(synchronize_session=False)
        db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org_a.id).delete(synchronize_session=False)
        db.delete(org_a)
        db.delete(org_b)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        set_system_rls_bypass(db, False)
        db.close()


def test_cross_page_endpoints_reflect_same_org_aws_data_and_isolate_tenants(sync_tenants):
    client_a = sync_tenants["client_a"]
    client_b = sync_tenants["client_b"]

    # Org A sees consistent data across all endpoints
    accounts_a = client_a.get("/api/v1/cloud-accounts").json()["data"]
    assert len(accounts_a) == 1
    assert accounts_a[0]["account_id"] == "556501832657"

    assets_a = client_a.get("/api/v1/assets").json()["assets"]
    assert len(assets_a) == 2

    topo_a = client_a.get("/api/v1/topology").json()
    assert len(topo_a["nodes"]) == 2
    assert {n["type"] for n in topo_a["nodes"]} == {"s3_bucket", "security_group"}
    assert len(topo_a["edges"]) == 1
    assert topo_a["edges"][0]["type"] == "ALLOWS_ACCESS"

    findings_a = client_a.get("/api/v1/findings").json()["findings"]
    assert len(findings_a) == 1
    assert findings_a[0]["title"] == "Public S3 Bucket"

    risk_a = client_a.get("/api/v1/risk/intelligence").json()
    assert risk_a["asset_count"] == 2
    assert risk_a["aws_assets"] == 2
    assert risk_a["critical_risks"] == 1
    assert risk_a["open_findings"] == 1

    # Reports library does NOT auto-seed fake mock reports
    reports_a = client_a.get("/api/v1/reports/library").json()["reports"]
    assert reports_a == []

    # Org B is completely isolated
    assert client_b.get("/api/v1/cloud-accounts").json()["data"] == []
    assert client_b.get("/api/v1/assets").json()["assets"] == []
    assert client_b.get("/api/v1/topology").json()["nodes"] == []
    assert client_b.get("/api/v1/findings").json()["findings"] == []
    risk_b = client_b.get("/api/v1/risk/intelligence").json()
    assert risk_b["asset_count"] == 0
    assert risk_b["open_findings"] == 0
