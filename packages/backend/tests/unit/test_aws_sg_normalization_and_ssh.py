import uuid
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient
import pytest

from app.main import app
from app.core.security import SecurityService
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember

from app.cloud.aws.collectors.security_groups import SecurityGroupCollector
from app.cloud.aws.sync import AWSCloudSync
from app.database import get_db
from app.models.organization import Organization
from app.models.cloud import CloudAsset
from app.models.cloud_account import CloudAccountV2
from app.models.compliance import ComplianceControlResult
from app.models.finding import Finding
from app.services.compliance_sync import sync_compliance_from_findings
from security.engine.executor import RuleExecutor
from security.pipeline.detection_pipeline import DetectionPipeline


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


def _mock_ec2_session(security_groups):
    mock_ec2 = MagicMock()
    mock_paginator = MagicMock()
    mock_paginator.paginate.return_value = [{"SecurityGroups": security_groups}]
    mock_ec2.get_paginator.return_value = mock_paginator
    mock_session = MagicMock()
    mock_session.client.return_value = mock_ec2
    return mock_session


def _run_ssh_pipeline(raw_sg):
    session = _mock_ec2_session([raw_sg])
    collector = SecurityGroupCollector(session, "ap-south-1")
    import asyncio
    collected = asyncio.run(collector.collect())
    assert len(collected) == 1
    assert collected[0]["type"] == "security_group"
    assert collector.resource_type == "security_group"

    with patch("app.cloud.aws.client.get_aws_session", return_value=session):
        sync = AWSCloudSync(
            organization_id="non-uuid-test-org",
            cloud_account_id="test-acc",
            default_region="ap-south-1",
        )
        normalized = sync._normalize(collected[0], collector.resource_type)
    assert normalized["type"] == "security_group"

    pipeline = DetectionPipeline()
    rules = pipeline._load_rules()
    executor = RuleExecutor(rules)
    findings = executor.execute(normalized)
    return normalized, findings


def test_sg_ipv4_ssh_open_triggers_aws_sg_001():
    raw_sg = {
        "GroupId": "sg-ipv4-ssh",
        "GroupName": "open-ssh-ipv4",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
        "IpPermissionsEgress": [],
    }
    _, findings = _run_ssh_pipeline(raw_sg)
    rule_ids = {f["rule_id"] for f in findings}
    assert "AWS-SG-001" in rule_ids
    assert "AWS-SG-002" not in rule_ids


def test_sg_ipv6_ssh_open_triggers_aws_sg_001():
    raw_sg = {
        "GroupId": "sg-ipv6-ssh",
        "GroupName": "open-ssh-ipv6",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
        "IpPermissionsEgress": [],
    }
    _, findings = _run_ssh_pipeline(raw_sg)
    assert "AWS-SG-001" in {f["rule_id"] for f in findings}


def test_sg_port_range_and_all_traffic_expose_ssh_without_duplicates():
    raw_range = {
        "GroupId": "sg-range",
        "GroupName": "range-ssh",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 20,
                "ToPort": 25,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
        "IpPermissionsEgress": [],
    }
    norm_range, range_findings = _run_ssh_pipeline(raw_range)
    ssh_entries = [s for s in norm_range["configuration"]["exposed_services"] if s["port"] == 22]
    assert len(ssh_entries) == 1
    assert "AWS-SG-001" in {f["rule_id"] for f in range_findings}

    raw_all = {
        "GroupId": "sg-all",
        "GroupName": "all-traffic",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
        "IpPermissionsEgress": [],
    }
    _, all_findings = _run_ssh_pipeline(raw_all)
    rule_ids = {f["rule_id"] for f in all_findings}
    assert "AWS-SG-001" in rule_ids
    assert "AWS-SG-002" in rule_ids


@pytest.mark.parametrize(
    "ip_permissions,ip_permissions_egress",
    [
        # UDP port 22 public -> NOT TCP SSH
        ([{"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], []),
        # Private CIDR TCP 22 -> NOT public
        ([{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}], []),
        # SG reference TCP 22 -> NOT public internet
        ([{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": "sg-other"}]}], []),
        # Egress only TCP 22 -> NOT ingress
        ([], [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]),
    ],
)
def test_sg_negative_cases_produce_no_ssh_false_positives(ip_permissions, ip_permissions_egress):
    raw_sg = {
        "GroupId": "sg-safe",
        "GroupName": "safe-sg",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": ip_permissions,
        "IpPermissionsEgress": ip_permissions_egress,
    }
    _, findings = _run_ssh_pipeline(raw_sg)
    assert "AWS-SG-001" not in {f["rule_id"] for f in findings}


def test_legacy_securitygroup_alias_supported_in_sync_executor_and_compliance():
    """Legacy 'securitygroup' type is normalized in AWSCloudSync, evaluated in RuleExecutor, and recognized by compliance_sync."""
    with patch("app.cloud.aws.client.get_aws_session", return_value=MagicMock()):
        sync = AWSCloudSync(organization_id="non-uuid-org", cloud_account_id="acc", default_region="ap-south-1")
        normalized = sync._normalize(
            {
                "asset_id": "sg:sg-legacy",
                "name": "legacy-sg",
                "configuration": {"exposed_services": [{"port": 22, "service": "SSH", "severity": "high"}]},
            },
            "securitygroup",
        )
    assert normalized["type"] == "security_group"

    # RuleExecutor directly given legacy type='securitygroup'
    legacy_asset = {
        "asset_id": "sg:sg-legacy",
        "provider": "AWS",
        "type": "securitygroup",
        "name": "legacy-sg",
        "region": "ap-south-1",
        "configuration": {"exposed_services": [{"port": 22, "service": "SSH", "severity": "high"}]},
    }
    executor = RuleExecutor(DetectionPipeline()._load_rules())
    assert "AWS-SG-001" in {f["rule_id"] for f in executor.execute(legacy_asset)}

    # Compliance sync recognizes persisted 'securitygroup' CloudAsset for CIS-5.2 and CIS-5.3
    db = _open_priv_db()
    org = Organization(name=f"SG Comp Org {uuid.uuid4().hex[:6]}", slug=f"sg-comp-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()
    acc_id = uuid.uuid4()
    try:
        db.add(
            CloudAccountV2(
                id=acc_id,
                organization_id=org.id,
                provider="aws",
                account_id="556501832657",
                account_name="SG Comp AWS",
                name="SG Comp AWS",
                default_region="ap-south-1",
                connection_status="connected",
            )
        )
        db.flush()
        db.add(
            CloudAsset(
                id=uuid.uuid4(),
                account_id=acc_id,
                resource_id=f"sg:sg-comp-{uuid.uuid4().hex[:6]}",
                name="comp-sg",
                type="securitygroup",
                region="ap-south-1",
                provider="AWS",
                metadata_json={},
            )
        )
        db.commit()

        sync_compliance_from_findings(db=db, organization_id=str(org.id), cloud_account_id=str(acc_id))
        results = {
            r.control_code: r.status
            for r in db.query(ComplianceControlResult).filter(
                ComplianceControlResult.organization_id == org.id
            ).all()
        }
        assert results["CIS-5.2"] == "PASS"
        assert results["CIS-5.3"] == "PASS"
        assert results["CIS-2.1.5"] == "NOT_ASSESSED"
        assert results["CIS-3.1"] == "NOT_ASSESSED"
    finally:
        try:
            db.query(ComplianceControlResult).filter(ComplianceControlResult.organization_id == org.id).delete(synchronize_session=False)
            db.query(Finding).filter(Finding.organization_id == org.id).delete(synchronize_session=False)
            db.query(CloudAsset).filter(CloudAsset.account_id == acc_id).delete(synchronize_session=False)
            db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org.id).delete(synchronize_session=False)
            db.query(Organization).filter(Organization.id == org.id).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        _close_priv_db(db)


def test_sg_internet_exposed_propagates_for_public_ssh_and_false_for_private():
    """Public SSH SG propagates configuration.internet_exposed=True to top-level/DB; private SG remains False."""
    public_raw = {
        "GroupId": "sg-pub-prop",
        "GroupName": "pub-ssh",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
        "IpPermissionsEgress": [],
    }
    private_raw = {
        "GroupId": "sg-priv-prop",
        "GroupName": "priv-sg",
        "VpcId": "vpc-123",
        "OwnerId": "556501832657",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
        ],
        "IpPermissionsEgress": [],
    }
    norm_pub, _ = _run_ssh_pipeline(public_raw)
    norm_priv, _ = _run_ssh_pipeline(private_raw)
    assert norm_pub["internet_exposed"] is True
    assert norm_priv["internet_exposed"] is False

    # Verify DB persistence via AWSCloudSync._persist_assets
    db = _open_priv_db()
    org = Organization(name=f"SG Exp Org {uuid.uuid4().hex[:6]}", slug=f"sg-exp-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()
    acc_id = uuid.uuid4()
    try:
        db.add(
            CloudAccountV2(
                id=acc_id,
                organization_id=org.id,
                provider="aws",
                account_id="556501832657",
                account_name="Exp AWS",
                name="Exp AWS",
                default_region="ap-south-1",
                connection_status="connected",
            )
        )
        db.commit()

        with patch("app.cloud.aws.client.get_aws_session", return_value=MagicMock()):
            sync = AWSCloudSync(
                organization_id=str(org.id),
                cloud_account_id=str(acc_id),
                default_region="ap-south-1",
                db=db,
            )
            sync._persist_assets([norm_pub, norm_priv])

        pub_row = db.query(CloudAsset).filter(CloudAsset.account_id == acc_id, CloudAsset.resource_id == "sg:sg-pub-prop").first()
        priv_row = db.query(CloudAsset).filter(CloudAsset.account_id == acc_id, CloudAsset.resource_id == "sg:sg-priv-prop").first()
        assert pub_row is not None and pub_row.internet_exposed is True
        assert priv_row is not None and priv_row.internet_exposed is False
    finally:
        try:
            db.query(CloudAsset).filter(CloudAsset.account_id == acc_id).delete(synchronize_session=False)
            db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == org.id).delete(synchronize_session=False)
            db.query(Organization).filter(Organization.id == org.id).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        _close_priv_db(db)


def test_get_findings_without_trailing_slash_returns_200_and_enforces_tenant_isolation():
    """GET /api/v1/findings (no trailing slash) returns 200 without 307 redirect, requires auth, and isolates tenants."""
    anon = TestClient(app)
    assert anon.get("/api/v1/findings", follow_redirects=False).status_code == 401

    db = _open_priv_db()
    org_a = Organization(name=f"FindOrgA {uuid.uuid4().hex[:6]}", slug=f"fa-{uuid.uuid4().hex[:6]}")
    org_b = Organization(name=f"FindOrgB {uuid.uuid4().hex[:6]}", slug=f"fb-{uuid.uuid4().hex[:6]}")
    db.add_all([org_a, org_b])
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org_a.id)
        db.add(role)
        db.flush()

    user_a = User(
        email=f"fa_{uuid.uuid4().hex[:6]}@example.com",
        first_name="A",
        last_name="Admin",
        password_hash="fakehash",
        status="active",
        organization_id=org_a.id,
        role_id=role.id,
    )
    db.add(user_a)
    db.flush()
    db.add(OrganizationMember(user_id=user_a.id, organization_id=org_a.id, role="ORG_ADMIN"))

    finding_a = Finding(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        title="Org A SSH Finding",
        description="A",
        severity="high",
        status="open",
        source="cspm",
        resource_id="sg:sg-org-a",
        resource_name="sg-org-a",
        resource_type="security_group",
        resource_region="ap-south-1",
        cloud_provider="AWS",
        rule_id="AWS-SG-001",
        rule_name="SSH Exposed",
        risk_score=80.0,
    )
    finding_b = Finding(
        id=uuid.uuid4(),
        organization_id=org_b.id,
        title="Org B Secret Finding",
        description="B",
        severity="high",
        status="open",
        source="cspm",
        resource_id="sg:sg-org-b",
        resource_name="sg-org-b",
        resource_type="security_group",
        resource_region="ap-south-1",
        cloud_provider="AWS",
        rule_id="AWS-SG-001",
        rule_name="SSH Exposed",
        risk_score=80.0,
    )
    db.add_all([finding_a, finding_b])
    db.commit()

    try:
        token_a = SecurityService().create_access_token(
            user_id=str(user_a.id), org_id=str(org_a.id), role="organization_admin"
        )
        client_a = TestClient(app)
        res = client_a.get(
            "/api/v1/findings",
            headers={"Authorization": f"Bearer {token_a}"},
            follow_redirects=False,
        )
        assert res.status_code == 200, res.text
        ids = {f["id"] for f in res.json()["findings"]}
        assert str(finding_a.id) in ids
        assert str(finding_b.id) not in ids
    finally:
        try:
            db.query(Finding).filter(Finding.organization_id.in_([org_a.id, org_b.id])).delete(synchronize_session=False)
            db.query(Organization).filter(Organization.id.in_([org_a.id, org_b.id])).delete(synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
        _close_priv_db(db)
