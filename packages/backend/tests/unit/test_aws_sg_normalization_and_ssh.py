import uuid
from unittest.mock import MagicMock, patch
import pytest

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
    db = next(get_db())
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
        db.close()
