import uuid
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.models.role import Role
from app.models.organization_member import OrganizationMember
from app.models.cloud import CloudAccount, CloudAsset
from app.models.cloud_account import CloudAccountV2
from app.models.compliance import ComplianceControlResult
from app.core.security import SecurityService
from app.services.scanner import run_cloud_scan
from sqlalchemy.exc import SQLAlchemyError
from app.models.finding import Finding
from app.services.compliance_sync import sync_compliance_from_findings
from security.pipeline.detection_pipeline import PipelineResult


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


def _setup_org(db, name_prefix="Phase2A Org"):
    org = Organization(name=f"{name_prefix} {uuid.uuid4().hex[:6]}", slug=f"p2a-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.flush()

    role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role:
        role = Role(name="organization_admin", organization_id=org.id)
        db.add(role)
        db.flush()

    user = User(
        email=f"p2a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Phase2A",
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


def _cleanup_org(db, org_id):
    try:
        db.query(ComplianceControlResult).filter(ComplianceControlResult.organization_id == str(org_id)).delete(synchronize_session=False)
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


def _make_mock_aws_session(account_id="556501832657"):
    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": account_id,
        "Arn": f"arn:aws:sts::{account_id}:assumed-role/AegivionReadOnlyAuditRole/Session",
    }
    mock_session = MagicMock()
    mock_session.client.return_value = mock_sts
    return mock_session


def test_scanner_tenant_isolation_preserves_other_org_findings():
    """Scanning Org A persists Org A findings and never deletes or modifies Org B's findings."""
    db = _open_priv_db()
    org_a, _, _ = _setup_org(db, "Org A")
    org_b, _, _ = _setup_org(db, "Org B")

    try:
        acc_a_id = uuid.uuid4()
        acc_a = CloudAccount(
            id=acc_a_id,
            organization_id=org_a.id,
            provider="AWS",
            provider_account_id="111122223333",
            name="Org A AWS",
            aws_region="ap-south-1",
            status="HEALTHY",
        )
        db.add(acc_a)

        org_b_finding = Finding(
            id=uuid.uuid4(),
            organization_id=org_b.id,
            title="Org B S3 Public",
            description="Existing finding in Org B",
            severity="high",
            status="open",
            source="cspm",
            resource_id=f"arn:aws:s3:::org-b-bucket-{uuid.uuid4().hex[:6]}",
            resource_name="org-b-bucket",
            resource_type="s3_bucket",
            resource_region="us-east-1",
            cloud_provider="AWS",
            rule_id="AWS-S3-001",
            rule_name="S3 Bucket Publicly Accessible",
            risk_score=80.0,
        )
        db.add(org_b_finding)
        db.commit()

        public_bucket = {
            "asset_id": f"arn:aws:s3:::org-a-public-{uuid.uuid4().hex[:6]}",
            "name": "org-a-public",
            "resource_type": "aws_s3_bucket",
            "region": "ap-south-1",
            "configuration": {"public_access": True},
            "internet_exposed": True,
        }

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("111122223333")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
            patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
            patch("app.cloud.aws.sync.S3Collector.collect", return_value=[public_bucket]),
            patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            res = run_cloud_scan(db, organization_id=str(org_a.id))

        assert res["success"] is True
        assert res["detection_status"] == "findings_persisted"
        assert res["findings_persisted"] >= 1
        assert res["rules_executed"] > 0

        org_a_findings = db.query(Finding).filter(Finding.organization_id == org_a.id).all()
        assert len(org_a_findings) >= 1
        assert all(f.organization_id == org_a.id for f in org_a_findings)

        org_b_after = db.query(Finding).filter(Finding.id == org_b_finding.id).first()
        assert org_b_after is not None
        assert org_b_after.organization_id == org_b.id
    finally:
        _cleanup_org(db, org_a.id)
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)


def test_detection_pipeline_distinguishes_all_four_states():
    """Verify rules_not_executed, rules_executed_zero_matches, and findings_persistence_failed states."""
    db = _open_priv_db()
    org_empty, _, _ = _setup_org(db, "Empty Org")
    org_clean, _, _ = _setup_org(db, "Clean Org")

    try:
        # 1. rules_not_executed (no cloud account)
        res_no_acc = run_cloud_scan(db, organization_id=str(org_empty.id))
        assert res_no_acc["detection_status"] == "rules_not_executed"
        assert res_no_acc["reason"] == "no_cloud_account"
        assert res_no_acc["rules_executed"] == 0

        # Setup clean org account
        acc_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_id,
                organization_id=org_clean.id,
                provider="AWS",
                provider_account_id="222233334444",
                name="Clean AWS",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        db.commit()

        clean_bucket = {
            "asset_id": f"arn:aws:s3:::clean-bucket-{uuid.uuid4().hex[:6]}",
            "name": "clean-bucket",
            "resource_type": "aws_s3_bucket",
            "region": "ap-south-1",
            "configuration": {
                "public_access": False,
                "encryption": True,
                "logging": True,
                "versioning": True,
                "block_public_acls": True,
                "ignore_public_acls": True,
                "block_public_policy": True,
                "restrict_public_buckets": True,
            },
            "internet_exposed": False,
        }

        # 2. rules_executed_zero_matches
        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("222233334444")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
            patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
            patch("app.cloud.aws.sync.S3Collector.collect", return_value=[clean_bucket]),
            patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            res_zero = run_cloud_scan(db, organization_id=str(org_clean.id))

        assert res_zero["success"] is True
        assert res_zero["detection_status"] == "rules_executed_zero_matches"
        assert res_zero["rules_executed"] > 0
        assert res_zero["findings_persisted"] == 0

        # 3. findings_persistence_failed
        failed_result = PipelineResult(
            scan_id="scan-err",
            assets_processed=1,
            findings_generated=0,
            findings_updated=0,
            errors=["DB commit error"],
            duration_ms=5,
        )
        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("222233334444")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
            patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
            patch("app.cloud.aws.sync.S3Collector.collect", return_value=[clean_bucket]),
            patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
            patch("security.pipeline.detection_pipeline.DetectionPipeline.process_assets", return_value=failed_result),
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            res_fail = run_cloud_scan(db, organization_id=str(org_clean.id))

        assert res_fail["success"] is False
        assert res_fail["detection_status"] == "findings_persistence_failed"
        assert res_fail["persistence_failed"] is True
    finally:
        _cleanup_org(db, org_empty.id)
        _cleanup_org(db, org_clean.id)
        _close_priv_db(db)


def test_finding_status_update_succeeds_and_enforces_tenant_isolation():
    """PATCH /api/v1/findings/{id}/status succeeds without AttributeError and blocks cross-org updates."""
    db = _open_priv_db()
    org_a, _, client_a = _setup_org(db, "Status Org A")
    org_b, _, client_b = _setup_org(db, "Status Org B")

    try:
        finding = Finding(
            id=uuid.uuid4(),
            organization_id=org_a.id,
            title="Public Bucket",
            description="Test finding",
            severity="high",
            status="open",
            source="cspm",
            resource_id="arn:aws:s3:::test-status-bucket",
            resource_name="test-status-bucket",
            resource_type="s3_bucket",
            resource_region="ap-south-1",
            cloud_provider="AWS",
            rule_id="AWS-S3-001",
            rule_name="S3 Public",
            risk_score=80.0,
        )
        db.add(finding)
        db.commit()

        res = client_a.patch(f"/api/v1/findings/{finding.id}/status", json={"status": "acknowledged"})
        assert res.status_code == 200, res.text
        assert res.json()["status"] == "acknowledged"

        db.expire_all()
        refreshed = db.query(Finding).filter(Finding.id == finding.id).first()
        assert str(refreshed.status).lower() == "acknowledged"

        # Cross-tenant update must return 404
        res_b = client_b.patch(f"/api/v1/findings/{finding.id}/status", json={"status": "resolved"})
        assert res_b.status_code == 404
    finally:
        _cleanup_org(db, org_a.id)
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)


def test_correlation_engine_produces_real_chains_and_no_fabrication():
    """GET /api/v1/correlations matches actual Finding rule IDs and returns empty when none exist."""
    db = _open_priv_db()
    org, _, client = _setup_org(db, "Correlation Org")

    try:
        # 1. Empty org -> no fabricated chains
        empty_res = client.get("/api/v1/correlations")
        assert empty_res.status_code == 200, empty_res.text
        assert empty_res.json()["chains"] == []

        # 2. Real Finding objects using canonical AWS-IAM-007 and AWS-S3-001/002
        acc_id = uuid.uuid4()
        admin_arn = f"arn:aws:iam::333344445555:user/admin-user-{uuid.uuid4().hex[:6]}"
        db.add(
            CloudAccountV2(
                id=acc_id,
                organization_id=org.id,
                provider="aws",
                account_id="333344445555",
                account_name="Corr AWS",
                name="Corr AWS",
                default_region="ap-south-1",
                connection_status="connected",
            )
        )
        db.flush()
        db.add(
            CloudAsset(
                id=uuid.uuid4(),
                account_id=acc_id,
                resource_id=admin_arn,
                name="admin-user",
                type="iam_user",
                region="global",
                provider="AWS",
                metadata_json={"is_admin": True, "mfa_enabled": False},
            )
        )
        db.add(
            Finding(
                id=uuid.uuid4(),
                organization_id=org.id,
                title="Privileged IAM User Without MFA",
                description="Admin user lacks MFA",
                severity="critical",
                status="open",
                source="iam",
                resource_id=admin_arn,
                resource_name="admin-user",
                resource_type="iam_user",
                resource_region="global",
                cloud_provider="AWS",
                rule_id="AWS-IAM-007",
                rule_name="Privileged IAM User Without MFA",
                risk_score=95.0,
            )
        )
        db.commit()

        corr_res = client.get("/api/v1/correlations")
        assert corr_res.status_code == 200, corr_res.text
        chains = corr_res.json()["chains"]
        assert len(chains) >= 1
        assert any("Privileged identity without MFA" in c["title"] for c in chains)
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_partial_finding_persistence_failure_never_reports_findings_persisted():
    """Partial persistence failure returns partial_persistence_failure and preserves persisted findings."""
    db = _open_priv_db()
    org, _, _ = _setup_org(db, "Partial Persist Org")

    try:
        acc_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_id,
                organization_id=org.id,
                provider="AWS",
                provider_account_id="444455556666",
                name="Partial AWS",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        existing_finding = Finding(
            id=uuid.uuid4(),
            organization_id=org.id,
            title="Existing Preserved Finding",
            description="Must not be deleted on partial failure",
            severity="high",
            status="open",
            source="cspm",
            resource_id="arn:aws:s3:::preserved-bucket",
            resource_name="preserved-bucket",
            resource_type="s3_bucket",
            resource_region="ap-south-1",
            cloud_provider="AWS",
            rule_id="AWS-S3-001",
            rule_name="S3 Public",
            risk_score=80.0,
        )
        db.add(existing_finding)
        db.commit()

        partial_result = PipelineResult(
            scan_id="scan-partial",
            assets_processed=2,
            findings_generated=1,
            findings_updated=0,
            errors=["Asset 2 failed validation"],
            duration_ms=10,
        )
        sample_bucket = {
            "asset_id": f"arn:aws:s3:::partial-bucket-{uuid.uuid4().hex[:6]}",
            "name": "partial-bucket",
            "resource_type": "aws_s3_bucket",
            "region": "ap-south-1",
            "configuration": {"public_access": False},
            "internet_exposed": False,
        }

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("444455556666")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
            patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
            patch("app.cloud.aws.sync.S3Collector.collect", return_value=[sample_bucket]),
            patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
            patch("security.pipeline.detection_pipeline.DetectionPipeline.process_assets", return_value=partial_result),
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            res = run_cloud_scan(db, organization_id=str(org.id))

        assert res["success"] is False
        assert res["detection_status"] == "partial_persistence_failure"
        assert res["detection_status"] != "findings_persisted"
        assert res["persistence_failed"] is True
        assert res["findings_persisted"] == 1
        assert db.query(Finding).filter(Finding.id == existing_finding.id).first() is not None
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_compliance_marks_unevaluated_services_not_assessed_when_only_s3_exists():
    """Org with only S3 assets marks S3 controls PASS/FAIL and RDS/IAM/SG controls NOT_ASSESSED."""
    db = _open_priv_db()
    org, _, _ = _setup_org(db, "S3 Only Compliance Org")

    try:
        acc_id = uuid.uuid4()
        db.add(
            CloudAccountV2(
                id=acc_id,
                organization_id=org.id,
                provider="aws",
                account_id="555566667777",
                account_name="S3 Only AWS",
                name="S3 Only AWS",
                default_region="ap-south-1",
                connection_status="connected",
            )
        )
        db.flush()
        db.add(
            CloudAsset(
                id=uuid.uuid4(),
                account_id=acc_id,
                resource_id=f"arn:aws:s3:::private-s3-{uuid.uuid4().hex[:6]}",
                name="private-s3",
                type="s3",
                region="ap-south-1",
                provider="AWS",
                metadata_json={"public_access": False},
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

        # S3 controls evaluated with 0 open findings -> PASS
        assert results["CIS-2.1.5"] == "PASS"
        assert results["CIS-2.1.4"] == "PASS"
        # RDS, IAM, SG controls had 0 assets evaluated -> NOT_ASSESSED (never PASS)
        assert results["CIS-3.1"] == "NOT_ASSESSED"
        assert results["CIS-1.5"] == "NOT_ASSESSED"
        assert results["CIS-1.16"] == "NOT_ASSESSED"
        assert results["CIS-5.2"] == "NOT_ASSESSED"
        assert results["CIS-5.3"] == "NOT_ASSESSED"
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_viewer_without_manage_findings_gets_403_on_status_and_scan():
    """Users lacking manage_findings permission receive 403 on status updates and scan triggers."""
    db = _open_priv_db()
    org, _, _ = _setup_org(db, "RBAC Org")

    try:
        viewer_role = db.query(Role).filter(Role.name == "viewer").first()
        if not viewer_role:
            viewer_role = Role(name="viewer", organization_id=org.id)
            db.add(viewer_role)
            db.flush()

        viewer = User(
            email=f"viewer_{uuid.uuid4().hex[:6]}@example.com",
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

        res_status = viewer_client.patch(
            f"/api/v1/findings/{uuid.uuid4()}/status",
            json={"status": "acknowledged"},
        )
        assert res_status.status_code == 403

        res_scan = viewer_client.post("/api/v1/findings/scan")
        assert res_scan.status_code == 403
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_real_sqlalchemy_persistence_exception_triggers_rollback_and_failure():
    """A real SQLAlchemyError during DetectionPipeline commit rolls back and reports findings_persistence_failed."""
    db = _open_priv_db()
    org, _, _ = _setup_org(db, "SQL Error Org")

    try:
        acc_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_id,
                organization_id=org.id,
                provider="AWS",
                provider_account_id="666677778888",
                name="SQL Error AWS",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        db.commit()

        public_bucket = {
            "asset_id": f"arn:aws:s3:::err-bucket-{uuid.uuid4().hex[:6]}",
            "name": "err-bucket",
            "resource_type": "aws_s3_bucket",
            "region": "ap-south-1",
            "configuration": {"public_access": True},
            "internet_exposed": True,
        }

        import inspect
        original_commit = db.commit
        original_rollback = db.rollback

        def failing_on_pipeline_commit():
            if any("detection_pipeline" in frame.filename for frame in inspect.stack()):
                raise SQLAlchemyError("simulated db commit failure")
            return original_commit()

        with (
            patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("666677778888")),
            patch("app.cloud.aws.sync.supabase.table") as mock_table,
            patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
            patch("app.cloud.aws.sync.S3Collector.collect", return_value=[public_bucket]),
            patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
            patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
            patch.object(db, "commit", side_effect=failing_on_pipeline_commit),
            patch.object(db, "rollback", wraps=original_rollback) as rollback_spy,
        ):
            mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
            res = run_cloud_scan(db, organization_id=str(org.id))

        assert rollback_spy.call_count >= 1
        assert res["success"] is False
        assert res["detection_status"] == "findings_persistence_failed"
        assert res["persistence_failed"] is True
        assert res["findings_persisted"] == 0
    finally:
        db.rollback()
        _cleanup_org(db, org.id)
        _close_priv_db(db)


def test_cross_tenant_account_id_rejected_and_scan_http_endpoint_sanitizes_500():
    """Cross-tenant account_id is rejected, and POST /v1/findings/scan works via TestClient and sanitizes 500s."""
    db = _open_priv_db()
    org_a, _, client_a = _setup_org(db, "Scan HTTP Org A")
    org_b, _, _ = _setup_org(db, "Scan HTTP Org B")

    try:
        acc_b_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_b_id,
                organization_id=org_b.id,
                provider="AWS",
                provider_account_id="777788889999",
                name="Org B AWS",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        db.commit()

        # 1. Cross-tenant account_id rejected
        cross_res = run_cloud_scan(db, account_id=str(acc_b_id), organization_id=str(org_a.id))
        assert cross_res["success"] is False
        assert cross_res["reason"] == "account_not_found_for_organization"

        # 2. HTTP endpoint via TestClient (no account -> rules_not_executed)
        ok_res = client_a.post("/api/v1/findings/scan")
        assert ok_res.status_code == 200, ok_res.text
        assert ok_res.json()["data"]["detection_status"] == "rules_not_executed"

        # 3. Unexpected 500 sanitizes exception details
        with patch("app.api.v1.findings.run_cloud_scan", side_effect=RuntimeError("sensitive-internal-secret-token")):
            err_res = client_a.post("/api/v1/findings/scan")
        assert err_res.status_code == 500
        assert "sensitive-internal-secret-token" not in err_res.text
        assert "Cloud scan execution failed." in err_res.json()["detail"]
    finally:
        _cleanup_org(db, org_a.id)
        _cleanup_org(db, org_b.id)
        _close_priv_db(db)


def test_compliance_sync_skipped_on_persistence_failures_and_runs_on_success():
    """Verify compliance sync is skipped on partial/complete persistence failures and runs on success."""
    db = _open_priv_db()
    org, _, _ = _setup_org(db, "Compliance Gate Org")

    try:
        acc_id = uuid.uuid4()
        db.add(
            CloudAccount(
                id=acc_id,
                organization_id=org.id,
                provider="AWS",
                provider_account_id="888899990000",
                name="Gate AWS",
                aws_region="ap-south-1",
                status="HEALTHY",
            )
        )
        db.commit()

        sample_bucket = {
            "asset_id": f"arn:aws:s3:::gate-bucket-{uuid.uuid4().hex[:6]}",
            "name": "gate-bucket",
            "resource_type": "aws_s3_bucket",
            "region": "ap-south-1",
            "configuration": {"public_access": False},
            "internet_exposed": False,
        }

        cases = [
            (
                "partial_persistence_failure",
                PipelineResult("s1", 1, 1, 0, ["err"], 5),
                False,
            ),
            (
                "findings_persistence_failed",
                PipelineResult("s2", 1, 0, 0, ["err"], 5),
                False,
            ),
            (
                "findings_persisted",
                PipelineResult("s3", 1, 1, 0, [], 5),
                True,
            ),
            (
                "rules_executed_zero_matches",
                PipelineResult("s4", 1, 0, 0, [], 5),
                True,
            ),
        ]

        for expected_status, fake_result, should_sync in cases:
            with (
                patch("app.cloud.aws.client.get_aws_session", return_value=_make_mock_aws_session("888899990000")),
                patch("app.cloud.aws.sync.supabase.table") as mock_table,
                patch("app.cloud.aws.sync.EC2Collector.collect", return_value=[]),
                patch("app.cloud.aws.sync.S3Collector.collect", return_value=[sample_bucket]),
                patch("app.cloud.aws.sync.IAMCollector.collect", return_value=[]),
                patch("app.cloud.aws.sync.VPCCollector.collect", return_value=[]),
                patch("app.cloud.aws.sync.SecurityGroupCollector.collect", return_value=[]),
                patch("app.cloud.aws.sync.RDSCollector.collect", return_value=[]),
                patch("security.pipeline.detection_pipeline.DetectionPipeline.process_assets", return_value=fake_result),
                patch("app.services.compliance_sync.sync_compliance_from_findings") as mock_sync,
            ):
                mock_table.return_value.update.return_value.eq.return_value.execute.return_value = MagicMock()
                res = run_cloud_scan(db, organization_id=str(org.id))

            assert res["detection_status"] == expected_status
            if should_sync:
                assert mock_sync.call_count == 1
            else:
                assert mock_sync.call_count == 0
    finally:
        _cleanup_org(db, org.id)
        _close_priv_db(db)
