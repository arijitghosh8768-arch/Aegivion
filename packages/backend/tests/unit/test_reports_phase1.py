import csv
import io
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.core.security import SecurityService
from app.database import get_db
from app.main import app
from app.models.cloud_account import CloudAccountV2
from app.models.finding import Finding
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.reports import GeneratedReport, SecurityPostureSnapshot
from app.models.role import Role
from app.models.user import User


@pytest.fixture
def reports_tenants():
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)

    org_a = Organization(
        name="Reports Org A",
        slug=f"rep-a-{uuid.uuid4().hex[:6]}",
        subscription_plan="pro",
    )
    org_b = Organization(
        name="Reports Org B",
        slug=f"rep-b-{uuid.uuid4().hex[:6]}",
        subscription_plan="pro",
    )
    db.add_all([org_a, org_b])
    db.flush()

    admin_role = db.query(Role).filter(Role.name == "organization_admin").first()
    if not admin_role:
        admin_role = Role(name="organization_admin", organization_id=org_a.id)
        db.add(admin_role)
        db.flush()

    viewer_role = db.query(Role).filter(Role.name == "viewer").first()
    if not viewer_role:
        viewer_role = Role(name="viewer", organization_id=org_a.id)
        db.add(viewer_role)
        db.flush()

    admin_a = User(
        email=f"rep_admin_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Admin",
        last_name="A",
        password_hash="pw_hash",
        status="active",
        organization_id=org_a.id,
        role_id=admin_role.id,
    )
    viewer_a = User(
        email=f"rep_viewer_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Viewer",
        last_name="A",
        password_hash="pw_hash",
        status="active",
        organization_id=org_a.id,
        role_id=viewer_role.id,
    )
    admin_b = User(
        email=f"rep_admin_b_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Admin",
        last_name="B",
        password_hash="pw_hash",
        status="active",
        organization_id=org_b.id,
        role_id=admin_role.id,
    )
    db.add_all([admin_a, viewer_a, admin_b])
    db.flush()

    db.add_all(
        [
            OrganizationMember(user_id=admin_a.id, organization_id=org_a.id, role="ORG_ADMIN"),
            OrganizationMember(user_id=viewer_a.id, organization_id=org_a.id, role="VIEWER"),
            OrganizationMember(user_id=admin_b.id, organization_id=org_b.id, role="ORG_ADMIN"),
        ]
    )

    acc_b = CloudAccountV2(
        id=uuid.uuid4(),
        organization_id=org_b.id,
        provider="aws",
        account_id="999999999999",
        account_name="Org B AWS",
        connection_status="connected",
    )
    db.add(acc_b)

    finding_a = Finding(
        organization_id=org_a.id,
        rule_id="AWS-SG-001",
        rule_name="SSH Exposed",
        resource_id="sg:sg-org-a",
        resource_name="sg-org-a",
        resource_type="security_group",
        cloud_provider="AWS",
        title="SSH Open to Internet",
        description="Port 22 open",
        severity="high",
        status="open",
        source="cspm",
        fingerprint=f"{org_a.id}:AWS-SG-001:sg:sg-org-a",
    )
    db.add(finding_a)
    db.commit()

    sec = SecurityService()
    token_admin_a = sec.create_access_token(
        user_id=str(admin_a.id), org_id=str(org_a.id), role="organization_admin"
    )
    token_viewer_a = sec.create_access_token(
        user_id=str(viewer_a.id), org_id=str(org_a.id), role="viewer"
    )
    token_admin_b = sec.create_access_token(
        user_id=str(admin_b.id), org_id=str(org_b.id), role="organization_admin"
    )

    payload = {
        "db": db,
        "org_a": org_a,
        "org_b": org_b,
        "acc_b": acc_b,
        "token_admin_a": token_admin_a,
        "token_viewer_a": token_viewer_a,
        "token_admin_b": token_admin_b,
    }
    set_system_rls_bypass(db, False)
    from app.database.session import set_session_tenant
    set_session_tenant(db, org_a.id)
    yield payload

    try:
        set_system_rls_bypass(db, True)
        db.query(GeneratedReport).filter(
            GeneratedReport.organization_id.in_([org_a.id, org_b.id])
        ).delete(synchronize_session=False)
        db.query(SecurityPostureSnapshot).filter(
            SecurityPostureSnapshot.organization_id.in_([org_a.id, org_b.id])
        ).delete(synchronize_session=False)
        db.delete(org_a)
        db.delete(org_b)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        set_system_rls_bypass(db, False)
        db.close()


def test_generate_executive_report_persists_and_removes_hardcoded_metrics(reports_tenants):
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {reports_tenants['token_admin_a']}"}
    db = reports_tenants["db"]
    org_a = reports_tenants["org_a"]

    async def _fake_generate(report_type, snapshot):
        return {
            "summary": f"{report_type} summary",
            "priorities": ["Fix SSH"],
            "limitations": ["Automated check"],
            "metrics": snapshot,
        }

    with patch(
        "ai.services.report_generator.ReportGeneratorService.generate_report",
        new=AsyncMock(side_effect=_fake_generate),
    ):
        res = client.post(
            "/api/v1/reports/generate",
            json={"report_type": "EXECUTIVE", "title": "Exec Test", "cloud_account_id": None},
            headers=headers,
        )

    assert res.status_code == 200, res.text
    data = res.json()
    assert data["report_type"] == "EXECUTIVE"
    assert data["title"] == "Exec Test"
    assert data["cloud_account_id"] is None
    assert data["snapshot_id"] is not None

    persisted_report = (
        db.query(GeneratedReport).filter(GeneratedReport.id == uuid.UUID(data["id"])).first()
    )
    assert persisted_report is not None
    assert str(persisted_report.organization_id) == str(org_a.id)

    snapshot = (
        db.query(SecurityPostureSnapshot)
        .filter(SecurityPostureSnapshot.id == uuid.UUID(data["snapshot_id"]))
        .first()
    )
    assert snapshot is not None
    assert snapshot.attack_paths == {"critical": 0, "high": 0}
    assert snapshot.remediation == {"open": 0, "verified": 0}
    assert snapshot.findings["high"] >= 1


def test_generate_report_rejects_cross_org_cloud_account_and_viewer(reports_tenants):
    client = TestClient(app)

    # Cross-org cloud_account_id rejected
    res_cross = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "EXECUTIVE", "cloud_account_id": str(reports_tenants["acc_b"].id)},
        headers={"Authorization": f"Bearer {reports_tenants['token_admin_a']}"},
    )
    assert res_cross.status_code == 404

    # Viewer cannot generate reports
    res_viewer = client.post(
        "/api/v1/reports/generate",
        json={"report_type": "EXECUTIVE"},
        headers={"Authorization": f"Bearer {reports_tenants['token_viewer_a']}"},
    )
    assert res_viewer.status_code == 403


def test_reports_library_viewer_access_and_tenant_isolation(reports_tenants):
    client = TestClient(app)

    async def _fake_generate(report_type, snapshot):
        return {"summary": "ok", "priorities": [], "limitations": [], "metrics": snapshot}

    with patch(
        "ai.services.report_generator.ReportGeneratorService.generate_report",
        new=AsyncMock(side_effect=_fake_generate),
    ):
        gen_res = client.post(
            "/api/v1/reports/generate",
            json={"report_type": "TECHNICAL", "title": "Org A Tech"},
            headers={"Authorization": f"Bearer {reports_tenants['token_admin_a']}"},
        )
    assert gen_res.status_code == 200
    created_id = gen_res.json()["id"]

    # Viewer in Org A can view Recent Reports and sees the newly persisted record
    lib_a = client.get(
        "/api/v1/reports/library",
        headers={"Authorization": f"Bearer {reports_tenants['token_viewer_a']}"},
    )
    assert lib_a.status_code == 200
    ids_a = [r["id"] for r in lib_a.json()["reports"]]
    assert created_id in ids_a

    # Admin in Org B cannot see Org A's report
    lib_b = client.get(
        "/api/v1/reports/library",
        headers={"Authorization": f"Bearer {reports_tenants['token_admin_b']}"},
    )
    assert lib_b.status_code == 200
    ids_b = [r["id"] for r in lib_b.json()["reports"]]
    assert created_id not in ids_b


def test_csv_export_populated_empty_and_auth(reports_tenants):
    client = TestClient(app)

    # Unauthenticated rejected
    unauth = client.get("/api/v1/reports/export?format=csv")
    assert unauth.status_code == 401

    # Populated Org A CSV
    res_a = client.get(
        "/api/v1/reports/export?format=csv",
        headers={"Authorization": f"Bearer {reports_tenants['token_admin_a']}"},
    )
    assert res_a.status_code == 200
    assert "text/csv" in res_a.headers["content-type"]
    rows_a = list(csv.reader(io.StringIO(res_a.text)))
    assert len(rows_a) >= 2
    assert any("AWS-SG-001" in r for r in rows_a)

    # Empty Org B CSV (header only)
    res_b = client.get(
        "/api/v1/reports/export?format=csv",
        headers={"Authorization": f"Bearer {reports_tenants['token_admin_b']}"},
    )
    assert res_b.status_code == 200
    rows_b = list(csv.reader(io.StringIO(res_b.text)))
    assert len(rows_b) == 1
    assert "rule_id" in rows_b[0]

    # Missing view_reports permission rejected
    res_denied = client.get(
        "/api/v1/reports/export?format=csv",
        headers={
            "Authorization": f"Bearer {SecurityService().create_access_token(user_id='u-x', org_id=str(reports_tenants['org_a'].id), role='guest')}"
        },
    )
    assert res_denied.status_code == 403


def test_csv_safe_neutralizes_formula_injection_and_preserves_ordinary_text():
    from app.api.v1.reports import _csv_safe

    dangerous_cases = [
        "=1+1",
        "+SUM(A1:A2)",
        "-1+2",
        "@SUM(A1:A2)",
        "\tcmd",
        "\rcmd",
        "\ncmd",
        "   =1+1",
        " \t +SUM(A1:A2)",
    ]
    for raw in dangerous_cases:
        sanitized = _csv_safe(raw)
        assert sanitized == f"'{raw}", f"Expected leading apostrophe for {raw!r}, got {sanitized!r}"

    assert _csv_safe("SSH Open to Internet") == "SSH Open to Internet"
    assert _csv_safe("AWS-SG-001") == "AWS-SG-001"
    assert _csv_safe(None) == ""
    assert _csv_safe(42) == "42"


def test_csv_export_sanitizes_formula_cells_in_stream(reports_tenants):
    db = reports_tenants["db"]
    org_a = reports_tenants["org_a"]
    client = TestClient(app)

    malicious_finding = Finding(
        organization_id=org_a.id,
        rule_id="+RULE-1",
        rule_name="=HYPERLINK(\"http://evil.example\",\"click\")",
        resource_id="-res-123",
        resource_name="@res-name",
        resource_type="s3_bucket",
        cloud_provider="AWS",
        title="  =1+1",
        description="formula test",
        severity="high",
        status="open",
        source="cspm",
        fingerprint=f"{org_a.id}:formula-test:{uuid.uuid4().hex[:6]}",
    )
    db.add(malicious_finding)
    db.commit()

    res = client.get(
        "/api/v1/reports/export?format=csv",
        headers={"Authorization": f"Bearer {reports_tenants['token_admin_a']}"},
    )
    assert res.status_code == 200
    rows = list(csv.reader(io.StringIO(res.text)))
    matched = [r for r in rows if r and r[0] == str(malicious_finding.id)]
    assert len(matched) == 1
    row = matched[0]
    assert row[1] == "'+RULE-1"
    assert row[2] == "'=HYPERLINK(\"http://evil.example\",\"click\")"
    assert row[3] == "'-res-123"
    assert row[8] == "'  =1+1"
    # DB value itself remains unmodified
    db.refresh(malicious_finding)
    assert malicious_finding.title == "  =1+1"
