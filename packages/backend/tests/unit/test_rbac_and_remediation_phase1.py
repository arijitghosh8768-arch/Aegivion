import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.security import SecurityService
from app.database import get_db
from app.main import app
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.remediation import RemediationAction, RemediationPlan
from app.models.role import Role
from app.models.user import User


@pytest.fixture
def rbac_remediation_tenants():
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
        name="RBAC Rem Org A",
        slug=f"rbac-a-{uuid.uuid4().hex[:6]}",
        subscription_plan="pro",
    )
    org_b = Organization(
        name="RBAC Rem Org B",
        slug=f"rbac-b-{uuid.uuid4().hex[:6]}",
        subscription_plan="pro",
    )
    db.add_all([org_a, org_b])
    db.flush()

    role_admin = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role_admin:
        role_admin = Role(name="organization_admin", organization_id=org_a.id)
        db.add(role_admin)
        db.flush()

    role_viewer = db.query(Role).filter(Role.name == "viewer").first()
    if not role_viewer:
        role_viewer = Role(name="viewer", organization_id=org_a.id)
        db.add(role_viewer)
        db.flush()

    admin_a = User(
        email=f"rbac_admin_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Admin",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_admin.id,
    )
    viewer_a = User(
        email=f"rbac_viewer_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Viewer",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_viewer.id,
    )
    analyst_a = User(
        email=f"rbac_analyst_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Analyst",
        last_name="A",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_viewer.id,
    )
    admin_b = User(
        email=f"rbac_admin_b_{uuid.uuid4().hex[:6]}@example.com",
        first_name="Admin",
        last_name="B",
        password_hash="pw",
        status="active",
        organization_id=org_b.id,
        role_id=role_admin.id,
    )
    db.add_all([admin_a, viewer_a, analyst_a, admin_b])
    db.flush()

    db.add_all(
        [
            OrganizationMember(user_id=admin_a.id, organization_id=org_a.id, role="ORG_ADMIN"),
            OrganizationMember(user_id=viewer_a.id, organization_id=org_a.id, role="VIEWER"),
            OrganizationMember(user_id=analyst_a.id, organization_id=org_a.id, role="ANALYST"),
            OrganizationMember(user_id=admin_b.id, organization_id=org_b.id, role="ORG_ADMIN"),
        ]
    )

    plan_a_active = RemediationPlan(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        resource_id="sg:sg-org-a-active",
        status="PENDING_APPROVAL",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        idempotency_key=f"key-a-active-{uuid.uuid4().hex[:6]}",
    )
    plan_a_expired = RemediationPlan(
        id=uuid.uuid4(),
        organization_id=org_a.id,
        resource_id="sg:sg-org-a-expired",
        status="PENDING_APPROVAL",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        idempotency_key=f"key-a-exp-{uuid.uuid4().hex[:6]}",
    )
    plan_b = RemediationPlan(
        id=uuid.uuid4(),
        organization_id=org_b.id,
        resource_id="sg:sg-org-b",
        status="PENDING_APPROVAL",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        idempotency_key=f"key-b-{uuid.uuid4().hex[:6]}",
    )
    db.add_all([plan_a_active, plan_a_expired, plan_b])
    db.flush()

    db.add_all(
        [
            RemediationAction(
                id=uuid.uuid4(),
                plan_id=plan_a_active.id,
                organization_id=org_a.id,
                action_type="restrict_sg_ingress",
                parameters={"group_id": "sg-org-a-active"},
                rollback_payload={},
                status="PENDING",
            ),
            RemediationAction(
                id=uuid.uuid4(),
                plan_id=plan_b.id,
                organization_id=org_b.id,
                action_type="restrict_sg_ingress",
                parameters={"group_id": "sg-org-b"},
                rollback_payload={},
                status="PENDING",
            ),
        ]
    )
    db.commit()

    sec = SecurityService()
    payload = {
        "org_a": org_a,
        "org_b": org_b,
        "plan_a_active": plan_a_active,
        "plan_a_expired": plan_a_expired,
        "plan_b": plan_b,
        "token_admin_a": sec.create_access_token(
            user_id=str(admin_a.id), org_id=str(org_a.id), role="organization_admin"
        ),
        "token_viewer_a": sec.create_access_token(
            user_id=str(viewer_a.id), org_id=str(org_a.id), role="viewer"
        ),
        "token_analyst_a": sec.create_access_token(
            user_id=str(analyst_a.id), org_id=str(org_a.id), role="analyst"
        ),
        "token_admin_b": sec.create_access_token(
            user_id=str(admin_b.id), org_id=str(org_b.id), role="organization_admin"
        ),
        "token_guest_a": sec.create_access_token(
            user_id=str(viewer_a.id), org_id=str(org_a.id), role="guest"
        ),
    }
    set_system_rls_bypass(db, False)
    yield payload

    try:
        db.delete(org_a)
        db.delete(org_b)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def test_list_remediation_plans_works_expires_ttl_and_isolates_tenants(rbac_remediation_tenants):
    client = TestClient(app)

    res_a = client.get(
        "/api/v1/remediation/plans",
        headers={"Authorization": f"Bearer {rbac_remediation_tenants['token_admin_a']}"},
    )
    assert res_a.status_code == 200, res_a.text
    body_a = res_a.json()
    assert body_a["success"] is True

    by_id = {p["id"]: p for p in body_a["data"]}
    active_id = str(rbac_remediation_tenants["plan_a_active"].id)
    expired_id = str(rbac_remediation_tenants["plan_a_expired"].id)
    org_b_id = str(rbac_remediation_tenants["plan_b"].id)

    assert active_id in by_id
    assert by_id[active_id]["status"] == "PENDING_APPROVAL"
    assert by_id[active_id]["action_type"] == "restrict_sg_ingress"

    assert expired_id in by_id
    assert by_id[expired_id]["status"] == "EXPIRED"

    assert org_b_id not in by_id

    # Org B only sees Org B's plan
    res_b = client.get(
        "/api/v1/remediation/plans",
        headers={"Authorization": f"Bearer {rbac_remediation_tenants['token_admin_b']}"},
    )
    assert res_b.status_code == 200
    ids_b = {p["id"] for p in res_b.json()["data"]}
    assert org_b_id in ids_b
    assert active_id not in ids_b


def test_remediation_rbac_and_missing_records(rbac_remediation_tenants):
    client = TestClient(app)
    plan_id = str(rbac_remediation_tenants["plan_a_active"].id)

    # Unauthenticated -> 401
    assert client.get("/api/v1/remediation/plans").status_code == 401

    # Unprivileged role -> 403
    assert (
        client.get(
            "/api/v1/remediation/plans",
            headers={"Authorization": f"Bearer {rbac_remediation_tenants['token_guest_a']}"},
        ).status_code
        == 403
    )

    # Viewer can read plans (view_findings), but cannot create, approve, reject, execute, or rollback
    viewer_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_viewer_a']}"}
    assert client.get("/api/v1/remediation/plans", headers=viewer_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/remediation/plans",
            json={
                "finding_id": str(uuid.uuid4()),
                "resource_id": "sg:sg-1",
                "action_type": "restrict_sg_ingress",
                "parameters": {},
            },
            headers=viewer_headers,
        ).status_code
        == 403
    )
    for action in ("approve", "reject", "execute", "rollback"):
        assert (
            client.post(f"/api/v1/remediation/plans/{plan_id}/{action}", headers=viewer_headers).status_code
            == 403
        )

    # Missing plan ID -> 404 for admin
    missing_id = str(uuid.uuid4())
    admin_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_admin_a']}"}
    assert (
        client.post(f"/api/v1/remediation/plans/{missing_id}/approve", headers=admin_headers).status_code
        == 404
    )

    # Invalid finding UUID on POST /plans -> 400
    assert (
        client.post(
            "/api/v1/remediation/plans",
            json={
                "finding_id": "not-a-uuid",
                "resource_id": "sg:sg-1",
                "action_type": "close_public_s3_bucket",
                "parameters": {"bucket_name": "test-bucket"},
            },
            headers=admin_headers,
        ).status_code
        == 400
    )


def test_least_privilege_rbac_for_ai_chat_automation_and_reads(rbac_remediation_tenants):
    client = TestClient(app)
    viewer_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_viewer_a']}"}
    analyst_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_analyst_a']}"}
    guest_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_guest_a']}"}
    admin_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_admin_a']}"}

    # Viewer cannot use AI chat or automation endpoints
    assert (
        client.post("/api/v1/ai/chat", json={"message": "hello"}, headers=viewer_headers).status_code
        == 403
    )
    assert client.get("/api/v1/automation/rules", headers=viewer_headers).status_code == 403

    # Analyst can use AI chat (not 403), but cannot access manage_automation endpoints
    chat_res = client.post("/api/v1/ai/chat", json={"message": "hello"}, headers=analyst_headers)
    assert chat_res.status_code != 403
    assert client.get("/api/v1/automation/rules", headers=analyst_headers).status_code == 403

    # Admin passes RBAC on automation rules (endpoint itself uses LegacyBaseModel Runbook)
    no_raise_client = TestClient(app, raise_server_exceptions=False)
    admin_auto_res = no_raise_client.get("/api/v1/automation/rules", headers=admin_headers)
    assert admin_auto_res.status_code not in (401, 403)

    # Viewer keeps legitimate read access; guest is denied (403)
    read_endpoints = [
        "/api/v1/findings",
        "/api/v1/assets",
        "/api/v1/cloud-accounts",
        "/api/v1/compliance/summary",
        "/api/v1/topology/",
        "/api/v1/correlations",
        "/api/v1/risk/intelligence",
        "/api/v1/memory",
        "/api/v1/billing/usage",
    ]
    for ep in read_endpoints:
        assert client.get(ep, headers=viewer_headers).status_code == 200, f"Viewer failed on {ep}"
        assert client.get(ep, headers=guest_headers).status_code == 403, f"Guest not blocked on {ep}"


def test_phase1_1_remaining_rbac_endpoints(rbac_remediation_tenants):
    client = TestClient(app, raise_server_exceptions=False)
    viewer_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_viewer_a']}"}
    analyst_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_analyst_a']}"}
    guest_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_guest_a']}"}

    view_endpoints = [
        f"/api/v1/remediation/attack-paths/{uuid.uuid4()}/remediations",
        f"/api/v1/assets/{uuid.uuid4()}",
        "/api/v1/findings/assets",
        f"/api/v1/findings/assets/{uuid.uuid4()}/context",
        f"/api/v1/findings/{uuid.uuid4()}/history",
        "/api/v1/compliance/controls/CIS-5.2",
    ]
    for ep in view_endpoints:
        assert client.get(ep).status_code == 401, f"Unauthenticated should be 401 on {ep}"
        assert client.get(ep, headers=guest_headers).status_code == 403, f"Guest should be 403 on {ep}"
        viewer_res = client.get(ep, headers=viewer_headers)
        assert viewer_res.status_code not in (401, 403), f"Viewer should pass RBAC on {ep}, got {viewer_res.status_code}"

    # Compliance AI explanation requires use_ai_assistant (blocks viewer & guest, allows analyst)
    explain_ep = "/api/v1/compliance/controls/CIS-5.2/explain"
    assert client.post(explain_ep).status_code == 401
    assert client.post(explain_ep, headers=guest_headers).status_code == 403
    assert client.post(explain_ep, headers=viewer_headers).status_code == 403
    analyst_res = client.post(explain_ep, headers=analyst_headers)
    assert analyst_res.status_code not in (401, 403)


def test_findings_static_assets_route_not_shadowed_by_finding_id(rbac_remediation_tenants, monkeypatch):
    from starlette.routing import Match
    from app.api.v1 import findings as findings_router
    from app.models.finding import Finding

    # 1. Verify findings router matches GET /assets -> get_all_assets before GET /{finding_id}
    matched_endpoints = []
    scope = {"type": "http", "method": "GET", "path": "/assets"}
    for route in findings_router.router.routes:
        match, _ = route.matches(scope)
        if match == Match.FULL:
            matched_endpoints.append(getattr(route, "endpoint", None))

    assert matched_endpoints, "Expected /assets to match a route in findings_router.router"
    assert matched_endpoints[0] is findings_router.get_all_assets
    assert matched_endpoints[0] is not findings_router.get_finding_detail

    # 2. Verify GET /api/v1/findings/{finding_id} still works for valid finding IDs
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)
    org_a = rbac_remediation_tenants["org_a"]
    finding = Finding(
        organization_id=org_a.id,
        rule_id="AWS-S3-001",
        rule_name="Public S3",
        resource_id="s3:route-test-bucket",
        resource_name="route-test-bucket",
        resource_type="s3_bucket",
        cloud_provider="AWS",
        title="Public S3 Bucket",
        description="Public access enabled",
        severity="high",
        status="open",
        source="cspm",
        fingerprint=f"{org_a.id}:route-order:{uuid.uuid4().hex[:6]}",
    )
    db.add(finding)
    db.commit()
    set_system_rls_bypass(db, False)

    client = TestClient(app)
    viewer_headers = {"Authorization": f"Bearer {rbac_remediation_tenants['token_viewer_a']}"}
    try:
        res = client.get(f"/api/v1/findings/{finding.id}", headers=viewer_headers)
        assert res.status_code == 200, res.text
        assert res.json()["finding_id"] == str(finding.id)
    finally:
        db.delete(finding)
        db.commit()
        db.close()
