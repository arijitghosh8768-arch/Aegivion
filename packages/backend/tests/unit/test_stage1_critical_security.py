import uuid
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.config import Settings
from app.core.security import SecurityService
from app.database import get_db
from app.main import app
from app.models.cloud import AssetRelationship
from app.models.finding import Finding
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.role import Role
from app.models.user import User


@pytest.fixture
def stage1_tenants():
    from app.database.session import PrivilegedSessionLocal, set_system_rls_bypass
    if PrivilegedSessionLocal is None:
        db = next(get_db())
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            pytest.skip("PRIVILEGED_DATABASE_URL not configured for PostgreSQL privileged fixture setup")
    else:
        db = PrivilegedSessionLocal()
    db.expire_on_commit = False
    set_system_rls_bypass(db, True)

    org_a = Organization(name="Stage1 Org A", slug=f"s1-a-{uuid.uuid4().hex[:6]}", subscription_plan="pro")
    org_b = Organization(name="Stage1 Org B", slug=f"s1-b-{uuid.uuid4().hex[:6]}", subscription_plan="pro")
    db.add_all([org_a, org_b])
    db.flush()

    role_admin = db.query(Role).filter(Role.name == "organization_admin").first()
    if not role_admin:
        role_admin = Role(name="organization_admin", organization_id=org_a.id)
        db.add(role_admin)
        db.flush()

    user_a = User(
        email=f"s1_a_{uuid.uuid4().hex[:6]}@example.com",
        first_name="A",
        last_name="Admin",
        password_hash="pw",
        status="active",
        organization_id=org_a.id,
        role_id=role_admin.id,
    )
    user_b = User(
        email=f"s1_b_{uuid.uuid4().hex[:6]}@example.com",
        first_name="B",
        last_name="Admin",
        password_hash="pw",
        status="active",
        organization_id=org_b.id,
        role_id=role_admin.id,
    )
    db.add_all([user_a, user_b])
    db.flush()

    db.add_all([
        OrganizationMember(user_id=user_a.id, organization_id=org_a.id, role="ORG_ADMIN"),
        OrganizationMember(user_id=user_b.id, organization_id=org_b.id, role="ORG_ADMIN"),
    ])

    finding_b = Finding(
        organization_id=org_b.id,
        rule_id="AWS-S3-001",
        rule_name="Public S3",
        resource_id="s3:org-b-secret-bucket",
        resource_name="org-b-secret-bucket",
        resource_type="s3_bucket",
        cloud_provider="AWS",
        title="Org B Finding",
        description="Belongs to Org B",
        severity="critical",
        status="open",
        source="cspm",
        fingerprint=f"{org_b.id}:s1:{uuid.uuid4().hex[:6]}",
    )
    rel_b = AssetRelationship(
        id=uuid.uuid4(),
        organization_id=org_b.id,
        source_asset_id="aws:ec2:org-b",
        target_asset_id="aws:sg:org-b",
        relationship_type="PROTECTED_BY",
        confidence="CONFIRMED",
    )
    db.add_all([finding_b, rel_b])
    db.commit()

    sec = SecurityService()
    tokens = {
        "org_a": org_a,
        "org_b": org_b,
        "finding_b": finding_b,
        "rel_b": rel_b,
        "token_a": sec.create_access_token(user_id=str(user_a.id), org_id=str(org_a.id), role="organization_admin"),
        "token_guest_a": sec.create_access_token(user_id=str(user_a.id), org_id=str(org_a.id), role="guest"),
        "token_super": sec.create_access_token(user_id=str(user_a.id), org_id=str(org_a.id), role="superadmin"),
    }
    set_system_rls_bypass(db, False)
    yield tokens

    try:
        db.delete(org_a)
        db.delete(org_b)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def test_explain_and_history_block_cross_tenant_findings(stage1_tenants):
    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {stage1_tenants['token_a']}"}
    finding_b_id = str(stage1_tenants["finding_b"].id)

    assert client.post(f"/api/v1/ai/explain/{finding_b_id}", json={"finding_id": finding_b_id}, headers=headers_a).status_code == 404
    assert client.post(f"/api/v1/ai/remediate/{finding_b_id}", headers=headers_a).status_code == 404
    assert (
        client.post(
            f"/api/v1/history/findings/{finding_b_id}/suppress?reason=test",
            headers=headers_a,
        ).status_code
        == 404
    )


def test_relationships_and_graph_tenant_isolation_and_rbac(stage1_tenants):
    client = TestClient(app)
    headers_a = {"Authorization": f"Bearer {stage1_tenants['token_a']}"}
    guest_headers = {"Authorization": f"Bearer {stage1_tenants['token_guest_a']}"}

    assert client.get("/api/v1/relationships/", headers=guest_headers).status_code == 403
    assert client.get("/api/v1/attack-graph/", headers=guest_headers).status_code == 403

    rel_res = client.get("/api/v1/relationships/", headers=headers_a)
    assert rel_res.status_code == 200
    sources = {r.get("source_asset_id") for r in rel_res.json().get("relationships", [])}
    assert "aws:ec2:org-b" not in sources


def test_prod_secret_validation_and_refresh_token_utc():
    with pytest.raises(ValueError, match="PRODUCTION CONFIGURATION FATAL ERROR"):
        Settings(ENVIRONMENT="prod", DATABASE_URL="postgresql://localhost:5432/db", SECRET_KEY="short")

    before = int(datetime.now(timezone.utc).timestamp()) - 2
    token = SecurityService().create_refresh_token("user-1", "dev-1")
    payload = SecurityService().verify_token(token, token_type="refresh")
    assert payload["iat"] >= before


def test_websocket_requires_jwt_and_cors_exposes_content_disposition(stage1_tenants):
    client = TestClient(app)

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/dashboard"):
            pass

    with client.websocket_connect(f"/ws/dashboard?token={stage1_tenants['token_a']}") as ws:
        ws.send_text("ping")

    res = client.get(
        "/api/v1/reports/export?format=csv",
        headers={
            "Origin": "https://aegivion.vercel.app",
            "Authorization": f"Bearer {stage1_tenants['token_a']}",
        },
    )
    assert "content-disposition" in (res.headers.get("access-control-expose-headers") or "").lower()


def test_admin_weak_password_rejected_and_prod_500_redacted(stage1_tenants):
    client = TestClient(app)
    super_headers = {"Authorization": f"Bearer {stage1_tenants['token_super']}"}

    weak_res = client.post(
        "/api/v1/admin/users",
        json={
            "email": f"weak_{uuid.uuid4().hex[:6]}@example.com",
            "password": "weak",
            "org_id": str(stage1_tenants["org_a"].id),
        },
        headers=super_headers,
    )
    assert weak_res.status_code == 400

    import asyncio
    from starlette.requests import Request
    from app import main as main_mod

    with patch.object(main_mod, "is_production", True):
        req = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
        resp = asyncio.run(main_mod.global_exception_handler(req, RuntimeError("secret-sql-leak")))
        assert resp.status_code == 500
        assert b"secret-sql-leak" not in resp.body
