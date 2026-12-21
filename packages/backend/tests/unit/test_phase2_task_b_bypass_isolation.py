import asyncio
import datetime
import uuid
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import InternalError, ProgrammingError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import SecurityService
from app.database.base import Base
from app.database.session import (
    _cleanup_session_pool_state,
    current_rls_bypass,
    current_tenant_org_id,
    get_db,
    set_session_tenant,
    set_system_rls_bypass,
    system_rls_bypass,
)
from app.main import app as fastapi_app
from app.models.auth_session import AuthSession
from app.models.invitation import Invitation
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.role import Role
from app.models.user import User, UserStatus


def _make_pg_mock_db():
    mock_db = MagicMock()
    mock_db.info = {}
    mock_db.get_bind.return_value = type(
        "Bind",
        (),
        {"dialect": type("D", (), {"name": "postgresql"})()},
    )()
    return mock_db


def _build_sqlite_test_session(tables):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine, tables=tables)
    return sessionmaker(bind=engine)()


def test_nested_system_rls_bypass_restoration_and_prev_tenant_preservation():
    org_a = str(uuid.uuid4())
    mock_db = _make_pg_mock_db()

    try:
        set_session_tenant(mock_db, org_a)
        assert current_tenant_org_id.get() == org_a
        assert current_rls_bypass.get() is False

        with system_rls_bypass(mock_db):
            assert current_rls_bypass.get() is True
            assert current_tenant_org_id.get() is None
            assert mock_db.info["rls_bypass"] is True

            # Nested bypass preserves outer bypass on inner exit
            with system_rls_bypass(mock_db):
                assert current_rls_bypass.get() is True
                assert current_tenant_org_id.get() is None

            assert current_rls_bypass.get() is True
            assert current_tenant_org_id.get() is None
            assert mock_db.info["rls_bypass"] is True

        # Outer exit restores original Tenant A UUID and RESET ROLE
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() == org_a
        assert mock_db.info["rls_bypass"] is False
        sql_statements = [str(c.args[0]) for c in mock_db.execute.call_args_list]
        assert "RESET ROLE" in sql_statements[-2]
        assert mock_db.execute.call_args.args[1] == {"org_id": org_a, "is_local": True}

        # Direct set_system_rls_bypass(db, True) -> (db, False) preserves prior tenant UUID
        mock_db.reset_mock()
        set_system_rls_bypass(mock_db, True)
        assert current_rls_bypass.get() is True
        assert current_tenant_org_id.get() is None
        set_system_rls_bypass(mock_db, False)
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() == org_a
    finally:
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_system_rls_bypass_exception_aborted_tx_and_failed_role_activation():
    org_a = str(uuid.uuid4())
    mock_db = _make_pg_mock_db()

    try:
        set_session_tenant(mock_db, org_a)
        mock_db.reset_mock()

        # Simulate PostgreSQL aborted transaction on first restore attempt after inner failure:
        # 1st call: SET LOCAL ROLE on entry (ok)
        # 2nd call: set_config('', true) on entry (ok)
        # 3rd call: RESET ROLE in finally before rollback -> raises InternalError (aborted tx)
        # 4th & 5th calls: RESET ROLE + set_config after db.rollback() (ok)
        mock_db.execute.side_effect = [
            None,
            None,
            InternalError("RESET ROLE", {}, Exception("current transaction is aborted")),
            None,
            None,
        ]

        with pytest.raises(RuntimeError, match="boom"):
            with system_rls_bypass(mock_db):
                raise RuntimeError("boom")

        # Caller's RuntimeError is NOT masked, rollback recovered PG state, and ContextVars restored
        assert mock_db.rollback.called
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() == org_a
        assert mock_db.info["rls_bypass"] is False

        # Failed SET LOCAL ROLE activation leaves ContextVars/db.info clean and never sets GUC bypass
        denied_db = _make_pg_mock_db()
        set_session_tenant(denied_db, org_a)
        denied_db.execute.side_effect = ProgrammingError(
            "SET LOCAL ROLE aegivion_rls_bypass", {}, Exception("permission denied for role")
        )
        with pytest.raises(ProgrammingError):
            with system_rls_bypass(denied_db):
                pytest.fail("Should not enter body when role activation fails")
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() == org_a
        assert denied_db.info.get("rls_bypass") is False
        executed_sql = [str(c.args[0]) for c in denied_db.execute.call_args_list]
        assert all("app.rls_bypass" not in s for s in executed_sql)

        with pytest.raises(ProgrammingError):
            set_system_rls_bypass(denied_db, True)
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() == org_a

        # Pool cleanup failure invalidates connection instead of returning dirty connection to pool
        broken_db = _make_pg_mock_db()
        broken_db.execute.side_effect = RuntimeError("connection lost")
        _cleanup_session_pool_state(broken_db)
        broken_db.invalidate.assert_called_once()
        broken_db.close.assert_called_once()
    finally:
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_sequential_tenant_pool_reuse_does_not_leak_context():
    org_a = str(uuid.uuid4())
    org_b = str(uuid.uuid4())
    pool_db_a = _make_pg_mock_db()
    pool_db_b = _make_pg_mock_db()

    try:
        with patch("app.database.session.SessionLocal", side_effect=[pool_db_a, pool_db_b]):
            current_tenant_org_id.set(org_a)
            current_rls_bypass.set(False)
            gen_a = get_db()
            next(gen_a)
            assert current_tenant_org_id.get() == org_a
            try:
                next(gen_a)
            except StopIteration:
                pass
            # After Tenant A ends, ContextVars and session GUC are scrubbed
            assert current_tenant_org_id.get() is None
            assert current_rls_bypass.get() is False
            a_sql = [str(c.args[0]) for c in pool_db_a.execute.call_args_list]
            assert a_sql[-2:] == ["RESET ROLE", "SELECT set_config('app.current_org_id', '', true)"]

            # Tenant B checkout without prior leakage receives Tenant B context cleanly
            current_tenant_org_id.set(org_b)
            gen_b = get_db()
            next(gen_b)
            assert current_tenant_org_id.get() == org_b
            assert current_rls_bypass.get() is False
            b_params = [c.args[1] for c in pool_db_b.execute.call_args_list if len(c.args) > 1]
            assert {"org_id": org_b, "is_local": True} in b_params
            assert {"org_id": org_a, "is_local": True} not in b_params
            try:
                next(gen_b)
            except StopIteration:
                pass
            assert current_tenant_org_id.get() is None
    finally:
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_auth_endpoints_do_not_call_unscoped_set_system_rls_bypass():
    api_dir = Path(__file__).resolve().parents[2] / "app" / "api" / "v1"
    for filename in ("auth.py", "google_auth.py", "invitations.py"):
        src = (api_dir / filename).read_text(encoding="utf-8")
        assert "set_system_rls_bypass(" not in src, f"{filename} still calls unscoped set_system_rls_bypass()"
        assert "system_rls_bypass(" in src


def test_google_login_verifies_external_token_outside_rls_bypass():
    db = _build_sqlite_test_session([Organization.__table__, Role.__table__, User.__table__, Invitation.__table__])
    org = Organization(id=uuid.uuid4(), name="OAuth Org", slug=f"oauth-{uuid.uuid4().hex[:6]}", subscription_plan="free")
    role = Role(id=uuid.uuid4(), name="viewer", description="Viewer", organization_id=org.id)
    user = User(
        id=uuid.uuid4(),
        email="oauth@example.com",
        first_name="OAuth",
        last_name="User",
        password_hash="GOOGLE_OAUTH_NO_PASSWORD",
        status=UserStatus.ACTIVE.value,
        organization_id=org.id,
        role_id=role.id,
        email_verified=True,
    )
    db.add_all([org, role, user])
    db.commit()

    observed_bypass_during_http = []

    async def fake_verify(token, is_access):
        observed_bypass_during_http.append(current_rls_bypass.get())
        return {
            "email": "oauth@example.com",
            "given_name": "OAuth",
            "family_name": "User",
            "sub": "google-sub-123",
        }

    @contextmanager
    def _yield_db():
        yield db

    fastapi_app.dependency_overrides[get_db] = lambda: (yield db)
    try:
        with patch("app.api.v1.google_auth._verify_google_token", side_effect=fake_verify):
            client = TestClient(fastapi_app)
            res = client.post("/api/v1/auth/google", json={"id_token": "dummy-google-token"})
            assert res.status_code == 200
            assert observed_bypass_during_http == [False]
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None
    finally:
        fastapi_app.dependency_overrides.clear()
        db.close()
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_auth_login_refresh_logout_invitations_scope_and_restore_context():
    db = _build_sqlite_test_session(
        [Organization.__table__, Role.__table__, User.__table__, OrganizationMember.__table__, AuthSession.__table__, Invitation.__table__]
    )
    sec = SecurityService()
    org = Organization(id=uuid.uuid4(), name="Tenant Org", slug=f"tenant-{uuid.uuid4().hex[:6]}", subscription_plan="free")
    role = Role(id=uuid.uuid4(), name="organization_admin", description="Admin", organization_id=org.id)
    user = User(
        id=uuid.uuid4(),
        email="alice@example.com",
        first_name="Alice",
        last_name="Admin",
        password_hash=sec.hash_password("StrongPass123!"),
        status=UserStatus.ACTIVE.value,
        organization_id=org.id,
        role_id=role.id,
        email_verified=True,
    )
    inv = Invitation(
        id=uuid.uuid4(),
        email="invitee@example.com",
        role_id=role.id,
        org_id=org.id,
        token="valid-invite-token-123",
        status="PENDING",
        expires_at=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1),
    )
    db.add_all([org, role, user, inv])
    db.commit()

    fastapi_app.dependency_overrides[get_db] = lambda: (yield db)
    try:
        with patch("app.services.security_audit_service.log_security_event", return_value=None):
            client = TestClient(fastapi_app)

            # Password failure restores ContextVars
            bad_login = client.post("/api/v1/auth/login", json={"email": "alice@example.com", "password": "wrong"})
            assert bad_login.status_code == 401
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            # Valid login + refresh + logout all leave ContextVars clean
            ok_login = client.post("/api/v1/auth/login", json={"email": "alice@example.com", "password": "StrongPass123!"})
            assert ok_login.status_code == 200
            refresh_tok = ok_login.json()["refresh_token"]
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            refreshed = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_tok})
            assert refreshed.status_code == 200
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            # Logout with no token does not activate system bypass
            with patch("app.api.v1.auth.system_rls_bypass") as bypass_spy:
                empty_logout = client.post("/api/v1/auth/logout")
                assert empty_logout.status_code == 200
                bypass_spy.assert_not_called()

            # Signup transitions to new tenant context before security audit log and leaves ContextVars clean
            observed_audit_context = {}

            def spy_audit_log(**kwargs):
                observed_audit_context["bypass"] = current_rls_bypass.get()
                observed_audit_context["org_id"] = current_tenant_org_id.get()
                observed_audit_context["arg_org_id"] = kwargs.get("organization_id")
                return None

            with patch("app.services.security_audit_service.log_security_event", side_effect=spy_audit_log):
                signup_res = client.post(
                    "/api/v1/auth/signup",
                    json={
                        "full_name": "Bob Builder",
                        "organization_name": "Builder Org",
                        "email": "bob@example.com",
                        "password": "StrongPass123!",
                    },
                )
            assert signup_res.status_code == 200
            new_org_id = signup_res.json()["user"]["organization_id"]
            assert observed_audit_context == {
                "bypass": False,
                "org_id": new_org_id,
                "arg_org_id": new_org_id,
            }
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            # MFA login verifies TOTP outside bypass and restores ContextVars on 401 and 200
            import pyotp
            mfa_secret = pyotp.random_base32()
            user.mfa_enabled = True
            user.mfa_secret = mfa_secret
            db.add(user)
            db.commit()

            mfa_challenge = client.post(
                "/api/v1/auth/login", json={"email": "alice@example.com", "password": "StrongPass123!"}
            )
            assert mfa_challenge.status_code == 200
            assert mfa_challenge.json()["mfa_required"] is True
            pending_tok = mfa_challenge.json()["mfa_pending_token"]

            bad_mfa = client.post("/api/v1/auth/mfa/login", json={"mfa_pending_token": pending_tok, "code": "000000"})
            assert bad_mfa.status_code == 401
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            ok_mfa = client.post(
                "/api/v1/auth/mfa/login",
                json={"mfa_pending_token": pending_tok, "code": pyotp.TOTP(mfa_secret).now()},
            )
            assert ok_mfa.status_code == 200
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            # Invitation 404 + 200 restore ContextVars
            bad_inv = client.get("/api/v1/invitations/does-not-exist")
            assert bad_inv.status_code == 404
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None

            ok_inv = client.get("/api/v1/invitations/valid-invite-token-123")
            assert ok_inv.status_code == 200
            assert ok_inv.json()["data"]["email"] == "invitee@example.com"
            assert current_rls_bypass.get() is False
            assert current_tenant_org_id.get() is None
    finally:
        fastapi_app.dependency_overrides.clear()
        db.close()
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_automation_worker_prefers_privileged_db_and_cleans_context_on_failure():
    from app.workers import automation_worker

    mock_db = _make_pg_mock_db()
    mock_db.query.side_effect = RuntimeError("worker db boom")
    mock_factory = MagicMock(return_value=mock_db)

    async def _run_failing_tick():
        current_tenant_org_id.set(str(uuid.uuid4()))
        current_rls_bypass.set(True)
        with patch.object(automation_worker, "PrivilegedSessionLocal", mock_factory), patch.object(
            automation_worker.ws_manager, "broadcast", new=AsyncMock()
        ) as broadcast_mock:
            await automation_worker.run_worker_tick(datetime.datetime.now(datetime.timezone.utc))
            broadcast_mock.assert_not_called()
        assert current_rls_bypass.get() is False
        assert current_tenant_org_id.get() is None

    try:
        asyncio.run(_run_failing_tick())
        mock_factory.assert_called_once()
        assert mock_db.rollback.called
        mock_db.close.assert_called_once()
    finally:
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_scan_orchestrator_task_does_not_inherit_superadmin_bypass():
    from app.cloud.aws.scan.orchestrator import ScanOrchestrator

    target_org_id = str(uuid.uuid4())
    mock_db = _make_pg_mock_db()
    mock_db.query.return_value.filter_by.return_value.first.return_value = None
    observed_in_task = {}

    async def fake_collectors(collectors):
        observed_in_task["bypass"] = current_rls_bypass.get()
        observed_in_task["org_id"] = current_tenant_org_id.get()
        return {}

    async def _run():
        # Caller has superadmin bypass active when spawning scan
        current_tenant_org_id.set(None)
        current_rls_bypass.set(True)
        with patch("app.cloud.aws.scan.orchestrator.SessionLocal", return_value=mock_db):
            orch = ScanOrchestrator(cloud_account_id=str(uuid.uuid4()), organization_id=target_org_id)
        with patch.object(orch, "_get_aws_session", new=AsyncMock(return_value=MagicMock())), patch.object(
            orch, "_initialize_collectors", return_value={}
        ), patch.object(orch, "_run_collectors", side_effect=fake_collectors), patch.object(
            orch, "_persist_assets", new=AsyncMock()
        ), patch.object(
            orch, "_build_relationships", new=AsyncMock()
        ), patch.object(
            orch, "_trigger_rule_engine", new=AsyncMock(return_value=0)
        ), patch.object(
            orch, "_correlate_incidents", new=AsyncMock(return_value=0)
        ), patch.object(
            orch, "_sync_compliance", new=AsyncMock(return_value=0)
        ):
            await orch.start_scan()
            # Caller superadmin bypass remains unaffected synchronously after start_scan() returns
            assert current_rls_bypass.get() is True
            # Let background asyncio.create_task(_run_scan()) finish
            await asyncio.sleep(0.05)

    try:
        asyncio.run(_run())
        assert observed_in_task == {"bypass": False, "org_id": target_org_id}
        mock_db.close.assert_called()
    finally:
        current_tenant_org_id.set(None)
        current_rls_bypass.set(False)


def test_ws_manager_broadcast_automation_update_and_disconnects_stale():
    import json
    from app.core.websocket import ConnectionManager

    manager = ConnectionManager()
    healthy_ws = MagicMock()
    healthy_ws.send_text = AsyncMock()
    stale_ws = MagicMock()
    stale_ws.send_text = AsyncMock(side_effect=RuntimeError("socket closed"))
    manager.active_connections = {
        "user-1": {healthy_ws},
        "user-2": {stale_ws},
    }

    asyncio.run(manager.broadcast("automation_update"))
    healthy_ws.send_text.assert_awaited_once()
    sent_payload = json.loads(healthy_ws.send_text.call_args.args[0])
    assert sent_payload == {"type": "automation_update"}
    assert "user-2" not in manager.active_connections
    assert "user-1" in manager.active_connections

    healthy_ws.send_text.reset_mock()
    asyncio.run(manager.broadcast_finding({"id": "f-1"}))
    finding_payload = json.loads(healthy_ws.send_text.call_args.args[0])
    assert finding_payload == {"type": "new_finding", "data": {"id": "f-1"}}
