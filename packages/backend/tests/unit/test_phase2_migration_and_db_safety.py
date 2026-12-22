from pathlib import Path
import re
import uuid
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import SecurityService
from app.database.base import Base
from app.database.session import (
    _normalize_org_uuid_str,
    current_rls_bypass,
    current_tenant_org_id,
    get_db,
    set_session_tenant,
    set_system_rls_bypass,
    system_rls_bypass,
    validate_isolated_test_database_url,
)
from app.main import app as fastapi_app
from app.models import Base as AllModelsBase
import app.models.automation  # noqa: F401
import app.models.remediation  # noqa: F401
import app.models.runbook  # noqa: F401
import app.models.security_event  # noqa: F401
import app.models.vulnerability  # noqa: F401
from app.models.cloud import ScanJob
from app.models.history import SecurityRiskSnapshot
from app.models.organization import Organization
from app.models.organization_member import OrganizationMember
from app.models.role import Role
from app.models.user import User
from app.models.vulnerability import Vulnerability


def test_validate_isolated_test_database_url_blocks_supabase_and_prod():
    assert validate_isolated_test_database_url("sqlite:///:memory:") == "sqlite:///:memory:"
    assert (
        validate_isolated_test_database_url("postgresql://postgres:postgres@localhost:5432/aegivion_test")
        == "postgresql://postgres:postgres@localhost:5432/aegivion_test"
    )
    assert (
        validate_isolated_test_database_url("postgresql://test:test@127.0.0.1:54399/aegivion_isolated")
        == "postgresql://test:test@127.0.0.1:54399/aegivion_isolated"
    )

    with pytest.raises(RuntimeError, match="non-isolated/remote host"):
        validate_isolated_test_database_url("postgresql://user:pass@aws-1-us-east-1.pooler.supabase.com:5432/postgres")

    with pytest.raises(RuntimeError, match="non-isolated/remote host"):
        validate_isolated_test_database_url("postgresql://user:pass@dpg-example.oregon-postgres.render.com/db")

    with pytest.raises(RuntimeError, match="non-isolated/remote host"):
        validate_isolated_test_database_url("postgresql://user:pass@mydb.abc.us-east-1.rds.amazonaws.com:5432/db")


def test_alembic_revision_chain_is_linear_through_b0017():
    versions_dir = Path(__file__).resolve().parents[2] / "alembic" / "versions"
    files = sorted(versions_dir.glob("*.py"))
    assert len(files) == 21

    revs = {}
    downs = {}
    for p in files:
        txt = p.read_text(encoding="utf-8")
        rev_m = re.search(r'^revision(?:\s*:\s*[^=]+)?\s*=\s*["\']([^"\']+)["\']', txt, re.M)
        down_m = re.search(r'^down_revision(?:\s*:\s*[^=]+)?\s*=\s*(?:["\']([^"\']+)["\']|None)', txt, re.M)
        assert rev_m and down_m, f"Missing revision headers in {p.name}"
        rev = rev_m.group(1)
        down = down_m.group(1)
        assert rev not in revs, f"Duplicate revision {rev}"
        revs[rev] = p.name
        downs[rev] = down

    roots = [r for r, d in downs.items() if d is None]
    assert roots == ["810b4615d5cd"]

    heads = set(revs.keys()) - {d for d in downs.values() if d is not None}
    assert heads == {"b0017_grant_bypass_privileges"}

    cur = "b0017_grant_bypass_privileges"
    seen = []
    while cur is not None:
        seen.append(cur)
        cur = downs[cur]
    assert len(seen) == len(files)


def test_b0014_covers_all_40_models_fail_closed_and_b0013_no_cascade():
    versions_dir = Path(__file__).resolve().parents[2] / "alembic" / "versions"
    b0013_src = (versions_dir / "b0013_automation_history_and_missing_tables.py").read_text(encoding="utf-8")
    b0014_src = (versions_dir / "b0014_fail_closed_rls_and_hardening.py").read_text(encoding="utf-8")

    b0013_downgrade = b0013_src.split("def downgrade()", 1)[1]
    assert "CASCADE" not in b0013_downgrade

    upgrade_section = b0014_src.split("def downgrade()", 1)[0]
    upgrade_no_comments = "\n".join(
        line for line in upgrade_section.splitlines() if not line.lstrip().startswith("#")
    )
    assert "NULLIF(current_setting('app.current_org_id', true), '') IS NULL" not in upgrade_no_comments
    assert "app.rls_bypass" not in upgrade_no_comments
    assert "current_setting('app.current_org_id', true) = 'bypass'" not in upgrade_no_comments
    assert "CREATE ROLE aegivion_rls_bypass NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS" in upgrade_section
    assert "pg_has_role(current_user, 'aegivion_rls_bypass', 'USAGE')" in upgrade_section
    assert "aegivion_current_org_id()" in upgrade_section
    assert "aegivion_is_rls_bypass()" in upgrade_section

    # Every single SQLAlchemy table (all 40) is covered in b0014 RLS table lists
    import importlib.util
    spec = importlib.util.spec_from_file_location("b0014_mod", versions_dir / "b0014_fail_closed_rls_and_hardening.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    covered = set(mod.PREVIOUSLY_RLS_TABLES) | set(mod.ALL_NEW_RLS_TABLES)
    assert set(AllModelsBase.metadata.tables.keys()) == covered
    assert "org_id = aegivion_current_org_id()" in upgrade_section
    assert "AUDIT_IMMUTABLE_TABLES" in upgrade_section
    assert "tenant_isolation_{table}_update" in upgrade_section


def test_fail_closed_tenant_context_and_connection_pool_isolation():
    mock_db = MagicMock()
    mock_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()

    # 1. Invalid / missing org context normalizes safely and disables bypass
    assert _normalize_org_uuid_str("not-a-uuid") == ""
    assert _normalize_org_uuid_str(None) == ""
    org_uuid = str(uuid.uuid4())
    assert _normalize_org_uuid_str(org_uuid) == org_uuid

    set_session_tenant(mock_db, None)
    assert current_tenant_org_id.get() is None
    assert current_rls_bypass.get() is False

    set_session_tenant(mock_db, "invalid-org-id")
    assert current_tenant_org_id.get() is None
    assert current_rls_bypass.get() is False
    sql_calls = [str(c.args[0]) for c in mock_db.execute.call_args_list]
    assert "RESET ROLE" in sql_calls[-2]
    assert mock_db.execute.call_args.args[1] == {"org_id": "", "is_local": True}
    assert all("app.rls_bypass" not in s and "'bypass'" not in s for s in sql_calls)

    # 2. Scoped role-based bypass runs SET LOCAL ROLE aegivion_rls_bypass and restores tenant context
    set_session_tenant(mock_db, org_uuid)
    assert current_tenant_org_id.get() == org_uuid
    assert current_rls_bypass.get() is False
    mock_db.reset_mock()

    with system_rls_bypass(mock_db):
        assert current_rls_bypass.get() is True
        assert current_tenant_org_id.get() is None
        sql_calls = [str(c.args[0]) for c in mock_db.execute.call_args_list]
        assert any("SET LOCAL ROLE aegivion_rls_bypass" in s for s in sql_calls)
        assert all("app.rls_bypass" not in s for s in sql_calls)

    assert current_rls_bypass.get() is False
    assert current_tenant_org_id.get() == org_uuid
    restored_sql = [str(c.args[0]) for c in mock_db.execute.call_args_list]
    assert "RESET ROLE" in restored_sql[-2]
    assert mock_db.execute.call_args.args[1] == {"org_id": org_uuid, "is_local": True}

    # 2b. Ordinary PG role rejected on SET LOCAL ROLE aegivion_rls_bypass -> fails closed (raises, never falls back)
    denied_db = MagicMock()
    denied_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()
    denied_db.execute.side_effect = ProgrammingError("SET LOCAL ROLE", {}, Exception("permission denied to set role"))
    with pytest.raises(ProgrammingError):
        set_system_rls_bypass(denied_db, True)
    set_session_tenant(mock_db, None)

    # 2c. Disabling system bypass keeps active tenant UUID rather than clearing it
    mock_db.reset_mock()
    current_tenant_org_id.set(org_uuid)
    set_system_rls_bypass(mock_db, False)
    assert mock_db.execute.call_args.args[1] == {"org_id": org_uuid, "is_local": True}
    set_session_tenant(mock_db, None)

    # 3. Middleware resets tenant context across pooled requests & denies superadmin bypass to regular roles
    sec = SecurityService()
    admin_token = sec.create_access_token(user_id=str(uuid.uuid4()), org_id=org_uuid, role="organization_admin")
    super_token = sec.create_access_token(user_id=str(uuid.uuid4()), org_id=org_uuid, role="superadmin")

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(
        bind=engine,
        tables=[Organization.__table__, Role.__table__, User.__table__, OrganizationMember.__table__],
    )
    TestSession = sessionmaker(bind=engine)
    db = TestSession()
    fastapi_app.dependency_overrides[get_db] = lambda: (yield db)
    try:
        with patch("app.services.security_audit_service.log_security_event", return_value=None):
            client = TestClient(fastapi_app)
            # Missing/unauthenticated request -> fail closed (401/403) and contextvars clean afterwards
            res = client.get("/api/v1/assets")
            assert res.status_code in (401, 403)
            assert current_tenant_org_id.get() is None
            assert current_rls_bypass.get() is False

            # Ordinary admin token never activates bypass even on auth error
            res2 = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {admin_token}"})
            assert res2.status_code == 403  # no membership row in empty DB -> tenant isolation denies
            assert current_tenant_org_id.get() is None
            assert current_rls_bypass.get() is False

            # Superadmin middleware context also resets cleanly after request completion
            client.get("/api/v1/admin/orgs", headers={"Authorization": f"Bearer {super_token}"})
            assert current_tenant_org_id.get() is None
            assert current_rls_bypass.get() is False
    finally:
        fastapi_app.dependency_overrides.clear()
        db.close()

    # 4. get_db() generator scrubs ContextVars and session-level GUCs before returning pooled connection
    pool_db = MagicMock()
    pool_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()
    with patch("app.database.session.SessionLocal", return_value=pool_db):
        current_tenant_org_id.set(org_uuid)
        current_rls_bypass.set(False)
        gen = get_db()
        next(gen)
        try:
            next(gen)
        except StopIteration:
            pass
        assert current_tenant_org_id.get() is None
        assert current_rls_bypass.get() is False
        # Cleanup resets PostgreSQL role and scrubs transaction-local app.current_org_id (is_local=true)
        cleanup_sql = [str(c.args[0]) for c in pool_db.execute.call_args_list]
        assert cleanup_sql[-2] == "RESET ROLE"
        assert cleanup_sql[-1] == "SELECT set_config('app.current_org_id', '', true)"


def test_model_consistency_alignments_security_risk_vulnerability_scan_job():
    assert str(SecurityRiskSnapshot.__table__.columns["overall_risk"].type).upper() == "FLOAT"
    assert str(SecurityRiskSnapshot.__table__.columns["compliance_pass_rate"].type).upper() == "FLOAT"
    assert "data_source" in SecurityRiskSnapshot.__table__.columns
    assert Vulnerability.__table__.columns["organization_id"].nullable is False
    assert ScanJob.__table__.columns["status"].nullable is False
