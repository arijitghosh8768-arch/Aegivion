import asyncio
import importlib.util
import sys
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.pool import StaticPool

from security.engine.config import PersistenceConfig, get_persistence_components
from security.engine.persistence.postgres.models import (
    Base as LegacyPersistenceBase,
    PersistentAgentStateModel,
    PersistentAttackStateModel,
    PersistentDetectionContextModel,
    PersistentEventModel,
    PersistentWorkerStateModel,
    RequeueRecordModel,
)
from security.engine.persistence.postgres.postgres_event_store import PostgresEventStore
from security.engine.persistence.postgres.postgres_repositories import (
    PostgresAgentStateRepository,
    PostgresAttackStateRepository,
    PostgresDetectionContextRepository,
)
from security.engine.persistence.postgres.rls import apply_async_rls_context, normalize_org_uuid_str
from security.models.persistent_state import EventState, PersistentEvent


def _load_b0015_module():
    path = (
        Path(__file__).resolve().parents[2]
        / "alembic"
        / "versions"
        / "b0015_legacy_persistence_rls.py"
    )
    spec = importlib.util.spec_from_file_location("b0015_legacy_persistence_rls", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_fake_pg_async_session():
    session = MagicMock()
    session.get_bind.return_value = type(
        "Bind",
        (),
        {"dialect": type("Dialect", (), {"name": "postgresql"})()},
    )()
    session.execute = AsyncMock()
    session.add = MagicMock()

    @asynccontextmanager
    async def _begin():
        yield

    session.begin = _begin
    return session


def _make_fake_async_session_maker(session):
    @asynccontextmanager
    async def _maker():
        yield session

    return _maker


def test_b0015_migration_policies_fail_closed_and_non_destructive_downgrade():
    b0015 = _load_b0015_module()
    assert b0015.revision == "b0015_legacy_persistence_rls"
    assert b0015.down_revision == "b0014_fail_closed_rls"

    executed_upgrade = []
    executed_downgrade = []

    fake_op = MagicMock()
    fake_op.execute.side_effect = lambda sql: executed_upgrade.append(str(sql))
    orig_op = b0015.op
    b0015.op = fake_op
    try:
        b0015.upgrade()
        up_sql = "\n".join(executed_upgrade)

        for table in (
            "persistent_events",
            "requeue_records",
            "agent_states",
            "detection_contexts",
            "attack_states",
            "worker_states",
        ):
            assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in up_sql
            assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY;" in up_sql

        # Never relies on user-settable GUC bypass or fail-open NULL tenant checks
        assert "app.rls_bypass" not in up_sql
        assert "'bypass'" not in up_sql
        assert "IS NULL OR" not in up_sql

        # Tenant tables use strict UUID-cast aegivion_current_org_id()::text + role bypass
        for table, col in (
            ("persistent_events", "org_id"),
            ("requeue_records", "org_id"),
            ("agent_states", "organization_id"),
            ("detection_contexts", "org_id"),
            ("attack_states", "org_id"),
        ):
            assert f"{col} = aegivion_current_org_id()::text" in up_sql
            for op_name in ("select", "insert", "update", "delete"):
                assert f"CREATE POLICY tenant_isolation_{table}_{op_name} ON {table}" in up_sql

        # requeue_records UPDATE is strictly bypass-only (audit immutability)
        normalized_up_sql = " ".join(up_sql.split())
        assert (
            "CREATE POLICY tenant_isolation_requeue_records_update ON requeue_records "
            "FOR UPDATE USING (aegivion_is_rls_bypass()) WITH CHECK (aegivion_is_rls_bypass());"
            in normalized_up_sql
        )

        # worker_states is system-only (never grants access via aegivion_current_org_id)
        for op_name in ("select", "insert", "update", "delete"):
            assert f"CREATE POLICY system_only_worker_states_{op_name} ON worker_states" in up_sql
        worker_sql_section = up_sql.split("CREATE POLICY system_only_worker_states_select", 1)[1]
        assert "aegivion_current_org_id" not in worker_sql_section

        fake_op.execute.side_effect = lambda sql: executed_downgrade.append(str(sql))
        b0015.downgrade()
        down_sql = "\n".join(executed_downgrade)
        for forbidden in ("DROP TABLE", "DELETE FROM", "TRUNCATE ", "CASCADE"):
            assert forbidden not in down_sql.upper()
        for table in (
            "persistent_events",
            "requeue_records",
            "agent_states",
            "detection_contexts",
            "attack_states",
            "worker_states",
        ):
            assert f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY;" in down_sql
            assert f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;" in down_sql
    finally:
        b0015.op = orig_op


def test_async_rls_context_helper_fails_closed_on_missing_invalid_or_denied_role():
    org_a = str(uuid.uuid4())
    assert normalize_org_uuid_str(None) == ""
    assert normalize_org_uuid_str("") == ""
    assert normalize_org_uuid_str("not-a-uuid") == ""
    assert normalize_org_uuid_str("bypass") == ""
    assert normalize_org_uuid_str(org_a.upper()) == org_a.lower()

    async def _run():
        # Missing & invalid tenant context bind empty string (fails closed under RLS)
        for bad_org in (None, "", "invalid-org", "bypass"):
            sess = _make_fake_pg_async_session()
            await apply_async_rls_context(sess, org_id=bad_org)
            calls = sess.execute.await_args_list
            assert str(calls[0].args[0]) == "RESET ROLE"
            assert calls[1].args[1] == {"org_id": ""}

        # Valid tenant UUID binds normalized canonical UUID
        sess_ok = _make_fake_pg_async_session()
        await apply_async_rls_context(sess_ok, org_id=org_a.upper())
        calls = sess_ok.execute.await_args_list
        assert str(calls[0].args[0]) == "RESET ROLE"
        assert calls[1].args[1] == {"org_id": org_a.lower()}

        # System bypass activates PostgreSQL capability role without any custom GUC fallback
        sess_sys = _make_fake_pg_async_session()
        await apply_async_rls_context(sess_sys, system_bypass=True)
        sys_calls = [str(c.args[0]) for c in sess_sys.execute.await_args_list]
        assert sys_calls == [
            "SET LOCAL ROLE aegivion_rls_bypass",
            "SELECT set_config('app.current_org_id', '', true)",
        ]

        # Ordinary DB role denied SET LOCAL ROLE -> raises ProgrammingError, never falls back
        sess_denied = _make_fake_pg_async_session()
        sess_denied.execute = AsyncMock(
            side_effect=ProgrammingError("SET LOCAL ROLE", {}, Exception("permission denied"))
        )
        with pytest.raises(ProgrammingError):
            await apply_async_rls_context(sess_denied, system_bypass=True)

    asyncio.run(_run())


def test_postgres_event_store_and_repositories_enforce_scoped_rls_and_worker_claim():
    org_a = str(uuid.uuid4())
    org_b = str(uuid.uuid4())

    async def _run():
        # 1. Tenant-scoped operations on PostgresEventStore bind tenant UUID (never bypass)
        sess = _make_fake_pg_async_session()
        res_empty = MagicMock()
        res_empty.scalar_one_or_none.return_value = None
        sess.execute = AsyncMock(return_value=res_empty)

        store = PostgresEventStore("postgresql://app:pw@localhost/aegivion", engine=MagicMock())
        store.SessionLocal = _make_fake_async_session_maker(sess)

        ev = PersistentEvent(event_id="evt-1", org_id=org_a, event_type="CLOUD_EVENT")
        await store.add_event(ev)
        await store.get_event(org_a, "evt-1")
        await store.renew_lease(org_a, "evt-1", "w1", "tok-1")
        await store.update_event_state(org_a, "evt-1", "w1", "tok-1", EventState.PROCESSING)
        await store.requeue_dead_letter(org_a, "evt-1", "admin", "retry")

        sql_texts = [str(c.args[0]) for c in sess.execute.await_args_list]
        assert all("aegivion_rls_bypass" not in s for s in sql_texts)
        org_params = [c.args[1]["org_id"] for c in sess.execute.await_args_list if len(c.args) > 1 and isinstance(c.args[1], dict) and "org_id" in c.args[1]]
        assert org_params == [org_a] * 5

        # 2. Global worker claim requires capability role; tenant-scoped claim binds org_b
        sess_worker = _make_fake_pg_async_session()
        sess_worker.execute = AsyncMock(return_value=res_empty)
        store.SessionLocal = _make_fake_async_session_maker(sess_worker)
        await store.claim_next_event("worker-1", ["CLOUD_EVENT"])
        worker_sql = [str(c.args[0]) for c in sess_worker.execute.await_args_list]
        assert worker_sql[0] == "SET LOCAL ROLE aegivion_rls_bypass"

        sess_scoped_claim = _make_fake_pg_async_session()
        sess_scoped_claim.execute = AsyncMock(return_value=res_empty)
        store.SessionLocal = _make_fake_async_session_maker(sess_scoped_claim)
        await store.claim_next_event("worker-1", ["CLOUD_EVENT"], organization_id=org_b)
        scoped_sql = [str(c.args[0]) for c in sess_scoped_claim.execute.await_args_list]
        assert scoped_sql[0] == "RESET ROLE"
        assert sess_scoped_claim.execute.await_args_list[1].args[1] == {"org_id": org_b}

        # 3. Tenant-scoped repositories bind exact org_id / organization_id
        for repo_cls, method_name, arg_org, extra_args in (
            (PostgresAgentStateRepository, "get_state", org_a, ()),
            (PostgresAgentStateRepository, "save_state", org_a, ({"state": "RUNNING"},)),
            (PostgresDetectionContextRepository, "get_context", org_b, ()),
            (PostgresDetectionContextRepository, "save_context", org_b, ({"events": [], "detections": []},)),
            (PostgresAttackStateRepository, "get_state", org_a, ()),
            (PostgresAttackStateRepository, "save_state", org_a, ({"nodes": []},)),
        ):
            repo_sess = _make_fake_pg_async_session()
            repo_sess.execute = AsyncMock(return_value=res_empty)
            repo = repo_cls(_make_fake_async_session_maker(repo_sess))
            await getattr(repo, method_name)(arg_org, *extra_args)
            repo_sql = [str(c.args[0]) for c in repo_sess.execute.await_args_list]
            assert repo_sql[0] == "RESET ROLE"
            assert repo_sess.execute.await_args_list[1].args[1] == {"org_id": arg_org}
            assert all("aegivion_rls_bypass" not in s for s in repo_sql)

    asyncio.run(_run())


def test_get_persistence_components_constructs_postgres_store_without_typeerror():
    cfg = PersistenceConfig(
        environment="development",
        backend="postgres",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    fake_engine = MagicMock()
    with patch("sqlalchemy.ext.asyncio.create_async_engine", return_value=fake_engine), patch(
        "sqlalchemy.ext.asyncio.async_sessionmaker", return_value=MagicMock()
    ):
        container = get_persistence_components(cfg)
        assert isinstance(container.event_store, PostgresEventStore)
        assert container.event_store.engine is fake_engine


def test_legacy_persistence_models_table_preservation_on_isolated_sqlite():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    LegacyPersistenceBase.metadata.create_all(bind=engine)
    org_a = str(uuid.uuid4())
    org_b = str(uuid.uuid4())

    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO persistent_events (event_id, org_id, status, attempt_count, requeue_count) "
                "VALUES ('e-a', :org_a, 'PENDING', 0, 0), ('e-b', :org_b, 'PENDING', 0, 0)"
            ),
            {"org_a": org_a, "org_b": org_b},
        )
        conn.execute(
            text("INSERT INTO worker_states (worker_id, state) VALUES ('worker-global', 'RUNNING')")
        )
        rows = conn.execute(text("SELECT event_id, org_id FROM persistent_events ORDER BY event_id")).fetchall()
        assert rows == [("e-a", org_a), ("e-b", org_b)]
        w_rows = conn.execute(text("SELECT worker_id, state FROM worker_states")).fetchall()
        assert w_rows == [("worker-global", "RUNNING")]
