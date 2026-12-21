import os
import uuid
from unittest.mock import MagicMock, patch

import pytest

from app.database import session as session_mod
from app.database.session import (
    _cleanup_session_pool_state,
    current_rls_bypass,
    current_tenant_org_id,
    get_db,
    get_privileged_db,
)
from security.engine.config import PersistenceConfig, get_persistence_components
from security.engine.persistence.postgres.postgres_event_store import PostgresEventStore


def test_asyncpg_engines_disable_prepared_statement_cache_for_pgbouncer():
    with patch("security.engine.persistence.postgres.postgres_event_store.create_async_engine") as mock_store_engine:
        PostgresEventStore("postgresql://app:pw@pooler.supabase.com:6543/postgres")
        _, kwargs = mock_store_engine.call_args
        assert kwargs["connect_args"] == {"statement_cache_size": 0}

    cfg = PersistenceConfig(
        environment="staging",
        backend="postgres",
        database_url="postgresql://app:pw@pooler.supabase.com:6543/postgres",
    )
    with patch("sqlalchemy.ext.asyncio.create_async_engine") as mock_cfg_engine, patch(
        "sqlalchemy.ext.asyncio.async_sessionmaker", return_value=MagicMock()
    ), patch("security.engine.persistence.postgres.postgres_event_store.PostgresEventStore"):
        get_persistence_components(cfg)
        _, kwargs = mock_cfg_engine.call_args
        assert kwargs["connect_args"] == {"statement_cache_size": 0}

    # SQLite async URLs do not receive asyncpg-only statement_cache_size
    with patch("security.engine.persistence.postgres.postgres_event_store.create_async_engine") as mock_sqlite_engine:
        PostgresEventStore("sqlite+aiosqlite:///:memory:")
        _, kwargs = mock_sqlite_engine.call_args
        assert "connect_args" not in kwargs


def test_get_privileged_db_fails_closed_in_staging_and_prod_when_unset():
    with patch.object(session_mod, "PrivilegedSessionLocal", None):
        with patch.dict(os.environ, {"ENVIRONMENT": "staging"}):
            with pytest.raises(RuntimeError, match="PRIVILEGED_DATABASE_URL is required"):
                next(get_privileged_db())

        with patch.dict(os.environ, {"ENVIRONMENT": "production"}):
            with pytest.raises(RuntimeError, match="PRIVILEGED_DATABASE_URL is required"):
                next(get_privileged_db())

        # Development retains safe fallback to SessionLocal
        mock_sess = MagicMock()
        mock_sess.get_bind.return_value = None
        with patch.dict(os.environ, {"ENVIRONMENT": "development"}), patch.object(
            session_mod, "SessionLocal", return_value=mock_sess
        ):
            gen = get_privileged_db()
            assert next(gen) is mock_sess
            try:
                next(gen)
            except StopIteration:
                pass
            mock_sess.commit.assert_called_once()
            mock_sess.close.assert_called_once()


def test_cleanup_session_pool_state_uses_explicit_tx_and_invalidates_on_error():
    pg_db = MagicMock()
    pg_db.info = {"rls_bypass": True, "_prev_tenant_org_id": "abc"}
    pg_db.in_transaction.return_value = False
    pg_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()

    current_tenant_org_id.set(str(uuid.uuid4()))
    current_rls_bypass.set(True)
    _cleanup_session_pool_state(pg_db)

    pg_db.begin.assert_called_once()
    pg_db.commit.assert_called_once()
    pg_db.close.assert_called_once()
    assert current_tenant_org_id.get() is None
    assert current_rls_bypass.get() is False
    sqls = [str(c.args[0]) for c in pg_db.execute.call_args_list]
    assert sqls == ["RESET ROLE", "SELECT set_config('app.current_org_id', '', true)"]

    # Pre-existing uncommitted transaction is rolled back (never committed) before cleanup tx
    active_tx_db = MagicMock()
    active_tx_db.info = {}
    active_tx_db.in_transaction.return_value = True
    active_tx_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()
    _cleanup_session_pool_state(active_tx_db)
    active_tx_db.rollback.assert_called_once()
    active_tx_db.begin.assert_called_once()
    active_tx_db.commit.assert_called_once()
    active_tx_db.close.assert_called_once()

    # Failure during cleanup rolls back, invalidates connection, and still closes
    broken_db = MagicMock()
    broken_db.info = {}
    broken_db.in_transaction.return_value = False
    broken_db.get_bind.return_value = type("Bind", (), {"dialect": type("D", (), {"name": "postgresql"})()})()
    broken_db.execute.side_effect = RuntimeError("pooler reset failed")

    _cleanup_session_pool_state(broken_db)
    broken_db.rollback.assert_called_once()
    broken_db.invalidate.assert_called_once()
    broken_db.close.assert_called_once()
