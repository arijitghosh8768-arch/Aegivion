import os
import logging
import uuid
from contextlib import contextmanager
from typing import Generator, Optional
from contextvars import ContextVar
from urllib.parse import urlparse
from dotenv import dotenv_values, load_dotenv
from fastapi import Request
from sqlalchemy import create_engine, text, event
from sqlalchemy.orm import sessionmaker, Session

logger = logging.getLogger(__name__)

RLS_BYPASS_ROLE = "aegivion_rls_bypass"
_ISOLATED_TEST_HOSTS = {"localhost", "127.0.0.1", "::1", "postgres", "db", "test-db"}
_FORBIDDEN_TEST_HOST_SUFFIXES = (
    "supabase.com",
    "supabase.co",
    "onrender.com",
    "rds.amazonaws.com",
)


def validate_isolated_test_database_url(url: str) -> str:
    """Ensure test database URLs target only local/ephemeral databases, never Supabase or production."""
    if not url:
        return url
    if url.startswith("sqlite"):
        return url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if any(host == suf or host.endswith(f".{suf}") for suf in _FORBIDDEN_TEST_HOST_SUFFIXES) or (
        host not in _ISOLATED_TEST_HOSTS and os.getenv("ALLOW_REMOTE_TEST_DB", "").lower() != "true"
    ):
        raise RuntimeError(
            f"SAFETY BLOCK: TEST_DATABASE_URL points to non-isolated/remote host '{host or 'unknown'}'. "
            "Use an isolated local or ephemeral container PostgreSQL URL (e.g. localhost/127.0.0.1)."
        )
    return url


# Tenant context variables for fail-closed Row-Level Security
current_tenant_org_id: ContextVar[Optional[str]] = ContextVar("current_tenant_org_id", default=None)
current_rls_bypass: ContextVar[bool] = ContextVar("current_rls_bypass", default=False)


def _normalize_org_uuid_str(org_id: Optional[str]) -> str:
    """Return canonical UUID string if valid, otherwise empty string (fails closed)."""
    if not org_id:
        return ""
    try:
        return str(uuid.UUID(str(org_id)))
    except (ValueError, TypeError, AttributeError):
        return ""


def _apply_pg_rls_context(db: Session, org_val: str, bypass_enabled: bool, is_local: bool = True) -> None:
    """
    Apply transaction-scoped PostgreSQL tenant GUC and role-based RLS bypass.
    Bypass relies on SET LOCAL ROLE aegivion_rls_bypass (database-enforced membership),
    never on user-settable custom GUCs.
    """
    bind = db.get_bind() if hasattr(db, "get_bind") else None
    dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
    if dialect_name != "postgresql":
        return

    if bypass_enabled:
        db.execute(text(f"SET LOCAL ROLE {RLS_BYPASS_ROLE}"))
        db.execute(
            text("SELECT set_config('app.current_org_id', '', :is_local)"),
            {"is_local": is_local},
        )
    else:
        db.execute(text("RESET ROLE"))
        db.execute(
            text("SELECT set_config('app.current_org_id', :org_id, :is_local)"),
            {"org_id": org_val, "is_local": is_local},
        )


def set_session_tenant(db: Session, org_id: Optional[str]) -> None:
    """Set transaction-local PostgreSQL tenant context; missing or invalid org IDs fail closed."""
    if org_id == "bypass":
        set_system_rls_bypass(db, True)
        return

    norm = _normalize_org_uuid_str(org_id)
    current_tenant_org_id.set(norm or None)
    current_rls_bypass.set(False)
    if hasattr(db, "info") and isinstance(db.info, dict):
        db.info["rls_bypass"] = False
    _apply_pg_rls_context(db, norm, False, is_local=True)


def set_system_rls_bypass(db: Session, enabled: bool = True) -> None:
    """
    Explicitly enable or disable controlled system/pre-auth RLS bypass via PostgreSQL role switch.
    Fails closed if the underlying database role is not a member of aegivion_rls_bypass.
    """
    enabled_bool = bool(enabled)
    prev_bypass = current_rls_bypass.get()
    prev_org = current_tenant_org_id.get()
    db_info = db.info if hasattr(db, "info") and isinstance(db.info, dict) else None
    prev_info = db_info.get("rls_bypass") if db_info is not None else None
    prev_saved_org = db_info.get("_prev_tenant_org_id") if db_info is not None else None

    if enabled_bool:
        if db_info is not None and "_prev_tenant_org_id" not in db_info:
            db_info["_prev_tenant_org_id"] = prev_org
        current_rls_bypass.set(True)
        current_tenant_org_id.set(None)
        if db_info is not None:
            db_info["rls_bypass"] = True
        try:
            _apply_pg_rls_context(db, "", True, is_local=True)
        except Exception:
            current_rls_bypass.set(prev_bypass)
            current_tenant_org_id.set(prev_org)
            if db_info is not None:
                if prev_info is None:
                    db_info.pop("rls_bypass", None)
                else:
                    db_info["rls_bypass"] = prev_info
                if prev_saved_org is None:
                    db_info.pop("_prev_tenant_org_id", None)
                else:
                    db_info["_prev_tenant_org_id"] = prev_saved_org
            raise
        return

    restored_org = prev_org
    if db_info is not None:
        saved_org = db_info.pop("_prev_tenant_org_id", None)
        if restored_org is None and saved_org is not None:
            restored_org = saved_org
    norm_org = _normalize_org_uuid_str(restored_org)
    current_rls_bypass.set(False)
    current_tenant_org_id.set(norm_org or None)
    if db_info is not None:
        db_info["rls_bypass"] = False
    try:
        _apply_pg_rls_context(db, norm_org, False, is_local=True)
    except Exception:
        current_rls_bypass.set(prev_bypass)
        current_tenant_org_id.set(prev_org)
        if db_info is not None:
            if prev_info is None:
                db_info.pop("rls_bypass", None)
            else:
                db_info["rls_bypass"] = prev_info
            if prev_saved_org is not None:
                db_info["_prev_tenant_org_id"] = prev_saved_org
        raise


@contextmanager
def system_rls_bypass(db: Optional[Session] = None):
    """Scoped context manager enabling role-enforced system RLS bypass and restoring prior state."""
    tok_org = current_tenant_org_id.set(None)
    tok_bypass = current_rls_bypass.set(True)
    db_info = db.info if (db is not None and hasattr(db, "info") and isinstance(db.info, dict)) else None
    prev_info = db_info.get("rls_bypass") if db_info is not None else None
    if db is not None:
        if db_info is not None:
            db_info["rls_bypass"] = True
        try:
            _apply_pg_rls_context(db, "", True, is_local=True)
        except Exception:
            current_tenant_org_id.reset(tok_org)
            current_rls_bypass.reset(tok_bypass)
            if db_info is not None:
                if prev_info is None:
                    db_info.pop("rls_bypass", None)
                else:
                    db_info["rls_bypass"] = prev_info
            raise

    active_exc = False
    try:
        yield
    except BaseException:
        active_exc = True
        raise
    finally:
        current_tenant_org_id.reset(tok_org)
        current_rls_bypass.reset(tok_bypass)
        if db is not None:
            restored_bypass = bool(current_rls_bypass.get())
            restored_org = "" if restored_bypass else _normalize_org_uuid_str(current_tenant_org_id.get())
            if db_info is not None:
                if prev_info is None:
                    db_info.pop("rls_bypass", None)
                else:
                    db_info["rls_bypass"] = prev_info
            if active_exc:
                try:
                    _apply_pg_rls_context(db, restored_org, restored_bypass, is_local=True)
                except Exception:
                    try:
                        db.rollback()
                        _apply_pg_rls_context(db, restored_org, restored_bypass, is_local=True)
                    except Exception as restore_exc:
                        logger.error(
                            "Failed to restore PostgreSQL RLS context during exception cleanup; invalidating session: %s",
                            restore_exc,
                        )
                        if hasattr(db, "invalidate"):
                            db.invalidate()
            else:
                _apply_pg_rls_context(db, restored_org, restored_bypass, is_local=True)

# Load local .env and .env.test if present
base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
load_dotenv(os.path.join(base_dir, ".env"))

env_test_file = os.path.join(base_dir, ".env.test")
test_env_vals = dotenv_values(env_test_file) if os.path.exists(env_test_file) else {}

env_test_db_url = os.getenv("TEST_DATABASE_URL")
if env_test_db_url:
    validate_isolated_test_database_url(env_test_db_url)

DATABASE_URL = (
    env_test_db_url
    or test_env_vals.get("TEST_DATABASE_URL")
    or os.getenv("DATABASE_URL", "postgresql://aegivion:aegivion123@localhost:5432/aegivion")
)

environment = os.getenv("ENVIRONMENT", "development").lower()
if environment in ("test", "testing") or os.getenv("AEGIVION_STRICT_TEST_DB") == "1":
    validate_isolated_test_database_url(DATABASE_URL)
is_localhost = any(h in DATABASE_URL for h in ("localhost", "127.0.0.1", "::1"))

if environment in ("production", "prod") and is_localhost:
    err_msg = (
        "CRITICAL DATABASE CONFIGURATION ERROR: ENVIRONMENT is set to 'production', "
        "but DATABASE_URL points to localhost or is unconfigured. "
        "Please configure a valid managed PostgreSQL connection string (e.g. Supabase) on Render."
    )
    logger.critical(err_msg)
    raise RuntimeError(err_msg)

# Ensure postgresql+psycopg2:// scheme is used for psycopg2 driver
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg2://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)

# Enforce sslmode=require for remote cloud databases (e.g. Supabase, Render Postgres)
is_postgres = "postgresql" in DATABASE_URL
is_sqlite = DATABASE_URL.startswith("sqlite")

connect_args = {}
engine_kwargs = {"echo": False}

if is_postgres:
    if not is_localhost and "sslmode" not in DATABASE_URL:
        if "?" in DATABASE_URL:
            DATABASE_URL += "&sslmode=require"
        else:
            DATABASE_URL += "?sslmode=require"
        connect_args["sslmode"] = "require"
    engine_kwargs.update({
        "pool_size": 10,
        "max_overflow": 20,
        "pool_timeout": 30,
        "pool_recycle": 300,
        "pool_pre_ping": True,
        "connect_args": connect_args,
    })
elif is_sqlite:
    from sqlalchemy.pool import StaticPool
    connect_args["check_same_thread"] = False
    engine_kwargs.update({
        "connect_args": connect_args,
        "poolclass": StaticPool,
    })

# Create synchronous engine with connection pooling and timeout resilience
engine = create_engine(
    DATABASE_URL,
    **engine_kwargs
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Optional separate privileged DB engine (PRIVILEGED_DATABASE_URL) for system/pre-auth/superadmin sessions.
# When unset, privileged paths do NOT silently fall back to GUC bypass; PostgreSQL still enforces role membership
# on SET LOCAL ROLE aegivion_rls_bypass.
PRIVILEGED_DATABASE_URL = os.getenv("PRIVILEGED_DATABASE_URL")
if PRIVILEGED_DATABASE_URL:
    if environment in ("test", "testing") or os.getenv("AEGIVION_STRICT_TEST_DB") == "1":
        validate_isolated_test_database_url(PRIVILEGED_DATABASE_URL)
    priv_localhost = any(h in PRIVILEGED_DATABASE_URL for h in ("localhost", "127.0.0.1", "::1"))
    if environment in ("production", "prod") and priv_localhost:
        raise RuntimeError(
            "CRITICAL DATABASE CONFIGURATION ERROR: PRIVILEGED_DATABASE_URL points to localhost in production."
        )
    if PRIVILEGED_DATABASE_URL.startswith("postgres://"):
        PRIVILEGED_DATABASE_URL = PRIVILEGED_DATABASE_URL.replace("postgres://", "postgresql+psycopg2://", 1)
    elif PRIVILEGED_DATABASE_URL.startswith("postgresql://"):
        PRIVILEGED_DATABASE_URL = PRIVILEGED_DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)

    priv_kwargs = {"echo": False}
    if "postgresql" in PRIVILEGED_DATABASE_URL:
        priv_connect_args = {}
        if not priv_localhost and "sslmode" not in PRIVILEGED_DATABASE_URL:
            PRIVILEGED_DATABASE_URL += "&sslmode=require" if "?" in PRIVILEGED_DATABASE_URL else "?sslmode=require"
            priv_connect_args["sslmode"] = "require"
        priv_kwargs.update({
            "pool_size": 5,
            "max_overflow": 10,
            "pool_timeout": 30,
            "pool_recycle": 300,
            "pool_pre_ping": True,
            "connect_args": priv_connect_args,
        })
    elif PRIVILEGED_DATABASE_URL.startswith("sqlite"):
        from sqlalchemy.pool import StaticPool
        priv_kwargs.update({"connect_args": {"check_same_thread": False}, "poolclass": StaticPool})

    privileged_engine = create_engine(PRIVILEGED_DATABASE_URL, **priv_kwargs)
    PrivilegedSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=privileged_engine)
else:
    privileged_engine = None
    PrivilegedSessionLocal = None


@event.listens_for(Session, "after_begin")
def receive_after_begin(session, transaction, connection):
    """Automatically inject fail-closed tenant context into each PostgreSQL transaction."""
    if connection.dialect.name != "postgresql":
        return

    org_val = _normalize_org_uuid_str(current_tenant_org_id.get())
    bypass_requested = bool(current_rls_bypass.get() or session.info.get("rls_bypass"))
    if bypass_requested:
        connection.execute(text(f"SET LOCAL ROLE {RLS_BYPASS_ROLE}"))
        connection.execute(text("SELECT set_config('app.current_org_id', '', true)"))
    else:
        connection.execute(
            text("SELECT set_config('app.current_org_id', :org_id, true)"),
            {"org_id": org_val},
        )


def _cleanup_session_pool_state(db: Session) -> None:
    current_tenant_org_id.set(None)
    current_rls_bypass.set(False)
    if hasattr(db, "info") and isinstance(db.info, dict):
        db.info.pop("rls_bypass", None)
        db.info.pop("_prev_tenant_org_id", None)
    try:
        bind = db.get_bind() if hasattr(db, "get_bind") else None
        if bind and getattr(bind.dialect, "name", None) == "postgresql":
            if hasattr(db, "in_transaction") and db.in_transaction():
                db.rollback()
            if hasattr(db, "begin"):
                db.begin()
            db.execute(text("RESET ROLE"))
            db.execute(text("SELECT set_config('app.current_org_id', '', true)"))
            db.commit()
    except Exception as exc:
        logger.error("Failed to scrub PostgreSQL session RLS state; invalidating pooled connection: %s", exc)
        if hasattr(db, "rollback"):
            try:
                db.rollback()
            except Exception:
                pass
        if hasattr(db, "invalidate"):
            try:
                db.invalidate()
            except Exception:
                pass
    finally:
        db.close()


def get_db() -> Generator[Session, None, None]:
    """
    Standard FastAPI dependency delivering a transactional sync SQLAlchemy Session.
    Enforces fail-closed tenant context on checkout and scrubs state before pool checkin.
    """
    db = SessionLocal()
    org_id = current_tenant_org_id.get()
    if current_rls_bypass.get():
        set_system_rls_bypass(db, True)
    else:
        set_session_tenant(db, org_id)
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        _cleanup_session_pool_state(db)


def get_privileged_db(request: Request = None) -> Generator[Session, None, None]:
    """
    Privileged session dependency for pre-auth/superadmin/system workflows.
    Uses PRIVILEGED_DATABASE_URL when configured; fails closed in staging/production if unset.
    Respects FastAPI dependency_overrides[get_db] in tests.
    """
    if request is not None and get_db in request.app.dependency_overrides:
        yield from request.app.dependency_overrides[get_db]()
        return

    env_now = os.getenv("ENVIRONMENT", environment).lower()
    if PrivilegedSessionLocal is None and env_now in ("production", "prod", "staging"):
        raise RuntimeError(
            "CRITICAL DATABASE CONFIGURATION ERROR: PRIVILEGED_DATABASE_URL is required in staging/production."
        )

    factory = PrivilegedSessionLocal or SessionLocal
    db = factory()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        _cleanup_session_pool_state(db)
