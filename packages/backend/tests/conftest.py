import os
import sys
current_dir = os.path.dirname(os.path.abspath(__file__))
backend_dir = os.path.abspath(os.path.join(current_dir, ".."))
packages_dir = os.path.abspath(os.path.join(backend_dir, ".."))

sys.path.insert(0, backend_dir)
sys.path.insert(0, packages_dir)
import pytest
from fastapi.testclient import TestClient
from unittest.mock import MagicMock
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from app.main import app
from app.database import get_db


@compiles(JSONB, "sqlite")
def _compile_jsonb_sqlite(type_, compiler, **kw):
    """Test-only SQLite DDL adapter so PostgreSQL JSONB models can run in-memory unit tests."""
    return "JSON"


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    limiter = getattr(app.state, "limiter", None)
    storage = getattr(limiter, "_storage", None) if limiter is not None else None
    if storage is not None and hasattr(storage, "reset"):
        storage.reset()

@pytest.fixture
def mock_db():
    db = MagicMock()
    return db

@pytest.fixture
def client(mock_db):
    def override_get_db():
        yield mock_db
    
    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()
