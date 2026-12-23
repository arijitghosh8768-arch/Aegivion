import uuid
from datetime import datetime, timezone
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database.base import Base
from app.models.automation import AgentHeartbeat
from app.models.organization import Organization
from app.workers.automation_worker import ensure_agent_heartbeats


def _sqlite_session():
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _):
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(
        engine,
        tables=[Organization.__table__, AgentHeartbeat.__table__],
    )
    return sessionmaker(bind=engine)()


def test_ensure_agent_heartbeats_empty_organizations():
    db = _sqlite_session()
    try:
        created = ensure_agent_heartbeats(db)
        db.commit()
        assert created == 0
        assert db.query(AgentHeartbeat).count() == 0
    finally:
        db.close()


def test_ensure_agent_heartbeats_one_and_multiple_orgs_and_idempotency():
    db = _sqlite_session()
    try:
        org1 = Organization(id=uuid.uuid4(), name="Org One", slug=f"org1-{uuid.uuid4().hex[:6]}")
        db.add(org1)
        db.commit()

        assert ensure_agent_heartbeats(db) == 3
        db.commit()
        assert db.query(AgentHeartbeat).filter_by(organization_id=org1.id).count() == 3

        # Repeated initialization is idempotent
        assert ensure_agent_heartbeats(db) == 0
        db.commit()
        assert db.query(AgentHeartbeat).filter_by(organization_id=org1.id).count() == 3

        # Add second organization
        org2 = Organization(id=uuid.uuid4(), name="Org Two", slug=f"org2-{uuid.uuid4().hex[:6]}")
        db.add(org2)
        db.commit()

        assert ensure_agent_heartbeats(db) == 3
        db.commit()
        assert db.query(AgentHeartbeat).count() == 6
    finally:
        db.close()


def test_ensure_agent_heartbeats_preserves_existing_rows():
    db = _sqlite_session()
    try:
        org = Organization(id=uuid.uuid4(), name="Preserve Org", slug=f"pres-{uuid.uuid4().hex[:6]}")
        db.add(org)
        db.flush()

        existing = AgentHeartbeat(
            id=uuid.uuid4(),
            organization_id=org.id,
            worker="discovery",
            status="PAUSED",
            last_heartbeat=datetime(2026, 1, 1, tzinfo=timezone.utc),
            current_activity="Custom Activity",
        )
        db.add(existing)
        db.commit()

        assert ensure_agent_heartbeats(db) == 2
        db.commit()

        preserved = db.query(AgentHeartbeat).filter_by(organization_id=org.id, worker="discovery").first()
        assert preserved is not None
        assert preserved.id == existing.id
        assert preserved.status == "PAUSED"
        assert preserved.current_activity == "Custom Activity"
    finally:
        db.close()


def test_agent_heartbeat_unique_and_fk_constraints_and_rollback():
    db = _sqlite_session()
    try:
        org = Organization(id=uuid.uuid4(), name="Constraint Org", slug=f"cons-{uuid.uuid4().hex[:6]}")
        db.add(org)
        db.commit()

        db.add(AgentHeartbeat(id=uuid.uuid4(), organization_id=org.id, worker="discovery", status="RUNNING"))
        db.commit()

        # Duplicate (organization_id, worker) must fail with IntegrityError
        db.add(AgentHeartbeat(id=uuid.uuid4(), organization_id=org.id, worker="discovery", status="RUNNING"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        assert db.query(AgentHeartbeat).filter_by(organization_id=org.id, worker="discovery").count() == 1

        # Invalid organization_id must fail FK constraint
        db.add(AgentHeartbeat(id=uuid.uuid4(), organization_id=uuid.uuid4(), worker="remediation", status="RUNNING"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    finally:
        db.close()
