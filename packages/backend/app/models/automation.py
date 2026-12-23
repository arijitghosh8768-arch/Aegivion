from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from app.database.base import BaseModel


class AgentHeartbeat(BaseModel):
    __tablename__ = "agent_heartbeats"
    __table_args__ = (
        UniqueConstraint("organization_id", "worker", name="uq_agent_heartbeats_org_worker"),
    )

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    worker = Column(String(100), nullable=False, default="discovery")
    status = Column(String(50), nullable=False, default="RUNNING")
    last_heartbeat = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    current_activity = Column(String(200), nullable=True, default="Idle")

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "worker": self.worker,
            "status": self.status,
            "last_heartbeat": (
                self.last_heartbeat.isoformat()
                if isinstance(self.last_heartbeat, datetime)
                else self.last_heartbeat
            ),
            "current_activity": self.current_activity or "Idle",
        }


class ResponseExecution(BaseModel):
    __tablename__ = "response_executions"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    runbook_id = Column(UUID(as_uuid=True), nullable=True)
    finding_id = Column(UUID(as_uuid=True), nullable=True)
    asset_id = Column(String(300), nullable=True)
    provider = Column(String(50), nullable=True)
    action_type = Column(String(150), nullable=False)
    status = Column(String(50), nullable=False, default="QUEUED")
    verification_status = Column(String(50), nullable=False, default="PENDING")
    completed_at = Column(DateTime(timezone=True), nullable=True)
    details = Column(JSONB, default=dict, nullable=True)

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "runbook_id": str(self.runbook_id) if self.runbook_id else None,
            "finding_id": str(self.finding_id) if self.finding_id else None,
            "asset_id": self.asset_id,
            "provider": self.provider,
            "action_type": self.action_type,
            "status": self.status,
            "verification_status": self.verification_status,
            "created_by": str(self.created_by) if self.created_by else None,
            "created_at": (
                self.created_at.isoformat()
                if isinstance(self.created_at, datetime)
                else self.created_at
            ),
            "completed_at": (
                self.completed_at.isoformat()
                if isinstance(self.completed_at, datetime)
                else self.completed_at
            ),
            "details": self.details or {},
        }


class PendingApproval(BaseModel):
    __tablename__ = "pending_approvals"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    finding_id = Column(UUID(as_uuid=True), nullable=True)
    candidate_id = Column(String(150), nullable=True)
    runbook_id = Column(UUID(as_uuid=True), nullable=True)
    action_type = Column(String(150), nullable=True)
    status = Column(String(50), nullable=False, default="PENDING")
    risk_score = Column(Float, nullable=False, default=0.0)
    confidence = Column(Float, nullable=False, default=0.0)
    business_impact = Column(String(50), nullable=False, default="LOW")
    blast_radius = Column(String(50), nullable=False, default="LOW")
    reviewed_by = Column(UUID(as_uuid=True), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "finding_id": str(self.finding_id) if self.finding_id else None,
            "candidate_id": self.candidate_id,
            "runbook_id": str(self.runbook_id) if self.runbook_id else None,
            "action_type": self.action_type or "Automated Response",
            "status": self.status,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "business_impact": self.business_impact,
            "blast_radius": self.blast_radius,
            "created_at": (
                self.created_at.isoformat()
                if isinstance(self.created_at, datetime)
                else self.created_at
            ),
            "reviewed_by": str(self.reviewed_by) if self.reviewed_by else None,
            "reviewed_at": (
                self.reviewed_at.isoformat()
                if isinstance(self.reviewed_at, datetime)
                else self.reviewed_at
            ),
        }
