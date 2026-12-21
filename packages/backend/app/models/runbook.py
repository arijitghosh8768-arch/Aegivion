from datetime import datetime
from sqlalchemy import Boolean, Column, ForeignKey, Integer, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from app.database.base import BaseModel


class Runbook(BaseModel):
    __tablename__ = "runbooks"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = Column(String(200), nullable=False, default="New Runbook")
    description = Column(String(1000), nullable=True, default="")
    provider = Column(String(50), nullable=False, default="MULTI_CLOUD")
    trigger_type = Column(String(150), nullable=False, default="Finding detected")
    trigger_conditions = Column(JSONB, default=dict, nullable=True)
    severity = Column(String(50), nullable=False, default="medium")
    mode = Column(String(50), nullable=False, default="APPROVAL_REQUIRED")
    enabled = Column(Boolean, nullable=False, default=True)
    status = Column(String(50), nullable=False, default="ACTIVE")
    safety_policy = Column(
        JSONB,
        default=lambda: {
            "confidence_threshold": 90,
            "max_blast_radius": "LOW",
            "require_approval": True,
            "must_be_reversible": True,
        },
        nullable=True,
    )
    trigger = Column(String(150), nullable=True, default="Finding detected")
    action = Column(String(150), nullable=True, default="Alert")
    runs = Column(Integer, nullable=False, default=0)
    last_run = Column(String(100), nullable=True, default="Never")
    target_url = Column(String(200), nullable=True, default="/remediation")
    accent = Column(String(100), nullable=True, default="bg-brand-blue/12 text-brand-blue")

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "name": self.name,
            "description": self.description or "",
            "provider": self.provider,
            "trigger_type": self.trigger_type,
            "trigger_conditions": self.trigger_conditions or {},
            "severity": self.severity,
            "mode": self.mode,
            "enabled": bool(self.enabled),
            "status": self.status,
            "safety_policy": self.safety_policy or {},
            "created_by": str(self.created_by) if self.created_by else None,
            "created_at": (
                self.created_at.isoformat()
                if isinstance(self.created_at, datetime)
                else self.created_at
            ),
            "updated_at": (
                self.updated_at.isoformat()
                if isinstance(self.updated_at, datetime)
                else self.updated_at
            ),
            "trigger": self.trigger or self.trigger_type,
            "action": self.action or "Alert",
            "runs": self.runs or 0,
            "lastRun": self.last_run or "Never",
            "target": self.target_url or "/remediation",
            "accent": self.accent or "bg-brand-blue/12 text-brand-blue",
        }
