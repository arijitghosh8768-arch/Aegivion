import enum
from datetime import datetime, timezone
from typing import Dict, Any
from sqlalchemy import Column, String, ForeignKey
from sqlalchemy.dialects.postgresql import UUID, JSONB
from app.database.base import BaseModel


class ReportType(str, enum.Enum):
    EXECUTIVE = "EXECUTIVE"
    TECHNICAL = "TECHNICAL"
    COMPLIANCE = "COMPLIANCE"


class ReportStatus(str, enum.Enum):
    GENERATING = "GENERATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class SecurityPostureSnapshot(BaseModel):
    __tablename__ = "security_snapshots"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"),
        nullable=True,
    )
    scan_id = Column(String(100), nullable=True)
    snapshot_version = Column(String(50), default="0.4.0", nullable=True)
    coverage_status = Column(String(50), default="PARTIAL", nullable=True)
    assets = Column(JSONB, default=lambda: {"total": 0, "high_risk": 0}, nullable=True)
    findings = Column(
        JSONB,
        default=lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0},
        nullable=True,
    )
    incidents = Column(JSONB, default=lambda: {"open": 0, "investigating": 0}, nullable=True)
    attack_paths = Column(JSONB, default=lambda: {"critical": 0, "high": 0}, nullable=True)
    remediation = Column(JSONB, default=lambda: {"open": 0, "verified": 0}, nullable=True)
    compliance = Column(
        JSONB,
        default=lambda: {"pass": 0, "fail": 0, "not_assessed": 0},
        nullable=True,
    )

    def dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "cloud_account_id": str(self.cloud_account_id) if self.cloud_account_id else None,
            "scan_id": self.scan_id,
            "snapshot_version": self.snapshot_version,
            "created_at": (
                self.created_at.isoformat()
                if isinstance(self.created_at, datetime)
                else self.created_at
            ),
            "coverage_status": self.coverage_status,
            "assets": self.assets or {"total": 0, "high_risk": 0},
            "findings": self.findings or {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "incidents": self.incidents or {"open": 0, "investigating": 0},
            "attack_paths": self.attack_paths or {"critical": 0, "high": 0},
            "remediation": self.remediation or {"open": 0, "verified": 0},
            "compliance": self.compliance or {"pass": 0, "fail": 0, "not_assessed": 0},
        }


class GeneratedReport(BaseModel):
    __tablename__ = "generated_reports"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    cloud_account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"),
        nullable=True,
    )
    snapshot_id = Column(
        UUID(as_uuid=True),
        ForeignKey("security_snapshots.id", ondelete="SET NULL"),
        nullable=True,
    )
    report_type = Column(String(50), default=ReportType.EXECUTIVE.value, nullable=False)
    status = Column(String(50), default=ReportStatus.COMPLETED.value, nullable=False)
    title = Column(String(300), nullable=True)
    content = Column(JSONB, default=dict, nullable=True)

    def dict(self) -> Dict[str, Any]:
        report_type_val = (
            self.report_type.value
            if hasattr(self.report_type, "value")
            else str(self.report_type)
        )
        status_val = (
            self.status.value if hasattr(self.status, "value") else str(self.status)
        )
        created_val = self.created_at or datetime.now(timezone.utc)
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "cloud_account_id": str(self.cloud_account_id) if self.cloud_account_id else None,
            "snapshot_id": str(self.snapshot_id) if self.snapshot_id else None,
            "report_type": report_type_val,
            "status": status_val,
            "title": self.title,
            "content": self.content or {},
            "created_at": (
                created_val.isoformat()
                if isinstance(created_val, datetime)
                else str(created_val)
            ),
        }
