import enum
import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from sqlalchemy import Column, String, Integer, Float, DateTime, ForeignKey, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSONB
from app.database.base import BaseModel

class AssetSnapshot(BaseModel):
    __tablename__ = "asset_snapshots"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    cloud_account_id = Column(UUID(as_uuid=True), ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"), nullable=True)
    asset_id = Column(String(300), nullable=False)
    version_number = Column(Integer, default=1, nullable=False)
    configuration = Column(JSONB, default=dict)
    configuration_hash = Column(String(64), nullable=False, index=True)
    scan_id = Column(String(100), nullable=True)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.organization_id = kwargs.get("organization_id")
        self.cloud_account_id = kwargs.get("cloud_account_id")
        self.asset_id = kwargs.get("asset_id")
        self.version_number = kwargs.get("version_number") or 1
        self.configuration = kwargs.get("configuration") or {}
        self.configuration_hash = kwargs.get("configuration_hash") or self.calculate_hash(self.configuration)
        self.scan_id = kwargs.get("scan_id")

    @staticmethod
    def calculate_hash(config: Dict[str, Any]) -> str:
        """Produce deterministic SHA-256 hash of configuration dictionary"""
        try:
            canonical_json = json.dumps(config, sort_keys=True, default=str)
            return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
        except Exception:
            return "hash-fallback"

    def dict(self) -> Dict[str, Any]:
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "cloud_account_id": str(self.cloud_account_id) if self.cloud_account_id else None,
            "asset_id": self.asset_id,
            "version_number": self.version_number,
            "configuration": self.configuration,
            "configuration_hash": self.configuration_hash,
            "scan_id": self.scan_id,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at
        }

class SecurityRiskSnapshot(BaseModel):
    __tablename__ = "security_risk_snapshots"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    cloud_account_id = Column(UUID(as_uuid=True), ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"), nullable=True)
    scan_id = Column(String(100), nullable=True)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    asset_count = Column(Integer, default=0)
    finding_count = Column(Integer, default=0)
    critical_findings = Column(Integer, default=0)
    high_findings = Column(Integer, default=0)
    medium_findings = Column(Integer, default=0)
    low_findings = Column(Integer, default=0)
    open_incidents = Column(Integer, default=0)
    critical_attack_paths = Column(Integer, default=0)
    high_attack_paths = Column(Integer, default=0)
    compliance_pass_rate = Column(Float, default=0.0)
    overall_risk = Column(Float, default=0.0)
    data_source = Column(String(50), default="REAL", nullable=True)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.organization_id = kwargs.get("organization_id")
        self.cloud_account_id = kwargs.get("cloud_account_id")
        self.scan_id = kwargs.get("scan_id")
        self.timestamp = kwargs.get("timestamp") or datetime.now(timezone.utc)
        self.asset_count = kwargs.get("asset_count") or 0
        self.finding_count = kwargs.get("finding_count") or 0
        self.critical_findings = kwargs.get("critical_findings") or 0
        self.high_findings = kwargs.get("high_findings") or 0
        self.medium_findings = kwargs.get("medium_findings") or 0
        self.low_findings = kwargs.get("low_findings") or 0
        self.open_incidents = kwargs.get("open_incidents") or 0
        self.critical_attack_paths = kwargs.get("critical_attack_paths") or 0
        self.high_attack_paths = kwargs.get("high_attack_paths") or 0
        self.compliance_pass_rate = float(kwargs.get("compliance_pass_rate") or 0.0)
        self.overall_risk = float(kwargs.get("overall_risk") or 0.0)
        self.data_source = kwargs.get("data_source") or "REAL"

class FindingSuppression(BaseModel):
    __tablename__ = "finding_suppressions"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    reason = Column(String(500), nullable=False, default="Approved temporary risk acceptance")
    approved_by = Column(String(200), nullable=True, default="security_admin")
    expires_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc) + timedelta(days=30), nullable=False)
    status = Column(String(50), nullable=False, default="ACTIVE")

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "finding_id": str(self.finding_id) if self.finding_id else None,
            "reason": self.reason,
            "approved_by": self.approved_by,
            "expires_at": self.expires_at.isoformat() if isinstance(self.expires_at, datetime) else self.expires_at,
            "status": self.status,
            "created_at": self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at,
        }


class SecurityChange(BaseModel):
    __tablename__ = "security_changes"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    change_type = Column(String(100), nullable=True)
    details = Column(JSONB, default=dict, nullable=True)


class SyncQuality(BaseModel):
    __tablename__ = "sync_quality"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    score = Column(Integer, nullable=False, default=100)


class EvaluationResult(BaseModel):
    __tablename__ = "evaluation_results"

    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    result = Column(JSONB, default=dict, nullable=True)
