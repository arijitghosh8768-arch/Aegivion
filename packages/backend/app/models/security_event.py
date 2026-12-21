import enum
import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from app.database.base import BaseModel


class SecurityEventCategory(str, enum.Enum):
    LOGIN = "LOGIN"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    TOKEN_USE = "TOKEN_USE"
    ROLE_ASSUMED = "ROLE_ASSUMED"
    PERMISSION_CHANGED = "PERMISSION_CHANGED"
    IDENTITY_CREATED = "IDENTITY_CREATED"
    IDENTITY_DELETED = "IDENTITY_DELETED"
    OBJECT_READ = "OBJECT_READ"
    OBJECT_DOWNLOAD = "OBJECT_DOWNLOAD"
    DATABASE_READ = "DATABASE_READ"
    DATA_EXPORT = "DATA_EXPORT"
    LARGE_TRANSFER = "LARGE_TRANSFER"
    CONNECTION = "CONNECTION"
    PORT_EXPOSURE = "PORT_EXPOSURE"
    SECURITY_GROUP_CHANGED = "SECURITY_GROUP_CHANGED"
    FIREWALL_CHANGED = "FIREWALL_CHANGED"
    PUBLIC_ACCESS_ENABLED = "PUBLIC_ACCESS_ENABLED"
    RESOURCE_CREATED = "RESOURCE_CREATED"
    RESOURCE_MODIFIED = "RESOURCE_MODIFIED"
    RESOURCE_DELETED = "RESOURCE_DELETED"
    MASS_DELETE = "MASS_DELETE"
    BACKUP_DELETED = "BACKUP_DELETED"
    SNAPSHOT_DELETED = "SNAPSHOT_DELETED"
    MASS_MODIFICATION = "MASS_MODIFICATION"
    ENCRYPTION_ACTIVITY = "ENCRYPTION_ACTIVITY"


class SecurityEvent(BaseModel):
    __tablename__ = "security_events"

    organization_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("cloud_accounts_v2.id", ondelete="SET NULL"),
        nullable=True,
    )
    event_id = Column(String(100), nullable=True)
    provider = Column(String(50), nullable=False, default="aws")
    event_type = Column(String(100), nullable=False)
    action = Column(String(200), nullable=True)
    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    actor = Column(JSONB, default=dict, nullable=True)
    target = Column(JSONB, default=dict, nullable=True)
    source = Column(JSONB, default=dict, nullable=True)
    event_metadata = Column("metadata", JSONB, default=dict, nullable=True)
    native_event_id = Column(String(200), nullable=True)
    raw_event_reference = Column(Text, nullable=True)
    event_fingerprint = Column(String(128), nullable=False, default="")

    def __init__(self, **kwargs):
        if "metadata" in kwargs and "event_metadata" not in kwargs:
            kwargs["event_metadata"] = kwargs.pop("metadata")
        super().__init__(**kwargs)
        if not self.event_fingerprint:
            raw = json.dumps(
                {
                    "org": str(self.organization_id or ""),
                    "type": self.event_type or "",
                    "action": self.action or "",
                    "event_id": self.event_id or "",
                },
                sort_keys=True,
            )
            self.event_fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def dict(self):
        return {
            "id": str(self.id) if self.id else None,
            "organization_id": str(self.organization_id) if self.organization_id else None,
            "account_id": str(self.account_id) if self.account_id else None,
            "event_id": self.event_id,
            "provider": self.provider,
            "event_type": self.event_type,
            "action": self.action,
            "timestamp": (
                self.timestamp.isoformat()
                if isinstance(self.timestamp, datetime)
                else self.timestamp
            ),
            "actor": self.actor or {},
            "target": self.target or {},
            "source": self.source or {},
            "metadata": self.event_metadata or {},
            "native_event_id": self.native_event_id,
            "raw_event_reference": self.raw_event_reference,
            "event_fingerprint": self.event_fingerprint,
        }
