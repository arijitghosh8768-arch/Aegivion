import sys
import os

# Ensure sibling packages (security, ai) are in sys.path
models_dir = os.path.dirname(os.path.abspath(__file__))  # app/models
app_dir = os.path.dirname(models_dir)  # app
backend_dir = os.path.dirname(app_dir)  # packages/backend
packages_dir = os.path.dirname(backend_dir)  # packages

if packages_dir not in sys.path:
    sys.path.append(packages_dir)

# Import Base
from app.models.postgres_base import PostgresBase as Base

# Import backend domain models
from app.models.organization import Organization, SubscriptionPlan
from app.models.role import Role
from app.models.user import User, UserStatus
from app.models.audit_log import AuditLog, AuditAction
from app.models.cloud_account import CloudAccountV2
from app.models.cloud import (
    CloudAsset,
    SecurityGroupAsset,
    IAMUserAsset,
    S3BucketAsset,
    EC2InstanceAsset,
    CloudAccountStatus,
    CloudProvider,
    ScanJob,
    ScanStatus,
    Relationship,
    AssetRelationship,
    CloudIdentity,
)
from app.models.org_settings import OrgSettings
from app.models.invitation import Invitation

# Import security domain models
from app.models.finding import Finding, FindingStatus, FindingSeverity, FindingSource
from app.models.incident import Incident, IncidentStatus

# Import AI domain models
from ai.models.knowledge import KnowledgeBase, Conversation, KnowledgeCategory

# Import Compliance models
from app.models.compliance import ComplianceControlResult, ComplianceStatus

# Import Reports models
from app.models.reports import SecurityPostureSnapshot, GeneratedReport, ReportType, ReportStatus

# Import History and Dataset models
from app.models.history import AssetSnapshot, SecurityRiskSnapshot, FindingSuppression, SecurityChange, SyncQuality, EvaluationResult


from .organization_member import OrganizationMember, OrgRole, MemberStatus
from .session import Session

# Import Postgres Knowledge Models for RAG Phase 3
from app.models.postgres_base import PostgresBase
from app.models.knowledge import KnowledgeDocument, KnowledgeChunk, KnowledgeScope, AuthorityLevel, ChunkStatus
