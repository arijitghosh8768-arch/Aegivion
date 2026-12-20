import csv
import io
import json
import logging
import uuid
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import require_permission
from app.core.rate_limit import limiter
from app.core.security import get_current_user
from app.core.tenant import get_current_organization
from app.database import get_db
from app.models.cloud import CloudAsset
from app.models.cloud_account import CloudAccountV2
from app.models.compliance import ComplianceControlResult
from app.models.finding import Finding as DBFinding
from app.models.remediation import RemediationPlan
from app.models.reports import (
    GeneratedReport,
    ReportStatus,
    ReportType,
    SecurityPostureSnapshot,
)
from app.repositories import AssetRepository, FindingRepository, IncidentRepository

router = APIRouter()
logger = logging.getLogger(__name__)


class ReportGenerateRequest(BaseModel):
    report_type: ReportType = ReportType.EXECUTIVE
    title: Optional[str] = None
    cloud_account_id: Optional[str] = None


@router.post("/generate", dependencies=[Depends(require_permission("generate_reports"))])
@limiter.limit("5/minute")
async def generate_security_report(
    request: Request,
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user),
):
    """Generate executive, technical, or compliance report from a persisted posture snapshot."""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    validated_account_uuid: Optional[uuid.UUID] = None
    if payload.cloud_account_id:
        try:
            candidate_uuid = uuid.UUID(str(payload.cloud_account_id))
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid cloud_account_id format.",
            )
        account = (
            db.query(CloudAccountV2)
            .filter(
                CloudAccountV2.id == candidate_uuid,
                CloudAccountV2.organization_id == org_uuid,
            )
            .first()
        )
        if not account:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Cloud account not found in organization.",
            )
        validated_account_uuid = candidate_uuid

    finding_repo = FindingRepository(db)
    findings = finding_repo.get_by_organization(user_org_id)

    incident_repo = IncidentRepository(db)
    incidents = incident_repo.get_by_organization(user_org_id)

    asset_repo = AssetRepository(db)
    assets = asset_repo.get_by_organization(user_org_id)

    if validated_account_uuid is not None:
        assets = [
            a for a in assets if str(getattr(a, "account_id", "")) == str(validated_account_uuid)
        ]
        account_resource_ids = {
            getattr(a, "resource_id", None) for a in assets if getattr(a, "resource_id", None)
        }
        findings = [f for f in findings if getattr(f, "resource_id", None) in account_resource_ids]

    compliance_query = db.query(ComplianceControlResult).filter(
        ComplianceControlResult.organization_id == org_uuid
    )
    if validated_account_uuid is not None:
        compliance_query = compliance_query.filter(
            ComplianceControlResult.cloud_account_id == validated_account_uuid
        )
    compliance = compliance_query.all()

    remediation_plans = (
        db.query(RemediationPlan)
        .filter(RemediationPlan.organization_id == org_uuid)
        .all()
    )

    crit_findings = len(
        [f for f in findings if str(getattr(f.severity, "value", f.severity)).lower() == "critical"]
    )
    high_findings = len(
        [f for f in findings if str(getattr(f.severity, "value", f.severity)).lower() == "high"]
    )
    med_findings = len(
        [f for f in findings if str(getattr(f.severity, "value", f.severity)).lower() == "medium"]
    )
    low_findings = len(
        [f for f in findings if str(getattr(f.severity, "value", f.severity)).lower() == "low"]
    )

    total_assets = len(assets)
    high_risk_assets = len(
        [
            a
            for a in assets
            if bool(getattr(a, "internet_exposed", False))
            or (getattr(a, "importance_score", 0) or 0) >= 70
        ]
    )

    open_incidents = len(
        [i for i in incidents if str(getattr(i.status, "value", i.status)).lower() == "open"]
    )
    investigating_incidents = len(
        [
            i
            for i in incidents
            if str(getattr(i.status, "value", i.status)).lower() == "investigating"
        ]
    )

    open_remediations = len(
        [
            p
            for p in remediation_plans
            if str(getattr(p, "status", "")).upper()
            in {"PENDING_APPROVAL", "APPROVED", "EXECUTING"}
        ]
    )
    verified_remediations = len(
        [
            p
            for p in remediation_plans
            if str(getattr(p, "status", "")).upper() in {"EXECUTED", "VERIFIED"}
        ]
    )

    pass_comp = len([c for c in compliance if str(getattr(c.status, "value", c.status)) == "PASS"])
    fail_comp = len([c for c in compliance if str(getattr(c.status, "value", c.status)) == "FAIL"])
    na_comp = len(
        [c for c in compliance if str(getattr(c.status, "value", c.status)) == "NOT_ASSESSED"]
    )

    coverage_status = "ASSESSED" if (total_assets > 0 or len(compliance) > 0) else "UNASSESSED"

    snapshot = SecurityPostureSnapshot(
        id=uuid.uuid4(),
        organization_id=org_uuid,
        cloud_account_id=validated_account_uuid,
        scan_id=str(uuid.uuid4())[:8],
        coverage_status=coverage_status,
        assets={"total": total_assets, "high_risk": high_risk_assets},
        findings={
            "critical": crit_findings,
            "high": high_findings,
            "medium": med_findings,
            "low": low_findings,
        },
        incidents={"open": open_incidents, "investigating": investigating_incidents},
        attack_paths={"critical": 0, "high": 0},
        remediation={"open": open_remediations, "verified": verified_remediations},
        compliance={"pass": pass_comp, "fail": fail_comp, "not_assessed": na_comp},
    )

    try:
        db.add(snapshot)
        db.flush()

        from ai.services.report_generator import ReportGeneratorService

        reasoner = ReportGeneratorService()
        report_content = await reasoner.generate_report(payload.report_type.value, snapshot.dict())

        report_title = (
            payload.title.strip()
            if payload.title and payload.title.strip()
            else f"{payload.report_type.value.capitalize()} Security Assessment Report"
        )
        new_report = GeneratedReport(
            id=uuid.uuid4(),
            organization_id=org_uuid,
            cloud_account_id=validated_account_uuid,
            snapshot_id=snapshot.id,
            report_type=payload.report_type.value,
            status=ReportStatus.COMPLETED.value,
            title=report_title,
            content=report_content,
        )
        db.add(new_report)
        db.commit()
        db.refresh(new_report)
        return new_report.dict()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to persist generated report for organization %s", user_org_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist generated report.",
        )


@router.get("/library", dependencies=[Depends(require_permission("view_reports"))])
def get_reports_library(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user),
):
    """Retrieve historical assessment reports with tenant isolation."""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    try:
        reports = (
            db.query(GeneratedReport)
            .filter(
                GeneratedReport.organization_id == org_uuid,
                GeneratedReport.is_active == True,
            )
            .order_by(GeneratedReport.created_at.desc())
            .all()
        )
        return {"reports": [r.dict() for r in reports]}
    except SQLAlchemyError:
        logger.exception("Failed to load reports library for organization %s", user_org_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve reports library.",
        )


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_FORMULA_CHARS = ("=", "+", "-", "@")


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection without altering stored DB values."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text[0] in _FORMULA_PREFIXES or text.lstrip(" \t\r\n\v\f").startswith(_FORMULA_CHARS):
        return f"'{text}"
    return text


@router.get("/export", dependencies=[Depends(require_permission("view_reports"))])
def export_findings_report(
    format: str = Query("csv", pattern="^(csv|json)$"),
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user),
):
    """Export findings report as live CSV or JSON stream for the current organization."""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    findings = db.query(DBFinding).filter(DBFinding.organization_id == org_uuid).all()

    if format == "json":
        data = [
            {
                "id": str(f.id),
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "resource_id": f.resource_id,
                "resource_type": f.resource_type,
                "severity": f.severity,
                "status": f.status,
                "cloud_provider": f.cloud_provider,
                "title": f.title,
                "description": f.description,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in findings
        ]
        stream = io.StringIO(json.dumps(data, indent=2))
        return StreamingResponse(
            iter([stream.getvalue()]),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=aegivion_findings_report.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "rule_id",
            "rule_name",
            "resource_id",
            "resource_type",
            "severity",
            "status",
            "cloud_provider",
            "title",
            "created_at",
        ]
    )

    for f in findings:
        writer.writerow(
            [
                _csv_safe(str(f.id)),
                _csv_safe(f.rule_id),
                _csv_safe(f.rule_name),
                _csv_safe(f.resource_id),
                _csv_safe(f.resource_type),
                _csv_safe(f.severity),
                _csv_safe(f.status),
                _csv_safe(f.cloud_provider),
                _csv_safe(f.title),
                _csv_safe(f.created_at.isoformat() if f.created_at else ""),
            ]
        )

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=aegivion_findings_report.csv"},
    )
