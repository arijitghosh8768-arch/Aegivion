from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Dict, Any, List, Optional
import uuid
from datetime import datetime

from app.database import get_db
from app.core.rate_limit import limiter
from app.models.cloud import ScanJob, ScanStatus, CloudAsset, CloudAccount
from app.models.finding import Finding
from app.cloud.aws.scan.orchestrator import ScanOrchestrator
from security.engine.risk_engine import ContextualRiskEngine
from app.core.security import get_current_user
from app.core.tenant import get_current_organization
from app.api.deps import require_permission
from app.models.cloud_account import CloudAccountV2

router = APIRouter()

class ScanRequest(BaseModel):
    cloud_account_id: str
    region: Optional[str] = 'ap-south-1'

class ScanResponse(BaseModel):
    scan_id: str
    status: str
    message: str

@router.post("/scans/start", response_model=ScanResponse, dependencies=[Depends(require_permission("manage_assets"))])
@limiter.limit("3/minute")
async def start_scan(
    request: Request,
    scan_req: ScanRequest,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Start a full AWS security scan in the background"""
    user_org_id = get_current_organization(current_user, db)
    try:
        acc_uuid = uuid.UUID(str(scan_req.cloud_account_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid cloud account ID format")

    account = db.query(CloudAccount).filter(
        CloudAccount.id == acc_uuid,
        CloudAccount.organization_id == user_org_id,
    ).first()
    if not account:
        raise HTTPException(status_code=404, detail="Cloud account not found for this organization")

    orchestrator = ScanOrchestrator(
        cloud_account_id=str(account.id),
        organization_id=str(user_org_id),
    )

    result = await orchestrator.start_scan()

    return ScanResponse(
        scan_id=result["scan_id"],
        status="queued",
        message="Scan started successfully"
    )

@router.get("/scans/{scan_id}")
async def get_scan_status(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user),
):
    """Get status of a tenant-scoped scan job"""
    user_org_id = get_current_organization(current_user, db)
    try:
        scan_uuid = uuid.UUID(str(scan_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan ID format")

    scan = db.query(ScanJob).filter(
        ScanJob.id == scan_uuid,
        ScanJob.organization_id == user_org_id,
    ).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found")

    return {
        "scan_id": str(scan.id),
        "status": scan.status.value if hasattr(scan.status, "value") else str(scan.status),
        "assets_discovered": scan.assets_discovered,
        "findings_generated": scan.findings_generated,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "collector_status": scan.collector_status,
    }

@router.get("/dashboard/overview")
async def get_dashboard_overview(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user),
):
    """Get tenant-scoped dashboard overview data representing security posture state"""
    user_org_id = get_current_organization(current_user, db)

    # Resolve tenant account IDs (V1 & V2)
    v1_accounts = db.query(CloudAccount).filter(CloudAccount.organization_id == user_org_id).all()
    v2_accounts = db.query(CloudAccountV2).filter(CloudAccountV2.organization_id == user_org_id).all()
    account_ids = list({a.id for a in v1_accounts} | {a.id for a in v2_accounts})

    assets_db = (
        db.query(CloudAsset).filter(CloudAsset.account_id.in_(account_ids)).all()
        if account_ids
        else []
    )
    total_assets = len(assets_db)

    all_findings = db.query(Finding).filter(Finding.organization_id == user_org_id).all()
    critical_findings = sum(1 for f in all_findings if str(getattr(f, "severity", "")).lower() == "critical")
    high_findings = sum(1 for f in all_findings if str(getattr(f, "severity", "")).lower() == "high")
    resolved_findings = sum(1 for f in all_findings if str(getattr(f, "status", "")).lower() == "resolved")

    latest_scan = (
        db.query(ScanJob)
        .filter(ScanJob.organization_id == user_org_id)
        .order_by(ScanJob.started_at.desc())
        .first()
    )
    last_scan_str = (
        latest_scan.completed_at.strftime("%Y-%m-%d %H:%M:%S")
        if (latest_scan and latest_scan.completed_at)
        else "Never"
    )

    accounts = [{"id": str(acc.id), "name": acc.name} for acc in v1_accounts]

    top_risky_assets = []
    for asset in assets_db[:5]:
        asset_findings = [f for f in all_findings if getattr(f, "resource_id", None) == asset.resource_id]
        max_score = max([float(f.risk_score or 0) for f in asset_findings]) if asset_findings else 0
        top_risky_assets.append({
            "asset_id": asset.resource_id,
            "name": asset.name,
            "provider": asset.provider.value if hasattr(asset.provider, "value") else str(asset.provider),
            "type": asset.type,
            "risk_score": max_score,
        })

    overall_risk = (
        int(sum(a["risk_score"] for a in top_risky_assets) / len(top_risky_assets))
        if top_risky_assets
        else 0
    )

    return {
        "overall_risk": overall_risk,
        "total_assets": total_assets,
        "critical_findings": critical_findings,
        "high_findings": high_findings,
        "resolved_findings": resolved_findings,
        "top_risky_assets": top_risky_assets,
        "trend_data": [],
        "last_scan": last_scan_str,
        "accounts": accounts,
    }
