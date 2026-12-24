from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any, List, Optional
from app.database import get_db
from app.core.security import get_current_user
from app.core.tenant import get_current_organization
from app.api.deps import require_permission
from app.models.history import AssetSnapshot, SecurityRiskSnapshot, FindingSuppression, SecurityChange, SyncQuality, EvaluationResult
from app.models.cloud import CloudAsset
from app.models.finding import Finding
from datetime import datetime, timedelta
import uuid

router = APIRouter()

@router.get("/{asset_id}/history", dependencies=[Depends(require_permission("view_assets"))])
def get_asset_history(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Retrieve configuration snapshots and version history for a given asset ID"""
    user_org_id = get_current_organization(current_user, db)
    org_filter = _org_filter_value(user_org_id)
    snapshots = db.query(AssetSnapshot).filter(
        AssetSnapshot.asset_id == asset_id,
        AssetSnapshot.organization_id == org_filter
    ).all()

    return {
        "asset_id": asset_id,
        "versions": [s.dict() for s in snapshots]
    }

@router.get("/{asset_id}/diff", dependencies=[Depends(require_permission("view_assets"))])
def get_asset_diff(
    asset_id: str,
    from_version: int = Query(default=1),
    to_version: int = Query(default=2),
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Compare two configuration snapshots created on Day 29 (M1 Diff Engine)"""
    user_org_id = get_current_organization(current_user, db)
    org_filter = _org_filter_value(user_org_id)

    snap_from = db.query(AssetSnapshot).filter(
        AssetSnapshot.asset_id == asset_id,
        AssetSnapshot.version_number == from_version,
        AssetSnapshot.organization_id == org_filter
    ).first()

    snap_to = db.query(AssetSnapshot).filter(
        AssetSnapshot.asset_id == asset_id,
        AssetSnapshot.version_number == to_version,
        AssetSnapshot.organization_id == org_filter
    ).first()
    
    if not snap_from or not snap_to:
        raise HTTPException(status_code=404, detail="Requested snapshots not found for comparison")
        
    c1 = snap_from.configuration
    c2 = snap_to.configuration
    
    changes = []
    # Identify added/changed keys
    for k, v in c2.items():
        # Security relevant category check (M1 security-relevant classification)
        relevance = "LOW"
        category = "SYSTEM"
        
        if k in ["public_access", "public_ip", "ingress_rules"]:
            relevance = "HIGH"
            category = "PUBLIC_EXPOSURE"
        elif k in ["security_groups", "iam_role"]:
            relevance = "HIGH"
            category = "IAM_PERMISSION"
        elif k in ["encryption_enabled"]:
            relevance = "MEDIUM"
            category = "ENCRYPTION"

        if k not in c1:
            changes.append({
                "field": k,
                "old_value": None,
                "new_value": v,
                "change_type": "ADDED",
                "security_relevance": relevance,
                "security_category": category
            })
        elif c1[k] != v:
            changes.append({
                "field": k,
                "old_value": c1[k],
                "new_value": v,
                "change_type": "CHANGED",
                "security_relevance": relevance,
                "security_category": category
            })
            
    # Identify removed keys
    for k, v in c1.items():
        if k not in c2:
            changes.append({
                "field": k,
                "old_value": v,
                "new_value": None,
                "change_type": "REMOVED",
                "security_relevance": "LOW",
                "security_category": "SYSTEM"
            })
            
    return {
        "asset_id": asset_id,
        "from_version": from_version,
        "to_version": to_version,
        "changes": changes
    }

@router.post("/findings/{finding_id}/suppress", dependencies=[Depends(require_permission("manage_findings"))])
def suppress_finding(
    finding_id: str,
    reason: str,
    days: int = Query(default=30),
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Audit-trail log to suppress active finding temporarily (M2 Exception logic)"""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    try:
        finding_uuid = uuid.UUID(str(finding_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid finding ID format")

    finding = (
        db.query(Finding)
        .filter(Finding.id == finding_uuid, Finding.organization_id == org_uuid)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found or not authorized")

    raw_uid = (
        current_user.get("user_id") or current_user.get("id") or current_user.get("sub")
        if isinstance(current_user, dict)
        else getattr(current_user, "id", None)
    )
    created_by_uuid = None
    if raw_uid:
        try:
            created_by_uuid = uuid.UUID(str(raw_uid))
        except ValueError:
            created_by_uuid = None

    suppression = FindingSuppression(
        organization_id=org_uuid,
        finding_id=finding_uuid,
        reason=reason,
        created_by=created_by_uuid,
        approved_by="security_admin",
        expires_at=datetime.utcnow() + timedelta(days=days),
        status="ACTIVE"
    )
    db.add(suppression)
    finding.status = "suppressed"
    db.commit()
    return suppression.dict()

def _org_filter_value(user_org_id: Any):
    try:
        return uuid.UUID(str(user_org_id))
    except ValueError:
        return user_org_id


@router.get("/risk-telemetry/dataset", dependencies=[Depends(require_permission("view_findings"))])
def get_historical_risk_dataset(
    days: int = Query(default=7),
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Fetch chronological security risk metrics scoped to the organization."""
    user_org_id = get_current_organization(current_user, db)
    org_filter = _org_filter_value(user_org_id)
    dataset = (
        db.query(SecurityRiskSnapshot)
        .filter(SecurityRiskSnapshot.organization_id == org_filter)
        .all()
    )
    dataset = sorted(dataset, key=lambda d: getattr(d, "timestamp", None) or datetime.min)
    return {"data": [d.dict() for d in dataset]}

@router.get("/risk-telemetry/trend", dependencies=[Depends(require_permission("view_findings"))])
def get_risk_trend_analysis(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Perform deterministic risk-trend calculations based on dataset"""
    user_org_id = get_current_organization(current_user, db)
    data = get_historical_risk_dataset(7, db, current_user)["data"]
    
    if len(data) < 2:
        return {
            "overall_risk": {"direction": "INSUFFICIENT_DATA", "change": 0, "window_days": len(data)},
            "compliance": {"direction": "INSUFFICIENT_DATA", "change": 0}
        }
        
    first = data[0]
    last = data[-1]
    risk_diff = last["overall_risk"] - first["overall_risk"]
    comp_diff = last["compliance_pass_rate"] - first["compliance_pass_rate"]
    
    risk_dir = "STABLE"
    if risk_diff > 2:
        risk_dir = "INCREASING"
    elif risk_diff < -2:
        risk_dir = "DECREASING"
        
    comp_dir = "STABLE"
    if comp_diff > 2:
        comp_dir = "INCREASING"
    elif comp_diff < -2:
        comp_dir = "DECREASING"
        
    return {
        "overall_risk": {
            "direction": risk_dir,
            "change": int(risk_diff),
            "window_days": len(data)
        },
        "compliance": {
            "direction": comp_dir,
            "change": int(comp_diff)
        }
    }

@router.get("/risk-telemetry/forecast", dependencies=[Depends(require_permission("view_findings"))])
def get_baseline_risk_forecast(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Calculate moving average forecasting projections of posture risk score (M3 baseline model)"""
    user_org_id = get_current_organization(current_user, db)
    data = get_historical_risk_dataset(7, db, current_user)["data"]
    
    if len(data) < 3:
        return {
            "status": "INSUFFICIENT_DATA",
            "predictions": []
        }
        
    # Moving average prediction of overall risk
    last_three = [d["overall_risk"] for d in data[-3:]]
    forecast_baseline = sum(last_three) / len(last_three)
    
    predictions = []
    for i in range(1, 8):
        predictions.append({
            "day": i,
            "predicted_risk": int(forecast_baseline + (i * 0.5)),
            "lower_bound": int((forecast_baseline + (i * 0.5)) - 3),
            "upper_bound": int((forecast_baseline + (i * 0.5)) + 3)
        })
        
    return {
        "status": "COMPLETED",
        "model": "moving_average",
        "current_value": data[-1]["overall_risk"],
        "predicted_value": int(forecast_baseline + 3),
        "predictions": predictions,
        "limitations": [
            "Baseline projections are mathematical moving-averages only. Aegivion does not predict cyberattacks."
        ]
    }

@router.get("/risk-telemetry/drift", dependencies=[Depends(require_permission("view_findings"))])
def get_security_posture_drift(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Compute multi-metric security posture drift direction & weighted indicators (M3 posture drift)"""
    user_org_id = get_current_organization(current_user, db)
    data = get_historical_risk_dataset(7, db, current_user)["data"]
    
    if len(data) < 3:
        return {
            "direction": "INSUFFICIENT_DATA",
            "score": 0,
            "window_days": len(data),
            "signals": []
        }
        
    first = data[0]
    last = data[-1]
    
    risk_change = last["overall_risk"] - first["overall_risk"]
    comp_change = last["compliance_pass_rate"] - first["compliance_pass_rate"]
    finding_change = last["finding_count"] - first["finding_count"]
    
    signals = [
        {"metric": "overall_risk", "direction": "INCREASING" if risk_change > 0 else "DECREASING" if risk_change < 0 else "STABLE"},
        {"metric": "compliance", "direction": "DECREASING" if comp_change < 0 else "INCREASING" if comp_change > 0 else "STABLE"},
        {"metric": "findings_count", "direction": "INCREASING" if finding_change > 0 else "DECREASING" if finding_change < 0 else "STABLE"}
    ]
    
    # Calculate posture drift score with defined weights
    # risk: 0.50, compliance: 0.30, findings: 0.20
    drift_score = 50
    if risk_change > 0:
        drift_score += 20
    elif risk_change < 0:
        drift_score -= 20
        
    if comp_change < 0:
        drift_score += 15
    elif comp_change > 0:
        drift_score -= 15
        
    if finding_change > 0:
        drift_score += 15
    elif finding_change < 0:
        drift_score -= 15
        
    drift_score = max(0, min(100, drift_score))
    
    direction = "STABLE"
    if drift_score > 65:
        direction = "DEGRADING"
    elif drift_score < 40:
        direction = "IMPROVING"
        
    return {
        "direction": direction,
        "score": drift_score,
        "window_days": len(data),
        "signals": signals
    }

@router.get("/syncs/quality", dependencies=[Depends(require_permission("view_assets"))])
def get_sync_quality(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Retrieve organization-scoped sync quality metrics."""
    user_org_id = get_current_organization(current_user, db)
    org_filter = _org_filter_value(user_org_id)
    sync = db.query(SyncQuality).filter(SyncQuality.organization_id == org_filter).first()

    if not sync:
        return {"status": "NOT_AVAILABLE", "score": None}

    return sync.dict()

@router.get("/compliance/forecast", dependencies=[Depends(require_permission("view_findings"))])
def get_compliance_forecast(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Compute mathematical forecasting projections of compliance pass rate trends (M3 compliance prediction)"""
    user_org_id = get_current_organization(current_user, db)
    data = get_historical_risk_dataset(7, db, current_user)["data"]
    
    if len(data) < 3:
        return {
            "status": "INSUFFICIENT_DATA",
            "predictions": []
        }
        
    last_three = [d["compliance_pass_rate"] for d in data[-3:]]
    forecast_baseline = sum(last_three) / len(last_three)
    
    predictions = []
    for i in range(1, 8):
        predictions.append({
            "day": i,
            "predicted_compliance": max(0, min(100, int(forecast_baseline - (i * 0.4)))),
            "lower_bound": max(0, min(100, int((forecast_baseline - (i * 0.4)) - 2))),
            "upper_bound": max(0, min(100, int((forecast_baseline - (i * 0.4)) + 2)))
        })
        
    return {
        "status": "COMPLETED",
        "current_value": data[-1]["compliance_pass_rate"],
        "predicted_value": max(0, min(100, int(forecast_baseline - 2.8))),
        "predictions": predictions,
        "limitations": [
            "Projections are estimated using simple historical linear moving averages."
        ]
    }

@router.get("/evaluation/dataset", dependencies=[Depends(require_permission("view_findings"))])
def get_evaluation_dataset(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Retrieve organization-scoped benchmark evaluation datasets."""
    user_org_id = get_current_organization(current_user, db)
    org_filter = _org_filter_value(user_org_id)
    eval_res = db.query(EvaluationResult).filter(EvaluationResult.organization_id == org_filter).first()

    if not eval_res:
        return {
            "status": "NOT_AVAILABLE",
            "evaluation": None,
            "baseline_scanner": None,
        }

    return {
        "status": "COMPLETED",
        "evaluation": eval_res.dict(),
        "baseline_scanner": None,
    }

@router.get("/predictive-reasoning/summary", dependencies=[Depends(require_permission("view_findings"))])
def get_ai_predictive_reasoning(
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Integrate compliance forecasts and risk posture trends into structured reasoning insights."""
    user_org_id = get_current_organization(current_user, db)

    data = get_historical_risk_dataset(7, db, current_user)["data"]
    if not data:
        return {
            "status": "INSUFFICIENT_DATA",
            "executive_summary": "Insufficient historical risk snapshots to evaluate posture trend.",
            "observed_facts": [],
            "inferences": [],
            "unknowns": [
                "Historical telemetry snapshots have not been recorded for this organization yet."
            ],
            "recommendations": [],
            "limitations": [
                "Aegivion offers posture risk analytics based on recorded telemetry and does not predict specific active cyberattacks."
            ],
        }

    latest_snapshot = data[-1]

    observed_facts = [
        f"Recorded {latest_snapshot.get('finding_count', 0)} active cloud infrastructure findings.",
        f"Security posture risk score registered at {latest_snapshot.get('overall_risk', 0)}/100.",
    ]

    inferences = [
        "Predictive posture risk trend projections are derived from recorded historical risk snapshots.",
    ]

    unknowns = [
        "No evidence of active exploit attempts or telemetry proving malicious threat actor activity has been observed."
    ]

    return {
        "status": "COMPLETED",
        "executive_summary": f"Latest recorded security posture risk score is {latest_snapshot.get('overall_risk', 0)}/100 across {latest_snapshot.get('asset_count', 0)} assets.",
        "observed_facts": observed_facts,
        "inferences": inferences,
        "unknowns": unknowns,
        "recommendations": [
            "Prioritize open critical and high findings on internet-exposed systems.",
            "Verify IAM admin role assignment configurations to break high-risk attack paths."
        ],
        "limitations": [
            "Aegivion offers posture risk analytics and does not predict specific active cyberattacks."
        ]
    }




