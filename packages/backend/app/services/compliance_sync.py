import os
import yaml
import uuid
import logging
from typing import List, Dict, Any, Optional, Set
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.compliance import ComplianceControlResult, ComplianceStatus
from app.models.finding import Finding
from app.repositories.asset_repository import AssetRepository

logger = logging.getLogger(__name__)

DEFAULT_MAPPINGS_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "security", "rules", "compliance_mappings.yaml")
)

def load_compliance_mappings(filepath: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load rule_id -> compliance control definitions from YAML"""
    path = filepath or DEFAULT_MAPPINGS_FILE
    if not os.path.exists(path):
        # Fallback relative search
        alt_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "compliance_mappings.yaml"))
        if os.path.exists(alt_path):
            path = alt_path
        else:
            logger.warning(f"Compliance mappings file not found at {path}")
            return {}

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
            return data.get("mappings", {})
    except Exception as e:
        logger.error(f"Failed to load compliance mappings from {path}: {e}")
        return {}

def _normalize_asset_category(raw_type: Optional[str]) -> Optional[str]:
    if not raw_type:
        return None
    t = str(raw_type).lower().strip()
    if t.startswith("aws_"):
        t = t[4:]
    if t in ("s3", "s3_bucket"):
        return "s3"
    if t in ("security_group", "security_groups", "securitygroup"):
        return "security_group"
    if t in ("iam", "iam_user", "iam_role"):
        return "iam"
    if t in ("rds", "rds_instance"):
        return "rds"
    if t in ("ec2", "ec2_instance"):
        return "ec2"
    return t


def _required_categories_for_rules(rule_ids: List[str]) -> Set[str]:
    cats: Set[str] = set()
    for rid in rule_ids:
        upper = str(rid).upper()
        if upper.startswith("AWS-S3-") or "S3" in upper:
            cats.add("s3")
        elif upper.startswith("AWS-SG-") or "SSH" in upper or "RDP" in upper:
            cats.add("security_group")
        elif upper.startswith("AWS-IAM-") or "IAM" in upper:
            cats.add("iam")
        elif upper.startswith("AWS-RDS-") or "RDS" in upper:
            cats.add("rds")
        elif upper.startswith("AWS-EC2-") or "EC2" in upper:
            cats.add("ec2")
    return cats


def sync_compliance_from_findings(
    db: Session,
    organization_id: str,
    cloud_account_id: Optional[str] = None,
    scan_id: Optional[str] = None,
    mappings_file: Optional[str] = None,
    evaluated_resource_types: Optional[Set[str]] = None,
) -> int:
    """
    Sync compliance controls from active findings and evaluated assets for an organization.
    - If any finding matching the control is OPEN, status is FAIL.
    - If no open finding exists AND the required resource type was evaluated (via persisted
      CloudAsset, evaluated_resource_types, or prior/resolved Findings), status is PASS.
    - If the required resource type was NOT evaluated, status is NOT_ASSESSED.
    """
    mappings = load_compliance_mappings(mappings_file)
    if not mappings:
        return 0

    evaluated_categories: Set[str] = set()
    for rt in evaluated_resource_types or set():
        cat = _normalize_asset_category(rt)
        if cat:
            evaluated_categories.add(cat)
    try:
        org_assets = AssetRepository(db).get_by_organization(organization_id)
        for asset in org_assets:
            cat = _normalize_asset_category(getattr(asset, "type", None))
            if cat:
                evaluated_categories.add(cat)
    except Exception:
        pass

    now_utc = datetime.now(timezone.utc)
    updated_or_created = 0

    # Group mappings by framework_id and control_code
    # A single control_code may be triggered by multiple rule_ids
    control_to_rules: Dict[tuple, Dict[str, Any]] = {}
    for rule_id, meta in mappings.items():
        framework_id = meta.get("framework_id", "CIS_AWS_v3")
        control_code = meta.get("control_code")
        if not control_code:
            continue
        key = (framework_id, control_code)
        if key not in control_to_rules:
            control_to_rules[key] = {
                "framework_id": framework_id,
                "control_code": control_code,
                "title": meta.get("title", f"Compliance Control {control_code}"),
                "description": meta.get("description", ""),
                "category": meta.get("category", "General"),
                "severity": meta.get("severity", "high"),
                "rule_ids": []
            }
        control_to_rules[key]["rule_ids"].append(rule_id)

    # For each control, check findings in DB
    for (framework_id, control_code), ctrl_info in control_to_rules.items():
        rule_ids = ctrl_info["rule_ids"]

        # Fetch findings for these rules in this organization
        findings = db.query(Finding).filter(
            Finding.organization_id == organization_id,
            Finding.rule_id.in_(rule_ids)
        ).all()

        open_findings = [
            f for f in findings
            if str(f.status).lower() in ("open", "reopened", "in_progress")
        ]

        if open_findings:
            new_status = ComplianceStatus.FAIL.value
            affected_resources = list(set([f.resource_id for f in open_findings]))
            finding_refs = [str(f.id) for f in open_findings]
            evidence_refs = [f.fingerprint for f in open_findings if f.fingerprint]
        else:
            required_cats = _required_categories_for_rules(rule_ids)
            was_evaluated = bool(findings) or (
                bool(required_cats) and bool(required_cats & evaluated_categories)
            )
            new_status = ComplianceStatus.PASS.value if was_evaluated else ComplianceStatus.NOT_ASSESSED.value
            affected_resources = []
            finding_refs = []
            evidence_refs = []

        # Upsert in PostgreSQL compliance_results
        existing = db.query(ComplianceControlResult).filter(
            ComplianceControlResult.organization_id == organization_id,
            ComplianceControlResult.control_code == control_code,
            ComplianceControlResult.framework_id == framework_id
        ).first()

        if existing:
            existing.status = new_status
            existing.affected_resources = affected_resources
            existing.finding_refs = finding_refs
            existing.evidence_refs = evidence_refs
            existing.assessed_at = now_utc
            existing.scan_id = scan_id or existing.scan_id
            existing.updated_at = now_utc
            if cloud_account_id:
                existing.cloud_account_id = cloud_account_id
            updated_or_created += 1
        else:
            new_record = ComplianceControlResult(
                id=uuid.uuid4(),
                organization_id=organization_id,
                cloud_account_id=cloud_account_id,
                control_code=control_code,
                framework_id=framework_id,
                title=ctrl_info["title"],
                description=ctrl_info["description"],
                category=ctrl_info["category"],
                severity=ctrl_info["severity"],
                status=new_status,
                affected_resources=affected_resources,
                evidence_refs=evidence_refs,
                finding_refs=finding_refs,
                assessed_at=now_utc,
                scan_id=scan_id
            )
            db.add(new_record)
            updated_or_created += 1

    db.commit()
    return updated_or_created

