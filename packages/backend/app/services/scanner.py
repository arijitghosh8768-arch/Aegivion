from sqlalchemy.orm import Session
from datetime import datetime, timezone
import uuid
from app.models.cloud import CloudAccount, CloudAsset, SecurityGroupAsset, IAMUserAsset, S3BucketAsset, EC2InstanceAsset, CloudProvider, CloudAccountStatus
from app.models.organization import Organization
from security.models.finding import Finding, FindingStatus, FindingSeverity, FindingSource
from app.aws.client import get_aws_session
from app.aws.s3 import discover_s3_buckets
from app.aws.ec2 import discover_ec2_instances
from app.aws.iam import discover_iam_users
from app.aws.rds import discover_rds_instances
from app.aws.security_groups import discover_security_groups

def serialize_datetime(obj):
    if isinstance(obj, dict):
        return {k: serialize_datetime(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [serialize_datetime(i) for i in obj]
    elif hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj

def discover_vpcs(session=None) -> list:
    if session is None:
        return []
    client = session.client("ec2")
    discovered = []
    try:
        resp = client.describe_vpcs()
        for vpc in resp.get("Vpcs", []):
            discovered.append({
                "vpc_id": vpc["VpcId"],
                "cidr_block": vpc["CidrBlock"],
                "is_default": vpc.get("IsDefault", False),
                "region": session.region_name
            })
    except Exception as e:
        print(f"Error listing VPCs: {e}")
    return discovered

def discover_cloudtrail_trails(session=None) -> list:
    if session is None:
        return []
    client = session.client("cloudtrail")
    discovered = []
    try:
        resp = client.describe_trails()
        for trail in resp.get("trailList", []):
            name = trail["Name"]
            arn = trail.get("TrailARN")
            multi_region = trail.get("IsMultiRegionTrail", False)
            
            is_logging = False
            try:
                status = client.get_trail_status(Name=name)
                is_logging = status.get("IsLogging", False)
            except Exception:
                pass
                
            discovered.append({
                "trail_name": name,
                "arn": arn,
                "is_logging": is_logging,
                "multi_region": multi_region,
                "region": session.region_name
            })
    except Exception as e:
        print(f"Error listing CloudTrail trails: {e}")
    return discovered

def _run_async(coro):
    import asyncio
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    if loop.is_running():
        import nest_asyncio
        nest_asyncio.apply()
    return loop.run_until_complete(coro)


def run_cloud_scan(
    db: Session,
    account_id: str = None,
    organization_id: str = None,
) -> dict:
    """
    Tenant-isolated cloud scan delegating discovery/account-mapping to AWSCloudSync
    and rule evaluation/persistence to DetectionPipeline + ComplianceSync.
    Never performs unscoped deletions or cross-organization queries.
    """
    from app.cloud.aws.sync import AWSCloudSync
    from app.models.cloud_account import CloudAccountV2
    from app.services.compliance_sync import sync_compliance_from_findings
    from security.pipeline.detection_pipeline import DetectionPipeline

    if not organization_id and not account_id:
        raise ValueError("organization_id is required for tenant-isolated cloud scan.")

    org_uuid = None
    if organization_id is not None:
        try:
            org_uuid = uuid.UUID(str(organization_id))
        except ValueError as exc:
            raise ValueError(f"Invalid organization_id format: {organization_id}") from exc

    account = None
    if account_id is not None:
        try:
            acc_uuid = uuid.UUID(str(account_id))
        except ValueError as exc:
            raise ValueError(f"Invalid account_id format: {account_id}") from exc
        query = db.query(CloudAccount).filter(CloudAccount.id == acc_uuid)
        if org_uuid is not None:
            query = query.filter(CloudAccount.organization_id == org_uuid)
        account = query.first()
        if account is None:
            return {
                "success": False,
                "detection_status": "rules_not_executed",
                "reason": "account_not_found_for_organization",
                "rules_executed": 0,
                "scanned_assets_count": 0,
                "findings_generated": 0,
                "findings_persisted": 0,
                "findings_count": 0,
                "persistence_failed": False,
            }
        if org_uuid is None:
            org_uuid = account.organization_id
    else:
        account = (
            db.query(CloudAccount)
            .filter(CloudAccount.organization_id == org_uuid)
            .order_by(CloudAccount.created_at.asc())
            .first()
        )

    if account is None:
        return {
            "success": True,
            "detection_status": "rules_not_executed",
            "reason": "no_cloud_account",
            "rules_executed": 0,
            "scanned_assets_count": 0,
            "findings_generated": 0,
            "findings_persisted": 0,
            "findings_count": 0,
            "persistence_failed": False,
        }

    sync_worker = AWSCloudSync(
        organization_id=str(org_uuid),
        cloud_account_id=str(account.id),
        aws_access_key=account.aws_access_key_id,
        aws_secret_key=account.aws_secret_access_key,
        default_region=account.aws_region or "ap-south-1",
        role_arn=getattr(account, "role_arn", None),
        external_id=getattr(account, "external_id", None),
        db=db,
    )

    sync_ok = sync_worker.run_sync()
    if not sync_ok or sync_worker.session is None:
        return {
            "success": False,
            "detection_status": "rules_not_executed",
            "reason": sync_worker.last_error_code or "aws_sync_failed",
            "error": sync_worker.last_error,
            "rules_executed": 0,
            "scanned_assets_count": 0,
            "findings_generated": 0,
            "findings_persisted": 0,
            "findings_count": 0,
            "persistence_failed": False,
        }

    normalized_assets = list(sync_worker.last_normalized_assets or [])
    pipeline = DetectionPipeline(db=db)
    loaded_rules = pipeline._load_rules()
    rules_count = len(loaded_rules)

    if rules_count == 0 or len(normalized_assets) == 0:
        return {
            "success": True,
            "detection_status": "rules_not_executed",
            "reason": "no_rules_loaded" if rules_count == 0 else "no_assets_discovered",
            "rules_executed": 0,
            "scanned_assets_count": len(normalized_assets),
            "findings_generated": 0,
            "findings_persisted": 0,
            "findings_count": 0,
            "persistence_failed": False,
        }

    scan_id = str(uuid.uuid4())
    pipeline_result = _run_async(
        pipeline.process_assets(scan_id, normalized_assets, organization_id=str(org_uuid))
    )

    total_persisted = pipeline_result.findings_generated + pipeline_result.findings_updated
    has_errors = bool(pipeline_result.errors)

    if has_errors and total_persisted == 0:
        detection_status = "findings_persistence_failed"
        persistence_failed = True
        success = False
    elif has_errors and total_persisted > 0:
        detection_status = "partial_persistence_failure"
        persistence_failed = True
        success = False
    elif total_persisted == 0:
        detection_status = "rules_executed_zero_matches"
        persistence_failed = False
        success = True
    else:
        detection_status = "findings_persisted"
        persistence_failed = False
        success = True

    if not persistence_failed:
        v2_account = (
            db.query(CloudAccountV2)
            .filter(
                CloudAccountV2.organization_id == org_uuid,
                CloudAccountV2.provider == "aws",
                CloudAccountV2.connection_status != "pending",
            )
            .first()
        )
        evaluated_types = {
            str(a.get("type") or a.get("resource_type") or "").lower()
            for a in normalized_assets
            if (a.get("type") or a.get("resource_type"))
        }
        sync_compliance_from_findings(
            db=db,
            organization_id=str(org_uuid),
            cloud_account_id=str(v2_account.id) if v2_account else None,
            scan_id=scan_id,
            evaluated_resource_types=evaluated_types,
        )

    return {
        "success": success,
        "detection_status": detection_status,
        "rules_executed": rules_count,
        "scanned_assets_count": len(normalized_assets),
        "findings_generated": pipeline_result.findings_generated,
        "findings_updated": pipeline_result.findings_updated,
        "findings_persisted": total_persisted,
        "findings_count": total_persisted,
        "persistence_failed": persistence_failed,
        "errors": pipeline_result.errors,
    }
