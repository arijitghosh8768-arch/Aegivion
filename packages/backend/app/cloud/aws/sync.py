import asyncio
import inspect
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

from app.cloud.aws.client import AWSSessionError, get_aws_session
from app.cloud.aws.collectors.ec2 import EC2Collector
from app.cloud.aws.collectors.iam import IAMCollector
from app.cloud.aws.collectors.rds import RDSCollector
from app.cloud.aws.collectors.s3 import S3Collector
from app.cloud.aws.collectors.security_groups import SecurityGroupCollector
from app.cloud.aws.collectors.vpc import VPCCollector
from app.database.supabase_client import supabase

logger = logging.getLogger(__name__)


class AWSCloudSync:
    """
    Real-Data AWS Sync Pipeline.
    Connects to AWS, extracts resources, normalizes them, and persists to PostgreSQL/Supabase.
    """

    def __init__(
        self,
        organization_id: str,
        cloud_account_id: str,
        aws_access_key: Optional[str] = None,
        aws_secret_key: Optional[str] = None,
        default_region: str = "ap-south-1",
        role_arn: Optional[str] = None,
        external_id: Optional[str] = None,
        db=None,
    ):
        self.organization_id = str(organization_id)
        self.cloud_account_id = str(cloud_account_id)
        self.region = default_region or "ap-south-1"
        self.role_arn = role_arn
        self.external_id = external_id
        self.db = db
        self.last_error: Optional[str] = None
        self.last_error_code: Optional[str] = None
        self.last_assets_discovered: int = 0
        self.per_service_counts: Dict[str, int] = {}
        self.verified_identity: Optional[Dict[str, Any]] = None

        try:
            self.session = get_aws_session(
                aws_access_key_id=aws_access_key,
                aws_secret_access_key=aws_secret_key,
                region_name=self.region,
                role_arn=role_arn,
                external_id=external_id,
                raise_on_error=True,
            )
            if self.session is not None:
                sts = self.session.client("sts")
                ident = sts.get_caller_identity()
                self.verified_identity = {
                    "account_id": ident.get("Account"),
                    "arn": ident.get("Arn"),
                }
        except AWSSessionError as err:
            self.session = None
            self.last_error = err.message
            self.last_error_code = err.code
        except Exception:
            self.session = None
            self.last_error = "Failed to initialize AWS session for discovery."
            self.last_error_code = "AWS_SESSION_INIT_ERROR"

        self.collectors = (
            [
                EC2Collector(self.session, self.region),
                S3Collector(self.session, self.region),
                IAMCollector(self.session, self.region),
                VPCCollector(self.session, self.region),
                SecurityGroupCollector(self.session, self.region),
                RDSCollector(self.session, self.region),
            ]
            if self.session is not None
            else []
        )

    def _update_account_status(
        self,
        *,
        status: str,
        last_error: Optional[str] = None,
        last_success: bool = False,
    ) -> None:
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        # 1. Update Supabase PostgREST cloud_accounts (best-effort)
        try:
            payload: Dict[str, Any] = {
                "status": status,
                "last_sync_at": now_iso,
                "last_error": last_error,
            }
            if last_success:
                payload["last_success_at"] = now_iso
            supabase.table("cloud_accounts").update(payload).eq("id", self.cloud_account_id).execute()
        except Exception as exc:
            logger.warning("Supabase status update skipped for account=%s: %s", self.cloud_account_id, type(exc).__name__)

        # 2. Update PostgreSQL CloudAccount & CloudAccountV2
        session = self.db
        own_session = False
        if session is None:
            try:
                from app.database.session import SessionLocal
                session = SessionLocal()
                own_session = True
            except Exception:
                session = None

        if session is not None and hasattr(session, "query"):
            try:
                from app.models.cloud import CloudAccount
                from app.models.cloud_account import CloudAccountV2

                acc_uuid = uuid.UUID(self.cloud_account_id)
                v1 = session.query(CloudAccount).filter(CloudAccount.id == acc_uuid).first()
                if v1:
                    v1.status = status
                    v1.last_sync_at = now_dt
                    v1.last_error = last_error
                    if last_success:
                        v1.last_success_at = now_dt

                v2 = session.query(CloudAccountV2).filter(CloudAccountV2.id == acc_uuid).first()
                if v2:
                    v2.connection_status = "connected" if status == "HEALTHY" else status.lower()
                    v2.last_sync_at = now_dt
                    v2.last_error = last_error

                session.commit()
            except Exception as exc:
                logger.warning("PostgreSQL status update failed for account=%s: %s", self.cloud_account_id, type(exc).__name__)
                try:
                    session.rollback()
                except Exception:
                    pass
            finally:
                if own_session:
                    session.close()

    def run_sync(self) -> bool:
        """Executes the full collection and storage lifecycle with structured diagnostic logging."""
        logger.info(
            "aws_sync_started cloud_account_id=%s organization_id=%s role_arn_present=%s external_id_present=%s",
            self.cloud_account_id,
            self.organization_id,
            bool(self.role_arn),
            bool(self.external_id),
        )

        if self.session is None:
            err_msg = self.last_error or "AWS session is not available."
            err_code = self.last_error_code or "AWS_SESSION_INIT_ERROR"
            logger.error(
                "aws_sync_failed cloud_account_id=%s organization_id=%s error_code=%s detail=%s",
                self.cloud_account_id,
                self.organization_id,
                err_code,
                err_msg,
            )
            self._update_account_status(status="FAILED", last_error=err_msg)
            return False

        logger.info(
            "aws_sync_identity_verified cloud_account_id=%s organization_id=%s account_id=%s caller_arn=%s",
            self.cloud_account_id,
            self.organization_id,
            (self.verified_identity or {}).get("account_id"),
            (self.verified_identity or {}).get("arn"),
        )

        self._update_account_status(status="SYNCING", last_error=None)

        try:
            total_assets = 0
            self.per_service_counts = {}
            all_normalized: List[Dict[str, Any]] = []

            for collector in self.collectors:
                rtype = getattr(
                    collector,
                    "resource_type",
                    collector.__class__.__name__.replace("Collector", "").lower(),
                )
                logger.info(
                    "aws_discovery_stage_start cloud_account_id=%s service=%s region=%s",
                    self.cloud_account_id,
                    rtype,
                    self.region,
                )
                raw_resources = collector.collect()
                if inspect.isawaitable(raw_resources):
                    try:
                        loop = asyncio.get_event_loop()
                    except RuntimeError:
                        loop = asyncio.new_event_loop()
                        asyncio.set_event_loop(loop)
                    if loop.is_running():
                        import nest_asyncio
                        nest_asyncio.apply()
                    raw_resources = loop.run_until_complete(raw_resources)

                raw_list = list(raw_resources or [])
                normalized_assets = [self._normalize(r, rtype) for r in raw_list]
                self.per_service_counts[rtype] = len(normalized_assets)
                all_normalized.extend(normalized_assets)
                total_assets += len(normalized_assets)
                logger.info(
                    "aws_discovery_stage_complete cloud_account_id=%s service=%s count=%d",
                    self.cloud_account_id,
                    rtype,
                    len(normalized_assets),
                )

            persisted_count = self._persist_assets(all_normalized)
            self.last_assets_discovered = total_assets

            logger.info(
                "aws_sync_db_persisted cloud_account_id=%s organization_id=%s discovered=%d persisted=%d per_service=%s",
                self.cloud_account_id,
                self.organization_id,
                total_assets,
                persisted_count,
                self.per_service_counts,
            )

            self._update_account_status(status="HEALTHY", last_error=None, last_success=True)
            logger.info(
                "aws_sync_completed cloud_account_id=%s organization_id=%s status=HEALTHY total_assets=%d",
                self.cloud_account_id,
                self.organization_id,
                total_assets,
            )
            return True

        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                self.last_error_code = "DISCOVERY_PERMISSION_DENIED"
                self.last_error = "Discovery permission denied (DISCOVERY_PERMISSION_DENIED). Ensure the IAM role has read-only permissions for EC2, S3, IAM, VPC, Security Groups, and RDS."
            else:
                self.last_error_code = code or "AWS_DISCOVERY_ERROR"
                self.last_error = f"AWS discovery failed ({self.last_error_code})."
            logger.error(
                "aws_sync_failed cloud_account_id=%s organization_id=%s error_code=%s detail=%s",
                self.cloud_account_id,
                self.organization_id,
                self.last_error_code,
                self.last_error,
            )
            self._update_account_status(status="FAILED", last_error=self.last_error)
            return False

        except Exception as exc:
            err_str = str(exc)
            if "AccessDenied" in err_str or "UnauthorizedOperation" in err_str:
                self.last_error_code = "DISCOVERY_PERMISSION_DENIED"
                self.last_error = "Discovery permission denied (DISCOVERY_PERMISSION_DENIED). Ensure the IAM role has read-only permissions for EC2, S3, IAM, VPC, Security Groups, and RDS."
            elif "SQL" in err_str or "column" in err_str or "relation" in err_str or "IntegrityError" in type(exc).__name__:
                self.last_error_code = "DB_PERSISTENCE_ERROR"
                self.last_error = f"Database persistence failed during AWS sync ({type(exc).__name__})."
            else:
                self.last_error_code = "AWS_DISCOVERY_ERROR"
                self.last_error = f"AWS sync failed ({type(exc).__name__})."

            logger.error(
                "aws_sync_failed cloud_account_id=%s organization_id=%s error_code=%s detail=%s",
                self.cloud_account_id,
                self.organization_id,
                self.last_error_code,
                self.last_error,
            )
            self._update_account_status(status="FAILED", last_error=self.last_error)
            return False

    def _normalize(self, raw_resource: Dict[str, Any], resource_type: str) -> Dict[str, Any]:
        """Converts AWS-specific shapes into the standard Aegivion CloudAsset schema."""
        if "asset_id" in raw_resource:
            return {
                "organization_id": self.organization_id,
                "cloud_account_id": self.cloud_account_id,
                "provider": "AWS",
                "resource_id": raw_resource["asset_id"],
                "type": str(resource_type).lower(),
                "name": raw_resource.get("name") or raw_resource["asset_id"],
                "region": raw_resource.get("region") or self.region,
                "status": raw_resource.get("status", "ACTIVE"),
                "metadata_json": raw_resource.get("configuration", raw_resource),
                "internet_exposed": bool(raw_resource.get("internet_exposed", False)),
                "relationships": raw_resource.get("relationships", []),
            }

        provider_id = (
            raw_resource.get("InstanceId")
            or raw_resource.get("BucketName")
            or raw_resource.get("RoleName")
            or raw_resource.get("Id")
            or f"unknown-{int(time.time())}"
        )

        name = raw_resource.get("BucketName") or raw_resource.get("RoleName")
        if not name and "Tags" in raw_resource:
            name = next((t["Value"] for t in raw_resource.get("Tags", []) if t["Key"] == "Name"), provider_id)

        return {
            "organization_id": self.organization_id,
            "cloud_account_id": self.cloud_account_id,
            "provider": "AWS",
            "resource_id": provider_id,
            "type": str(resource_type).lower(),
            "name": name or provider_id,
            "region": self.region,
            "status": raw_resource.get("State", {}).get("Name", "ACTIVE").upper(),
            "metadata_json": raw_resource,
            "internet_exposed": False,
            "relationships": [],
        }

    def _persist_assets(self, assets: List[Dict[str, Any]]) -> int:
        """
        Persist discovered assets and relationships to PostgreSQL CloudAsset & AssetRelationship
        using the exact schema columns (no non-existent cloud_assets.version/configuration columns).
        """
        if not assets:
            return 0

        session = self.db
        own_session = False
        if session is None:
            from app.database.session import SessionLocal
            session = SessionLocal()
            own_session = True

        persisted = 0
        try:
            from app.models.cloud import CloudAsset, AssetRelationship
            from app.models.cloud_account import CloudAccountV2

            org_uuid = uuid.UUID(self.organization_id)
            acc_uuid: Optional[uuid.UUID] = None
            try:
                candidate = uuid.UUID(self.cloud_account_id)
                v2_match = session.query(CloudAccountV2).filter(CloudAccountV2.id == candidate).first()
                if v2_match:
                    acc_uuid = v2_match.id
            except Exception:
                v2_match = None

            if acc_uuid is None:
                v2_org = (
                    session.query(CloudAccountV2)
                    .filter(
                        CloudAccountV2.organization_id == org_uuid,
                        CloudAccountV2.provider == "aws",
                        CloudAccountV2.connection_status != "pending",
                    )
                    .first()
                )
                if v2_org:
                    acc_uuid = v2_org.id

            now_dt = datetime.now(timezone.utc)
            for asset in assets:
                resource_id = asset.get("resource_id")
                if not resource_id:
                    continue

                existing = (
                    session.query(CloudAsset)
                    .filter(
                        CloudAsset.resource_id == resource_id,
                        CloudAsset.account_id == acc_uuid,
                    )
                    .first()
                    if acc_uuid is not None
                    else session.query(CloudAsset).filter(CloudAsset.resource_id == resource_id).first()
                )

                if existing:
                    existing.name = asset.get("name") or existing.name
                    existing.type = asset.get("type") or existing.type
                    existing.region = asset.get("region") or existing.region
                    existing.provider = "AWS"
                    existing.metadata_json = asset.get("metadata_json") or {}
                    existing.internet_exposed = bool(asset.get("internet_exposed", False))
                    existing.last_seen_at = now_dt
                else:
                    session.add(
                        CloudAsset(
                            id=uuid.uuid4(),
                            account_id=acc_uuid,
                            resource_id=resource_id,
                            name=asset.get("name") or resource_id,
                            type=asset.get("type") or "unknown",
                            region=asset.get("region") or self.region,
                            provider="AWS",
                            metadata_json=asset.get("metadata_json") or {},
                            internet_exposed=bool(asset.get("internet_exposed", False)),
                            last_seen_at=now_dt,
                        )
                    )
                persisted += 1

                for rel in asset.get("relationships") or []:
                    if isinstance(rel, dict) and rel.get("target_id"):
                        target_id = str(rel["target_id"])
                        rel_type = str(rel.get("type") or "CONNECTED_TO")
                        existing_rel = (
                            session.query(AssetRelationship)
                            .filter(
                                AssetRelationship.organization_id == org_uuid,
                                AssetRelationship.source_asset_id == resource_id,
                                AssetRelationship.target_asset_id == target_id,
                                AssetRelationship.relationship_type == rel_type,
                            )
                            .first()
                        )
                        if not existing_rel:
                            session.add(
                                AssetRelationship(
                                    id=uuid.uuid4(),
                                    organization_id=org_uuid,
                                    cloud_account_id=acc_uuid,
                                    source_asset_id=resource_id,
                                    target_asset_id=target_id,
                                    relationship_type=rel_type,
                                )
                            )

            session.commit()
            return persisted
        except Exception:
            try:
                session.rollback()
            except Exception:
                pass
            raise
        finally:
            if own_session:
                session.close()
