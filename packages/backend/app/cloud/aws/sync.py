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

from app.cloud.aws import client as aws_client
from app.cloud.aws.client import AWSSessionError
from app.cloud.aws.collectors.ec2 import EC2Collector
from app.cloud.aws.collectors.iam import IAMCollector
from app.cloud.aws.collectors.rds import RDSCollector
from app.cloud.aws.collectors.s3 import S3Collector
from app.cloud.aws.collectors.security_groups import SecurityGroupCollector
from app.cloud.aws.collectors.vpc import VPCCollector
from app.database.supabase_client import supabase
from app.repositories.twin_persistence_repository import TwinPersistenceRepository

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
        preverified_session=None,
        preverified_identity: Optional[Dict[str, Any]] = None,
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
        self.last_normalized_assets: List[Dict[str, Any]] = []
        self.per_service_counts: Dict[str, int] = {}
        self.verified_identity: Optional[Dict[str, Any]] = preverified_identity

        if preverified_session is not None:
            self.session = preverified_session
            if self.verified_identity is None:
                try:
                    sts = self.session.client("sts")
                    ident = sts.get_caller_identity()
                    self.verified_identity = {
                        "account_id": ident.get("Account"),
                        "arn": ident.get("Arn"),
                    }
                except Exception:
                    self.verified_identity = None
        else:
            try:
                self.session = aws_client.get_aws_session(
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

                v2 = (
                    session.query(CloudAccountV2)
                    .filter(
                        CloudAccountV2.id == acc_uuid,
                        CloudAccountV2.connection_status != "pending",
                    )
                    .first()
                )
                if v2 is None:
                    verified_acct_id = (self.verified_identity or {}).get("account_id")
                    if verified_acct_id:
                        try:
                            org_uuid = uuid.UUID(self.organization_id)
                            v2 = (
                                session.query(CloudAccountV2)
                                .filter(
                                    CloudAccountV2.organization_id == org_uuid,
                                    CloudAccountV2.provider == "aws",
                                    CloudAccountV2.account_id == str(verified_acct_id),
                                )
                                .first()
                            )
                        except Exception:
                            v2 = None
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
            self._sync_digital_twin(all_normalized)
            self.last_normalized_assets = all_normalized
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
            elif "CloudAccountV2 mapping" in err_str:
                self.last_error_code = "ACCOUNT_MAPPING_ERROR"
                self.last_error = err_str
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
        """Converts AWS-specific shapes into the standard Aegivion CloudAsset & cross-cloud schema."""
        if "asset_id" in raw_resource:
            norm_type = str(resource_type).lower()
            if norm_type in ("securitygroup", "security_groups"):
                norm_type = "security_group"
            prefixed_type = raw_resource.get("resource_type") or f"aws_{norm_type}"
            if not str(prefixed_type).startswith("aws_"):
                prefixed_type = f"aws_{str(prefixed_type).lower()}"
            region = raw_resource.get("region") or self.region
            config = raw_resource.get("configuration", raw_resource)
            rels = raw_resource.get("relationships", [])
            name = raw_resource.get("name") or raw_resource["asset_id"]
            return {
                "organization_id": self.organization_id,
                "cloud_account_id": self.cloud_account_id,
                "provider": "AWS",
                "resource_id": raw_resource["asset_id"],
                "provider_resource_id": raw_resource["asset_id"],
                "type": norm_type,
                "resource_type": prefixed_type,
                "name": name,
                "region": region,
                "location": region,
                "status": raw_resource.get("status", "ACTIVE"),
                "metadata_json": config,
                "configuration": config,
                "internet_exposed": bool(
                    raw_resource.get("internet_exposed")
                    or (config.get("internet_exposed") if isinstance(config, dict) else False)
                ),
                "relationships": rels,
                "provider_metadata": {"raw": False, "relationships": rels},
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

        prefixed_type = f"aws_{str(resource_type).lower()}"
        return {
            "organization_id": self.organization_id,
            "cloud_account_id": self.cloud_account_id,
            "provider": "AWS",
            "resource_id": provider_id,
            "provider_resource_id": provider_id,
            "type": str(resource_type).lower(),
            "resource_type": prefixed_type,
            "name": name or provider_id,
            "region": self.region,
            "location": self.region,
            "status": raw_resource.get("State", {}).get("Name", "ACTIVE").upper(),
            "metadata_json": raw_resource,
            "configuration": raw_resource,
            "internet_exposed": False,
            "relationships": [],
            "provider_metadata": {"raw": True, "relationships": []},
        }

    def _sync_digital_twin(self, assets: List[Dict[str, Any]]) -> None:
        """Persist Digital Twin identities and relationships via TwinPersistenceRepository."""
        if not assets:
            return
        try:
            twin_repo = TwinPersistenceRepository(supabase, self.organization_id)
            for asset in assets:
                res_id = asset.get("provider_resource_id") or asset.get("resource_id")
                if not res_id:
                    continue
                rtype = str(asset.get("resource_type") or asset.get("type") or "").lower()
                if rtype in ("aws_iam_user", "aws_iam_role", "iam_user", "iam_role"):
                    identity_type = "IAM_USER" if "user" in rtype else "IAM_ROLE"
                    twin_repo.upsert_identity(
                        self.organization_id,
                        {
                            "account_id": self.cloud_account_id,
                            "provider": "aws",
                            "native_id": res_id,
                            "identity_type": identity_type,
                            "name": asset.get("name"),
                            "status": "ACTIVE",
                            "metadata": asset.get("configuration", asset.get("metadata_json", {})),
                        },
                    )
                rels = (asset.get("provider_metadata") or {}).get("relationships") or asset.get("relationships") or []
                if rels:
                    twin_repo.replace_asset_relationships(self.organization_id, res_id, rels)
        except Exception as exc:
            logger.warning("Digital Twin sync skipped for account=%s: %s", self.cloud_account_id, type(exc).__name__)

    def _store_in_supabase(self, assets: List[Dict[str, Any]]) -> None:
        """Compatibility wrapper persisting real cloud_assets columns + Digital Twin identities/relationships."""
        for asset in assets:
            res_id = asset.get("provider_resource_id") or asset.get("resource_id")
            if not res_id:
                continue
            supabase_row = {
                "resource_id": res_id,
                "name": asset.get("name") or res_id,
                "type": asset.get("type") or asset.get("resource_type") or "unknown",
                "region": asset.get("region") or asset.get("location") or self.region,
                "provider": "AWS",
                "metadata_json": asset.get("metadata_json") or asset.get("configuration") or {},
                "internet_exposed": bool(asset.get("internet_exposed", False)),
            }
            existing = supabase.table("cloud_assets").select("id").eq("resource_id", res_id).execute()
            if existing and getattr(existing, "data", None):
                supabase.table("cloud_assets").update(supabase_row).eq("id", existing.data[0]["id"]).execute()
            else:
                supabase.table("cloud_assets").insert(supabase_row).execute()
        self._sync_digital_twin(assets)

    def _resolve_or_provision_v2_account(self, session: Any, org_uuid: uuid.UUID) -> uuid.UUID:
        """
        Resolve the tenant-scoped CloudAccountV2 UUID for asset persistence, provisioning
        a connected V2 row (reusing the canonical V1 UUID) if only a V1 CloudAccount exists.
        Never returns None and never associates an account belonging to another organization.
        """
        from app.models.cloud import CloudAccount
        from app.models.cloud_account import CloudAccountV2

        candidate: Optional[uuid.UUID] = None
        try:
            candidate = uuid.UUID(str(self.cloud_account_id))
        except Exception:
            candidate = None

        verified_acct_id = (self.verified_identity or {}).get("account_id")

        if candidate is not None:
            v2_match = (
                session.query(CloudAccountV2)
                .filter(
                    CloudAccountV2.id == candidate,
                    CloudAccountV2.organization_id == org_uuid,
                    CloudAccountV2.connection_status != "pending",
                )
                .first()
            )
            if v2_match is not None:
                return v2_match.id

        v1_match = None
        if candidate is not None:
            v1_match = (
                session.query(CloudAccount)
                .filter(
                    CloudAccount.id == candidate,
                    CloudAccount.organization_id == org_uuid,
                )
                .first()
            )

        actual_account_id = (
            getattr(v1_match, "provider_account_id", None) if v1_match is not None else None
        ) or verified_acct_id

        if actual_account_id:
            v2_by_acct = (
                session.query(CloudAccountV2)
                .filter(
                    CloudAccountV2.organization_id == org_uuid,
                    CloudAccountV2.provider == "aws",
                    CloudAccountV2.account_id == str(actual_account_id),
                )
                .first()
            )
            if v2_by_acct is not None:
                return v2_by_acct.id

            canonical_v1 = (
                session.query(CloudAccount)
                .filter(
                    CloudAccount.organization_id == org_uuid,
                    CloudAccount.provider_account_id == str(actual_account_id),
                )
                .order_by(CloudAccount.created_at.asc())
                .first()
            ) or v1_match

            if canonical_v1 is not None:
                id_taken = (
                    session.query(CloudAccountV2)
                    .filter(CloudAccountV2.id == canonical_v1.id)
                    .first()
                )
                new_v2_id = canonical_v1.id if id_taken is None else uuid.uuid4()
                new_v2 = CloudAccountV2(
                    id=new_v2_id,
                    organization_id=org_uuid,
                    provider="aws",
                    account_id=str(actual_account_id),
                    account_name=canonical_v1.name,
                    name=canonical_v1.name,
                    default_region=getattr(canonical_v1, "aws_region", None) or self.region,
                    connection_status="connected",
                    role_arn=getattr(canonical_v1, "role_arn", None) or self.role_arn,
                    external_id=getattr(canonical_v1, "external_id", None) or self.external_id,
                    is_active=True,
                )
                session.add(new_v2)
                session.flush()
                logger.info(
                    "aws_v2_account_provisioned_from_v1 cloud_account_id=%s v2_id=%s organization_id=%s aws_account_id=%s",
                    canonical_v1.id,
                    new_v2.id,
                    org_uuid,
                    actual_account_id,
                )
                return new_v2.id

        v2_org = (
            session.query(CloudAccountV2)
            .filter(
                CloudAccountV2.organization_id == org_uuid,
                CloudAccountV2.provider == "aws",
                CloudAccountV2.connection_status != "pending",
            )
            .first()
        )
        if v2_org is not None:
            return v2_org.id

        logger.error(
            "aws_persist_assets_failed_missing_account_mapping organization_id=%s cloud_account_id=%s",
            org_uuid,
            self.cloud_account_id,
        )
        raise ValueError(
            f"Cannot resolve CloudAccountV2 mapping for organization={org_uuid} cloud_account_id={self.cloud_account_id}."
        )

    def _persist_assets(self, assets: List[Dict[str, Any]]) -> int:
        """
        Persist discovered assets and relationships to PostgreSQL CloudAsset & AssetRelationship
        using the exact schema columns (no non-existent cloud_assets.version/configuration columns).
        """
        if not assets:
            return 0

        try:
            org_uuid = uuid.UUID(self.organization_id)
        except ValueError:
            # Non-UUID org IDs are only used in mocked unit/integration tests; skip PG persistence safely.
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

            acc_uuid = self._resolve_or_provision_v2_account(session, org_uuid)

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
                )
                if existing is None:
                    existing = (
                        session.query(CloudAsset)
                        .filter(
                            CloudAsset.resource_id == resource_id,
                            CloudAsset.account_id.is_(None),
                            CloudAsset.provider == "AWS",
                        )
                        .first()
                    )

                if existing:
                    existing.account_id = acc_uuid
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
                        if existing_rel:
                            if existing_rel.cloud_account_id is None:
                                existing_rel.cloud_account_id = acc_uuid
                        else:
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
