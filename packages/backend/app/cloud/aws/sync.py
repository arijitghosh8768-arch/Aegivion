import os
import time
import logging
from typing import Dict, Any, List
from datetime import datetime

# AWS Boto3 SDK
import boto3

# AEGIVION Supabase & Mappings
from app.database.supabase_client import supabase
from app.repositories.twin_persistence_repository import TwinPersistenceRepository
from app.cloud.aws.collectors.ec2 import EC2Collector
from app.cloud.aws.collectors.s3 import S3Collector
from app.cloud.aws.collectors.iam import IAMCollector
from app.cloud.aws.collectors.vpc import VPCCollector
from app.cloud.aws.collectors.security_groups import SecurityGroupCollector
from app.cloud.aws.collectors.rds import RDSCollector
# Assume others exist or will be added

logger = logging.getLogger(__name__)

class AWSCloudSync:
    """
    Real-Data AWS Sync Pipeline.
    Connects to AWS, extracts resources, normalizes them, and persists to Supabase.
    """

    def __init__(
        self,
        organization_id: str,
        cloud_account_id: str,
        aws_access_key: str = None,
        aws_secret_key: str = None,
        default_region: str = "ap-south-1",
        role_arn: str = None,
        external_id: str = None
    ):
        self.organization_id = organization_id
        self.cloud_account_id = cloud_account_id
        self.region = default_region
        self.role_arn = role_arn
        self.external_id = external_id
        self.last_error = None

        from app.cloud.aws.client import get_aws_session
        # Create Boto3 Session using get_aws_session helper (supports both static keys and IAM AssumeRole)
        self.session = get_aws_session(
            aws_access_key_id=aws_access_key,
            aws_secret_access_key=aws_secret_key,
            region_name=self.region,
            role_arn=role_arn,
            external_id=external_id
        )

        self.collectors = [
            EC2Collector(self.session, self.region),
            S3Collector(self.session, self.region),
            IAMCollector(self.session, self.region),
            VPCCollector(self.session, self.region),
            SecurityGroupCollector(self.session, self.region),
            RDSCollector(self.session, self.region)
        ]

    def run_sync(self):
        """Executes the full collection and storage lifecycle."""
        logger.info(f"Starting AWS sync for account {self.cloud_account_id}")

        # Mark sync started
        supabase.table("cloud_accounts").update({
            "status": "SYNCING",
            "last_sync_at": datetime.utcnow().isoformat()
        }).eq("id", self.cloud_account_id).execute()

        try:
            total_assets = 0
            for collector in self.collectors:
                import asyncio
                import inspect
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
                rtype = getattr(collector, 'resource_type', collector.__class__.__name__.replace('Collector', '').lower())
                normalized_assets = [self._normalize(r, rtype) for r in raw_resources]
                self._store_in_supabase(normalized_assets)
                total_assets += len(normalized_assets)

            # Mark sync success
            supabase.table("cloud_accounts").update({
                "status": "HEALTHY",
                "last_success_at": datetime.utcnow().isoformat()
            }).eq("id", self.cloud_account_id).execute()

            logger.info(f"AWS sync complete. Stored {total_assets} assets.")
            return True

        except Exception as e:
            from botocore.exceptions import ClientError
            err_msg = str(e)
            if isinstance(e, ClientError):
                code = e.response.get("Error", {}).get("Code", "")
                if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                    err_msg = "Discovery permission denied (DISCOVERY_PERMISSION_DENIED). Ensure the IAM role has read-only permissions for EC2, S3, IAM, VPC, Security Groups, and RDS."
                else:
                    err_msg = f"AWS discovery failed ({code or 'ClientError'})."
            elif "AccessDenied" in err_msg or "UnauthorizedOperation" in err_msg:
                err_msg = "Discovery permission denied (DISCOVERY_PERMISSION_DENIED). Ensure the IAM role has read-only permissions for EC2, S3, IAM, VPC, Security Groups, and RDS."
            self.last_error = err_msg
            logger.error(f"AWS sync failed: {err_msg}")
            supabase.table("cloud_accounts").update({
                "status": "FAILED",
                "last_error": err_msg
            }).eq("id", self.cloud_account_id).execute()
            return False

    def _normalize(self, raw_resource: Dict[str, Any], resource_type: str) -> Dict[str, Any]:
        """Converts AWS-specific shapes into the standard Aegivion CloudAsset schema."""
        if 'asset_id' in raw_resource:
            # Already normalized by the modern collectors
            return {
                "organization_id": self.organization_id,
                "cloud_account_id": self.cloud_account_id,
                "provider": "aws",
                "provider_resource_id": raw_resource['asset_id'],
                "resource_type": f"aws_{resource_type.lower()}",
                "name": raw_resource.get('name', raw_resource['asset_id']),
                "location": raw_resource.get('region', self.region),
                "status": raw_resource.get('status', 'ACTIVE'),
                "configuration": raw_resource.get('configuration', raw_resource),
                "tags": raw_resource.get('configuration', {}).get('tags', {}),
                "provider_metadata": {"raw": False, "relationships": raw_resource.get('relationships', [])}
            }

        # Legacy fallback for raw Boto3 resources
        provider_id = (
            raw_resource.get('InstanceId') or
            raw_resource.get('BucketName') or
            raw_resource.get('RoleName') or
            raw_resource.get('Id') or
            f"unknown-{int(time.time())}"
        )

        name = raw_resource.get('BucketName') or raw_resource.get('RoleName')
        if not name and 'Tags' in raw_resource:
            name = next((t['Value'] for t in raw_resource.get('Tags', []) if t['Key'] == 'Name'), provider_id)

        status = raw_resource.get('State', {}).get('Name', 'ACTIVE')

        return {
            "organization_id": self.organization_id,
            "cloud_account_id": self.cloud_account_id,
            "provider": "aws",
            "provider_resource_id": provider_id,
            "resource_type": f"aws_{resource_type.lower()}",
            "name": name or provider_id,
            "location": self.region,
            "status": status.upper(),
            "configuration": raw_resource,
            "tags": {t['Key']: t['Value'] for t in raw_resource.get('Tags', [])} if isinstance(raw_resource.get('Tags'), list) else {},
            "provider_metadata": {"raw": True}
        }

    def _store_in_supabase(self, assets: List[Dict[str, Any]]):
        """Upserts the normalized assets, identities, and relationships into Supabase via Digital Twin."""
        twin_repo = TwinPersistenceRepository(supabase, self.organization_id)

        for asset in assets:
            provider_resource_id = asset.get("provider_resource_id")
            if not provider_resource_id:
                continue

            # 1. Store Asset
            # Check if asset exists
            existing = supabase.table("cloud_assets").select("id, version, configuration").eq(
                "provider_resource_id", provider_resource_id
            ).eq("organization_id", self.organization_id).execute()

            if existing.data:
                # Update existing
                current = existing.data[0]
                new_version = current["version"]

                # Simple change detection
                if str(current["configuration"]) != str(asset["configuration"]):
                    new_version += 1
                    # Store historical version
                    supabase.table("asset_versions").insert({
                        "asset_id": current["id"],
                        "version": current["version"],
                        "configuration": current["configuration"]
                    }).execute()

                supabase.table("cloud_assets").update({
                    **asset,
                    "last_seen": datetime.utcnow().isoformat(),
                    "version": new_version
                }).eq("id", current["id"]).execute()
            else:
                # Insert new
                supabase.table("cloud_assets").insert(asset).execute()

            # 2. Store Identity (if applicable)
            if asset.get("resource_type") == "aws_iam_user" or asset.get("resource_type") == "aws_iam_role":
                identity_type = "IAM_USER" if asset.get("resource_type") == "aws_iam_user" else "IAM_ROLE"
                twin_repo.upsert_identity(self.organization_id, {
                    "account_id": self.cloud_account_id,
                    "provider": "aws",
                    "native_id": provider_resource_id,
                    "identity_type": identity_type,
                    "name": asset.get("name"),
                    "status": "ACTIVE",
                    "metadata": asset.get("configuration", {})
                })

            # 3. Store Relationships
            provider_metadata = asset.get("provider_metadata", {})
            relationships = provider_metadata.get("relationships", [])
            if relationships:
                twin_repo.replace_asset_relationships(
                    self.organization_id,
                    provider_resource_id,
                    relationships
                )
