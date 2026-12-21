from fastapi import APIRouter, Depends, HTTPException
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.core.tenant import get_current_organization
from app.api.deps import require_permission
from app.database import get_db
from app.repositories import AssetRepository
from app.models.cloud import AssetRelationship

router = APIRouter()


@router.get("/", dependencies=[Depends(require_permission("view_assets"))])
def get_topology(
    current_user: Any = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve REAL network topology nodes and edges from CloudAsset and AssetRelationship."""
    user_org_id = get_current_organization(current_user, db)

    try:
        asset_repo = AssetRepository(db)
        assets = asset_repo.get_by_organization(user_org_id)

        if not assets:
            return {"nodes": [], "edges": []}

        nodes = []
        node_ids = set()
        for asset in assets:
            node_id = str(
                getattr(asset, "resource_id", None)
                or getattr(asset, "provider_resource_id", None)
                or getattr(asset, "id", "")
            )
            node_type = str(
                getattr(asset, "type", None)
                or getattr(asset, "resource_type", None)
                or "unknown"
            )
            label = str(getattr(asset, "name", None) or node_id)
            if node_id:
                node_ids.add(node_id)
                nodes.append({
                    "id": node_id,
                    "type": node_type,
                    "label": label,
                    "provider": str(getattr(asset, "provider", "aws")).lower(),
                    "region": getattr(asset, "region", None),
                    "internet_exposed": bool(getattr(asset, "internet_exposed", False)),
                })

        edges = []
        seen_edges = set()
        # 1. Include inline relationships if present
        for asset in assets:
            src_id = str(
                getattr(asset, "resource_id", None)
                or getattr(asset, "provider_resource_id", None)
                or getattr(asset, "id", "")
            )
            rels = getattr(asset, "relationships", [])
            if isinstance(rels, list):
                for rel in rels:
                    if isinstance(rel, dict) and "target" in rel:
                        key = (src_id, str(rel["target"]), rel.get("type", "connected_to"))
                        if key not in seen_edges:
                            seen_edges.add(key)
                            edges.append({
                                "source": src_id,
                                "target": str(rel["target"]),
                                "type": rel.get("type", "connected_to"),
                            })

        # 2. Query persisted AssetRelationship edges scoped to tenant organization
        if node_ids and hasattr(db, "query"):
            try:
                import uuid
                org_uuid = uuid.UUID(str(user_org_id))
                db_rels = (
                    db.query(AssetRelationship)
                    .filter(AssetRelationship.organization_id == org_uuid)
                    .all()
                )
                for r in db_rels:
                    src = str(r.source_asset_id)
                    tgt = str(r.target_asset_id)
                    if src in node_ids and tgt in node_ids:
                        key = (src, tgt, str(r.relationship_type))
                        if key not in seen_edges:
                            seen_edges.add(key)
                            edges.append({
                                "source": src,
                                "target": tgt,
                                "type": str(r.relationship_type),
                            })
            except Exception:
                pass

        return {"nodes": nodes, "edges": edges}
    except Exception as e:
        return {"nodes": [], "edges": [], "error": str(e), "message": "Failed to retrieve topology"}
