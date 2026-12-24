from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session
from typing import Dict, Any, List, Optional
import uuid
from app.database import get_db
from app.models.cloud import AssetRelationship
from app.core.security import get_current_user
from app.core.tenant import get_current_organization
from app.api.deps import require_permission

router = APIRouter()

@router.get("/", dependencies=[Depends(require_permission("view_assets"))])
def get_relationships(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Retrieve all relationships with tenant isolation"""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    db_rels = (
        db.query(AssetRelationship)
        .filter(AssetRelationship.organization_id == org_uuid)
        .all()
    )

    # Apply search filter
    if search:
        db_rels = [
            r for r in db_rels if 
            search.lower() in r.source_asset_id.lower() or 
            search.lower() in r.target_asset_id.lower() or 
            search.lower() in r.relationship_type.lower()
        ]

    # Pagination
    start = (page - 1) * page_size
    end = start + page_size
    paginated_rels = db_rels[start:end]

    return {
        "relationships": [r.dict() for r in paginated_rels],
        "total": len(db_rels),
        "page": page,
        "page_size": page_size
    }

@router.get("/assets/{asset_id}/relationships", dependencies=[Depends(require_permission("view_assets"))])
def get_asset_relationships(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: Any = Depends(get_current_user)
):
    """Retrieve relationships specific to an asset with tenant isolation"""
    user_org_id = get_current_organization(current_user, db)
    org_uuid = uuid.UUID(str(user_org_id))

    db_rels = (
        db.query(AssetRelationship)
        .filter(
            AssetRelationship.organization_id == org_uuid,
            or_(
                AssetRelationship.source_asset_id == asset_id,
                AssetRelationship.target_asset_id == asset_id,
            ),
        )
        .all()
    )

    return {"relationships": [r.dict() for r in db_rels]}
