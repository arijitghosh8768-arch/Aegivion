from typing import Any, Optional, List
import uuid

from app.models.organization import Organization
from app.models.organization_member import OrganizationMember


def _to_uuid(value: Any) -> Optional[uuid.UUID]:
    if isinstance(value, uuid.UUID):
        return value
    if not value:
        return None
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


class OrganizationRepository:
    """
    Repository for organization and membership persistence.
    """

    def __init__(self, db):
        self.db = db

    def get_organization_by_id(self, organization_id):
        org_uuid = _to_uuid(organization_id)
        if not org_uuid:
            return None
        return (
            self.db.query(Organization)
            .filter(Organization.id == org_uuid)
            .first()
        )

    def get_organization_by_slug(self, slug):
        return (
            self.db.query(Organization)
            .filter(Organization.slug == slug)
            .first()
        )

    def get_membership(self, user_id, organization_id):
        user_uuid = _to_uuid(user_id)
        org_uuid = _to_uuid(organization_id)
        if not user_uuid or not org_uuid:
            return None
        return (
            self.db.query(OrganizationMember)
            .filter(
                OrganizationMember.user_id == user_uuid,
                OrganizationMember.organization_id == org_uuid,
            )
            .first()
        )

    def get_memberships_by_user(self, user_id):
        user_uuid = _to_uuid(user_id)
        if not user_uuid:
            return []
        return (
            self.db.query(OrganizationMember)
            .filter(OrganizationMember.user_id == user_uuid)
            .all()
        )

    def get_memberships_by_organization(self, organization_id):
        org_uuid = _to_uuid(organization_id)
        if not org_uuid:
            return []
        return (
            self.db.query(OrganizationMember)
            .filter(OrganizationMember.organization_id == org_uuid)
            .all()
        )

    def get_first_organization(self):
        return self.db.query(Organization).first()

    def get_all_memberships(self):
        return self.db.query(OrganizationMember).all()

    def save(
        self,
        organization: Organization,
    ) -> Organization:
        self.db.add(organization)
        self.db.commit()
        self.db.refresh(organization)
        return organization

    def save_membership(
        self,
        membership: OrganizationMember,
    ) -> OrganizationMember:
        self.db.add(membership)
        self.db.commit()
        self.db.refresh(membership)
        return membership
