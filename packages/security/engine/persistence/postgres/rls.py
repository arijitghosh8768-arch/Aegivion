import uuid
from typing import Optional
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

RLS_BYPASS_ROLE = "aegivion_rls_bypass"


def normalize_org_uuid_str(org_id: Optional[str]) -> str:
    """Return canonical UUID string if valid, else empty string (fails closed under RLS)."""
    if not org_id:
        return ""
    try:
        return str(uuid.UUID(str(org_id)))
    except (ValueError, TypeError, AttributeError):
        return ""


async def apply_async_rls_context(
    session: AsyncSession,
    org_id: Optional[str] = None,
    system_bypass: bool = False,
) -> None:
    """
    Bind transaction-local PostgreSQL RLS context on an AsyncSession.
    - When system_bypass=True, switches to database-enforced role `aegivion_rls_bypass`
      (never falls back to user-settable custom GUCs).
    - Otherwise resets role and binds strict UUID-validated `app.current_org_id`.
    """
    bind = session.get_bind() if hasattr(session, "get_bind") else None
    dialect_name = getattr(getattr(bind, "dialect", None), "name", None)
    if dialect_name != "postgresql":
        return

    if system_bypass:
        await session.execute(text(f"SET LOCAL ROLE {RLS_BYPASS_ROLE}"))
        await session.execute(text("SELECT set_config('app.current_org_id', '', true)"))
        return

    norm_org = normalize_org_uuid_str(org_id)
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text("SELECT set_config('app.current_org_id', :org_id, true)"),
        {"org_id": norm_org},
    )
