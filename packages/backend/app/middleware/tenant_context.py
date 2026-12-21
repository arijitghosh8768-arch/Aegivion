from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request
from app.database.session import (
    _normalize_org_uuid_str,
    current_rls_bypass,
    current_tenant_org_id,
)
from app.core.security import SecurityService


class TenantContextMiddleware(BaseHTTPMiddleware):
    """
    Middleware that inspects the incoming request's Authorization header,
    decodes the JWT access token (if present), and sets fail-closed tenant
    ContextVars for downstream database transactions.
    Superadmin requests still require database-level aegivion_rls_bypass role authorization
    and explicit bypass invocation (e.g. require_superadmin).
    """

    async def dispatch(self, request: Request, call_next):
        token_org_id = None
        is_superadmin_bypass = False
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1].strip()
            try:
                security_service = SecurityService()
                payload = security_service.verify_token(token, token_type="access")
                role = (payload.get("role") or "").lower().replace(" ", "").replace("_", "")
                if role == "superadmin":
                    is_superadmin_bypass = True
                else:
                    raw_org = payload.get("org") or payload.get("org_id") or payload.get("organization_id")
                    norm_org = _normalize_org_uuid_str(raw_org)
                    token_org_id = norm_org or None
            except Exception:
                # Downstream auth dependencies handle 401; keep tenant context empty (fail-closed)
                token_org_id = None
                is_superadmin_bypass = False

        tok_org = current_tenant_org_id.set(token_org_id)
        tok_bypass = current_rls_bypass.set(is_superadmin_bypass)
        try:
            response = await call_next(request)
            return response
        finally:
            current_tenant_org_id.reset(tok_org)
            current_rls_bypass.reset(tok_bypass)

