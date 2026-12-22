import datetime
import uuid

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, EmailStr
from typing import Dict, Any, Optional

from app.database import get_db
from app.database.session import get_privileged_db, set_session_tenant, system_rls_bypass
from app.core.security import SecurityService, get_current_user
from app.core.rate_limit import limiter
from app.repositories import AuthRepository

router = APIRouter()

class SignupRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    organization_name: str

class SignupResponse(BaseModel):
    success: bool
    token: str
    refresh_token: str
    user: Dict[str, Any]

class LoginRequest(BaseModel):
    email: str
    password: str

class LoginResponse(BaseModel):
    success: bool
    token: Optional[str] = None
    refresh_token: Optional[str] = None
    mfa_required: bool = False
    mfa_pending_token: Optional[str] = None
    user: Optional[Dict[str, Any]] = None

class MFASetupResponse(BaseModel):
    success: bool
    secret: str
    otpauth_url: str

class MFAVerifyRequest(BaseModel):
    code: str

class MFALoginRequest(BaseModel):
    mfa_pending_token: str
    code: str

class RefreshRequest(BaseModel):
    refresh_token: str

class RefreshResponse(BaseModel):
    success: bool
    token: str
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = None

@router.post("/signup", response_model=SignupResponse)
@limiter.limit("5/minute")
def signup(
    request: Request,
    signup_data: SignupRequest,
    db=Depends(get_privileged_db),
):
    import re
    import hashlib
    from app.models.organization import Organization
    from app.models.user import User, UserStatus
    from app.models.role import Role
    from app.models.organization_member import OrganizationMember, OrgRole, MemberStatus
    from app.models.auth_session import AuthSession
    from app.services.security_audit_service import log_security_event

    email_clean = signup_data.email.lower().strip()

    # 1. Validation: password strength & CPU-bound hashing outside DB bypass
    if len(signup_data.password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long."
        )

    base_slug = re.sub(r"[^a-z0-9]+", "-", signup_data.organization_name.lower().strip()).strip("-")
    if not base_slug:
        base_slug = "org"
    slug = f"{base_slug}-{uuid.uuid4().hex[:6]}"

    name_parts = signup_data.full_name.strip().split(maxsplit=1)
    first_name = name_parts[0] if name_parts else "User"
    last_name = name_parts[1] if len(name_parts) > 1 else ""

    security_service = SecurityService()
    hashed_pw = security_service.hash_password(signup_data.password)
    client_ip = request.client.host if hasattr(request, "client") and request.client else "unknown"
    user_agent = request.headers.get("user-agent", "")

    # 2. Pre-tenant signup lookup and provisioning (narrowly scoped RLS bypass)
    with system_rls_bypass(db):
        auth_repo = AuthRepository(db)
        existing_user = auth_repo.get_user_by_email(email_clean)
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An account with this email already exists."
            )

        org = Organization(
            name=signup_data.organization_name.strip(),
            slug=slug,
            subscription_plan="free"
        )
        db.add(org)
        db.flush()

        admin_role = db.query(Role).filter(Role.name == "organization_admin").first()
        if not admin_role:
            admin_role = Role(
                name="organization_admin",
                description="Full administrative access to the organization",
                organization_id=org.id
            )
            db.add(admin_role)
            db.flush()

        user = User(
            email=email_clean,
            first_name=first_name,
            last_name=last_name,
            password_hash=hashed_pw,
            status=UserStatus.ACTIVE.value,
            organization_id=org.id,
            role_id=admin_role.id,
            email_verified=True
        )
        db.add(user)
        db.flush()

        org.owner_id = user.id

        member = OrganizationMember(
            user_id=user.id,
            organization_id=org.id,
            role=OrgRole.ORG_ADMIN.value,
            status=MemberStatus.ACTIVE.value
        )
        db.add(member)

        org_id_str = str(org.id)
        org_name = org.name
        org_slug = org.slug
        user_id_str = str(user.id)
        user_email = user.email
        role_name = admin_role.name

        access_token = security_service.create_access_token(
            user_id=user_id_str,
            org_id=org_id_str,
            role=role_name
        )
        refresh_token = security_service.create_refresh_token(
            user_id=user_id_str,
            device_id=request.headers.get("user-agent", "unknown-device")[:100]
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()

        new_session = AuthSession(
            user_id=user.id,
            session_token_hash=token_hash,
            expires_at=now + datetime.timedelta(days=7),
            user_agent=user_agent,
            ip_address=client_ip
        )
        role_name = admin_role.name
        db.add(new_session)
        db.commit()

    # Bind tenant context once org exists so audit logging runs scoped to the new tenant
    set_session_tenant(db, org_id_str)
    log_security_event(
        db=db,
        event_type="ORGANIZATION_SIGNUP",
        action="auth.signup.success",
        organization_id=org_id_str,
        actor={"email": user_email, "user_id": user_id_str, "ip": client_ip},
        metadata={"organization_name": org_name, "slug": org_slug}
    )

    return {
        "success": True,
        "token": access_token,
        "refresh_token": refresh_token,
        "user": {
            "id": user_id_str,
            "email": user_email,
            "name": f"{first_name} {last_name}".strip(),
            "role": role_name,
            "organization_id": org_id_str,
            "organization_name": org_name
        }
    }

@router.post("/login", response_model=LoginResponse)
@limiter.limit("5/minute")
def login(
    request: Request,
    login_data: LoginRequest,
    db=Depends(get_privileged_db),
):
    auth_repo = AuthRepository(db)

    # 1. Pre-tenant user lookup (narrowly scoped RLS bypass)
    with system_rls_bypass(db):
        user = auth_repo.get_user_by_email(login_data.email)

    if not user:
        from app.services.security_audit_service import log_security_event
        client_ip = request.client.host if hasattr(request, 'client') and request.client else "unknown"
        log_security_event(
            db=db,
            event_type="LOGIN_FAILURE",
            action="auth.password.user_not_found",
            organization_id=None,
            actor={"email": login_data.email, "ip": client_ip},
            metadata={"detail": "Login attempted for non-existent email"}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    # Validate password outside RLS bypass
    if not user.verify_password(login_data.password):
        user_id_str = str(user.id)
        user_org_str = str(user.organization_id) if user.organization_id else None
        if hasattr(user, 'increment_failed_attempts'):
            with system_rls_bypass(db):
                user.increment_failed_attempts()
                db.add(user)
                db.commit()

        from app.services.security_audit_service import log_security_event
        client_ip = request.client.host if hasattr(request, 'client') and request.client else "unknown"
        if user_org_str:
            set_session_tenant(db, user_org_str)
        log_security_event(
            db=db,
            event_type="LOGIN_FAILURE",
            action="auth.password.incorrect",
            organization_id=user_org_str,
            actor={"email": login_data.email, "user_id": user_id_str, "ip": client_ip},
            metadata={"detail": "Incorrect password provided"}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    # Check if locked (in-memory loaded attributes)
    if getattr(user, 'locked_until', None):
        if isinstance(user.locked_until, str):
            try:
                locked_until = datetime.datetime.fromisoformat(user.locked_until)
            except Exception:
                locked_until = datetime.datetime.utcnow()
        else:
            locked_until = user.locked_until

        if locked_until > datetime.datetime.utcnow():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is temporarily locked due to too many failed attempts"
            )

    # Check status
    if getattr(user, 'status', None) == "suspended":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended"
        )

    # 2. Reset failed attempts and resolve organization/role under narrowly scoped bypass
    with system_rls_bypass(db):
        user_uuid = user.id
        user_id = str(user.id)
        user_email = user.email
        org_id = str(user.organization_id) if user.organization_id else str(uuid.uuid4())
        first_name = user.first_name or "Unknown"
        last_name = user.last_name or ""
        mfa_enabled = bool(getattr(user, "mfa_enabled", False))
        user_role_id = user.role_id

        if hasattr(user, 'failed_login_attempts'):
            user.failed_login_attempts = 0
            user.locked_until = None
            user.last_login_at = datetime.datetime.utcnow()
            if hasattr(request, 'client') and request.client:
                user.last_login_ip = request.client.host
            db.add(user)

        member = auth_repo.get_membership_by_user_id(user_id)
        if member:
            org_id = str(member.organization_id)
            role_name = (
                member.role.lower()
                if hasattr(member.role, "lower")
                else str(member.role).lower()
            )
        else:
            role = auth_repo.get_role_by_id(str(user_role_id))
            role_name = role.name if role else "viewer"

        if user_email == "superadmin@aegivion.com":
            role_name = "superadmin"

        db.commit()

    # 3. Token generation runs outside RLS bypass
    security_service = SecurityService()

    if mfa_enabled:
        mfa_pending_token = security_service.create_mfa_pending_token(
            user_id=user_id,
            role=role_name,
            org_id=org_id
        )
        return {
            "success": True,
            "mfa_required": True,
            "mfa_pending_token": mfa_pending_token,
            "user": {
                "id": user_id,
                "email": user_email,
                "name": f"{first_name} {last_name}".strip(),
                "role": role_name,
                "organization_id": org_id,
            }
        }

    token = security_service.create_access_token(
        user_id=user_id,
        role=role_name,
        org_id=org_id
    )
    refresh_token = security_service.create_refresh_token(
        user_id=user_id,
        device_id=request.headers.get("user-agent", "unknown-device")[:100]
    )

    # 4. Store persistent session bounded to refresh_token (narrowly scoped bypass)
    import hashlib
    from app.models.auth_session import AuthSession
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    ip_addr = request.client.host if hasattr(request, 'client') and request.client else None
    user_agent = request.headers.get('user-agent', '')

    new_session = AuthSession(
        user_id=user_uuid,
        session_token_hash=token_hash,
        expires_at=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7),
        user_agent=user_agent,
        ip_address=ip_addr
    )
    with system_rls_bypass(db):
        db.add(new_session)
        db.commit()

    return {
        "success": True,
        "token": token,
        "refresh_token": refresh_token,
        "mfa_required": False,
        "user": {
            "id": user_id,
            "email": user_email,
            "name": f"{first_name} {last_name}".strip(),
            "role": role_name,
            "organization_id": org_id,
        }
    }

@router.get("/me")
def get_me(current_user: Dict[str, Any] = Depends(get_current_user), db=Depends(get_db)):
    auth_repo = AuthRepository(db)
    
    # Look up user if possible, else return mock details from token payload
    user_id = current_user.get("user_id")
    user = auth_repo.get_user_by_id(user_id)
    
    if user:
        role = auth_repo.get_role_by_id(str(user.role_id))
        role_name = role.name if role else "viewer"
        return {
            "success": True,
            "data": {
                "id": str(user.id),
                "email": user.email,
                "first_name": user.first_name,
                "last_name": user.last_name,
                "name": f"{user.first_name} {user.last_name}",
                "role": role_name,
                "organization_id": str(user.organization_id)
            }
        }
        
    # Return payload info as fallback
    role_name = current_user.get("role", "viewer")
    email = f"{role_name}@aegivion.com"
    return {
        "success": True,
        "data": {
            "id": user_id,
            "email": email,
            "first_name": role_name.capitalize(),
            "last_name": "User",
            "name": f"{role_name.capitalize()} User",
            "role": role_name,
            "organization_id": current_user.get("organization_id")
        }
    }

class UserProfileUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    email: Optional[EmailStr] = None

@router.patch("/me")
def update_me(
    profile_update: UserProfileUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db)
):
    auth_repo = AuthRepository(db)
    user_id = current_user.get("user_id")
    user = auth_repo.get_user_by_id(user_id)
    
    if user:
        if profile_update.first_name:
            user.first_name = profile_update.first_name
        if profile_update.last_name:
            user.last_name = profile_update.last_name
        if profile_update.email:
            user.email = profile_update.email
        db.commit()
        return {"success": True, "message": "Profile updated"}
    
    return {"success": True, "message": "Mock profile updated"}



@router.post("/refresh", response_model=RefreshResponse)
@limiter.limit("15/minute")
def refresh_token(
    request: Request,
    refresh_req: RefreshRequest,
    db=Depends(get_privileged_db)
):
    security_service = SecurityService()
    # 1. Verify token signature and exp
    payload = security_service.verify_token(refresh_req.refresh_token, token_type="refresh")
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token payload")

    import hashlib
    token_hash = hashlib.sha256(refresh_req.refresh_token.encode()).hexdigest()

    auth_repo = AuthRepository(db)

    # 2. Pre-tenant session, user, and role lookup (narrowly scoped RLS bypass)
    with system_rls_bypass(db):
        session_record = auth_repo.get_session_by_token_hash(token_hash)

        if not session_record or not session_record.is_active():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked or expired"
            )

        user = auth_repo.get_user_by_id(user_id)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

        user_uuid = user.id
        user_id_str = str(user.id)
        member = auth_repo.get_membership_by_user_id(user_id_str)
        if member:
            org_id = str(member.organization_id)
            role_name = (
                member.role.lower()
                if hasattr(member.role, "lower")
                else str(member.role).lower()
            )
        else:
            role = auth_repo.get_role_by_id(str(user.role_id))
            role_name = role.name if role else "viewer"
            org_id = str(user.organization_id) if user.organization_id else str(uuid.uuid4())

        if user.email == "superadmin@aegivion.com":
            role_name = "superadmin"

    # 3. Issue new access token and refresh token outside RLS bypass
    new_access_token = security_service.create_access_token(
        user_id=user_id_str,
        role=role_name,
        org_id=org_id
    )
    new_refresh_token = security_service.create_refresh_token(
        user_id=user_id_str,
        device_id=request.headers.get("user-agent", "unknown-device")[:100]
    )

    from app.models.auth_session import AuthSession
    new_token_hash = hashlib.sha256(new_refresh_token.encode()).hexdigest()
    ip_addr = request.client.host if hasattr(request, 'client') and request.client else None
    user_agent = request.headers.get('user-agent', '')

    new_session = AuthSession(
        user_id=user_uuid,
        session_token_hash=new_token_hash,
        expires_at=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7),
        user_agent=user_agent,
        ip_address=ip_addr
    )

    # 4. Token rotation persistence (narrowly scoped RLS bypass)
    with system_rls_bypass(db):
        current_record = auth_repo.get_session_by_token_hash(token_hash)
        if not current_record or not current_record.is_active():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked or expired"
            )
        current_record.revoked_at = datetime.datetime.now(datetime.timezone.utc)
        db.add(current_record)
        db.add(new_session)
        db.commit()

    return {
        "success": True,
        "token": new_access_token,
        "refresh_token": new_refresh_token
    }

@router.post("/logout")
def logout(
    request: Request,
    logout_req: Optional[LogoutRequest] = None,
    db=Depends(get_privileged_db)
):
    import hashlib
    auth_repo = AuthRepository(db)

    token_hashes = []
    if logout_req and logout_req.refresh_token:
        token_hashes.append(hashlib.sha256(logout_req.refresh_token.encode()).hexdigest())

    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ")[1]
        token_hashes.append(hashlib.sha256(token.encode()).hexdigest())

    revoked_user_id: Optional[str] = None
    if token_hashes:
        with system_rls_bypass(db):
            for th in token_hashes:
                session_record = auth_repo.get_session_by_token_hash(th)
                if session_record:
                    revoked_user_id = str(session_record.user_id)
                    session_record.revoked_at = datetime.datetime.now(datetime.timezone.utc)
                    db.add(session_record)
                    db.commit()
                    break

    if revoked_user_id:
        from app.services.security_audit_service import log_security_event
        client_ip = request.client.host if hasattr(request, 'client') and request.client else "unknown"
        log_security_event(
            db=db,
            event_type="SESSION_REVOKED",
            action="auth.session.revoked",
            organization_id=None,
            actor={"user_id": revoked_user_id, "ip": client_ip},
            metadata={"detail": "Session revoked via logout"}
        )

    return {"success": True, "message": "Logged out successfully"}

# ==================== MFA ENDPOINTS ====================
import pyotp

@router.post("/mfa/setup", response_model=MFASetupResponse)
def setup_mfa(
    current_user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db)
):
    auth_repo = AuthRepository(db)
    user = auth_repo.get_user_by_id(current_user["user_id"])
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    db.add(user)
    db.commit()
    
    totp = pyotp.TOTP(secret)
    otpauth_url = totp.provisioning_uri(name=user.email, issuer_name="Aegivion")
    
    return {
        "success": True,
        "secret": secret,
        "otpauth_url": otpauth_url
    }

@router.post("/mfa/verify-setup")
def verify_mfa_setup(
    request: Request,
    verify_req: MFAVerifyRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db)
):
    auth_repo = AuthRepository(db)
    user = auth_repo.get_user_by_id(current_user["user_id"])
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
        
    if not user.mfa_secret:
        raise HTTPException(status_code=400, detail="MFA setup has not been initiated. Call /mfa/setup first.")
        
    totp = pyotp.TOTP(user.mfa_secret)
    if not totp.verify(verify_req.code, valid_window=1):
        raise HTTPException(status_code=400, detail="Invalid verification code")
        
    user.mfa_enabled = True
    db.add(user)
    db.commit()
    
    from app.services.security_audit_service import log_security_event
    client_ip = request.client.host if hasattr(request, 'client') and request.client else "unknown"
    log_security_event(
        db=db,
        event_type="MFA_ENABLED",
        action="auth.mfa.activated",
        organization_id=str(user.organization_id) if user.organization_id else None,
        actor={"user_id": str(user.id), "email": user.email, "ip": client_ip},
        metadata={"detail": "TOTP MFA verified and activated"}
    )
    
    return {"success": True, "message": "MFA has been successfully verified and enabled"}

@router.post("/mfa/login", response_model=LoginResponse)
@limiter.limit("5/minute")
def mfa_login(
    request: Request,
    mfa_req: MFALoginRequest,
    db=Depends(get_privileged_db)
):
    security_service = SecurityService()
    
    # 1. Verify mfa_pending_token signature, expiry, and token_type
    payload = security_service.verify_token(mfa_req.mfa_pending_token, token_type="mfa_pending")
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA token payload")
        
    auth_repo = AuthRepository(db)

    # 2. Look up user & secret inside narrowly scoped RLS bypass
    with system_rls_bypass(db):
        user = auth_repo.get_user_by_id(user_id)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
        if not user.mfa_secret:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not configured for this account")

        user_uuid = user.id
        user_id_str = str(user.id)
        mfa_secret = user.mfa_secret
        user_email = user.email
        first_name = user.first_name
        last_name = user.last_name
        user_org_id = user.organization_id
        user_role_id = user.role_id

    # 3. Verify TOTP outside RLS bypass
    totp = pyotp.TOTP(mfa_secret)
    if not totp.verify(mfa_req.code, valid_window=1):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")

    # 4. Resolve role and org under narrowly scoped RLS bypass
    with system_rls_bypass(db):
        member = auth_repo.get_membership_by_user_id(user_id_str)
        if member:
            org_id = str(member.organization_id)
            role_name = (
                member.role.lower()
                if hasattr(member.role, "lower")
                else str(member.role).lower()
            )
        else:
            role = auth_repo.get_role_by_id(str(user_role_id))
            role_name = role.name if role else "viewer"
            org_id = str(user_org_id) if user_org_id else str(uuid.uuid4())

        if user_email == "superadmin@aegivion.com":
            role_name = "superadmin"

    # 5. Generate tokens outside RLS bypass
    token = security_service.create_access_token(
        user_id=user_id_str,
        role=role_name,
        org_id=org_id
    )
    refresh_token = security_service.create_refresh_token(
        user_id=user_id_str,
        device_id=request.headers.get("user-agent", "unknown-device")[:100]
    )

    # 6. Store persistent session under narrowly scoped RLS bypass
    import hashlib
    from app.models.auth_session import AuthSession
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    ip_addr = request.client.host if hasattr(request, 'client') and request.client else None
    user_agent = request.headers.get('user-agent', '')

    new_session = AuthSession(
        user_id=user_uuid,
        session_token_hash=token_hash,
        expires_at=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=7),
        user_agent=user_agent,
        ip_address=ip_addr
    )
    with system_rls_bypass(db):
        db.add(new_session)
        db.commit()

    return {
        "success": True,
        "token": token,
        "refresh_token": refresh_token,
        "mfa_required": False,
        "user": {
            "id": user_id_str,
            "email": user_email,
            "name": f"{first_name} {last_name}".strip(),
            "role": role_name,
            "organization_id": org_id,
        }
    }
