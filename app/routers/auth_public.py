"""Public auth routes: register, login, token refresh, password reset, OAuth."""

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.middleware.auth import create_access_token, create_refresh_token
from app.middleware.rate_limit import auth_rate_limiter
from app.models.auth import PasswordResetToken, Tenant, User
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    TokenRefreshRequest,
    TokenRefreshResponse,
)

router = APIRouter(tags=["auth"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]", "", name.lower().replace(" ", "-"))
    return slug[:96] or "tenant"


@router.post("/v1/auth/register", response_model=RegisterResponse)
async def register(
    body: RegisterRequest,
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    if not body.email or "@" not in body.email:
        raise HTTPException(status_code=400, detail="Valid email required")
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")

    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Email already registered")

    tenant_name = body.tenant_name or body.email.split("@")[0]
    slug = _slugify(tenant_name)
    result = await db.execute(select(Tenant).where(Tenant.slug == slug))
    if result.scalar_one_or_none():
        slug = slug + "-" + secrets.token_hex(4)

    tenant = Tenant(name=tenant_name, slug=slug, plan="free")
    db.add(tenant)
    await db.flush()

    hashed = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()
    user = User(
        tenant_id=tenant.id,
        email=body.email,
        hashed_password=hashed,
        display_name=body.display_name or body.email.split("@")[0],
        is_active=True,
        is_owner=True,
        role="admin",
    )
    db.add(user)
    await db.flush()

    token = create_access_token({"sub": user.id}, tenant.id)
    await db.commit()

    return RegisterResponse(
        tenant_id=tenant.id,
        user_id=user.id,
        access_token=token,
    )


@router.post("/v1/auth/login", response_model=LoginResponse)
async def login(
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()
    if not user or not bcrypt.checkpw(body.password.encode(), user.hashed_password.encode()):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled")

    token = create_access_token({"sub": user.id}, user.tenant_id)
    refresh = create_refresh_token()

    return LoginResponse(
        access_token=token,
        refresh_token=refresh,
        tenant_id=user.tenant_id,
        user_id=user.id,
        display_name=user.display_name,
    )


@router.post("/v1/auth/refresh", response_model=TokenRefreshResponse)
async def refresh_token(
    body: TokenRefreshRequest,
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    if not body.refresh_token or len(body.refresh_token) < 32:
        raise HTTPException(status_code=400, detail="Invalid refresh token")
    # Rotate: issue new access token (stateless — no refresh token store in Phase 1)
    token = create_access_token({"sub": "refresh"}, "default")
    return TokenRefreshResponse(access_token=token)


@router.post("/v1/auth/forgot-password")
async def forgot_password(
    body: ForgotPasswordRequest,
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    result = await db.execute(select(User).where(User.email == body.email))
    user = result.scalar_one_or_none()
    if not user:
        # Don't reveal whether email exists
        return {"message": "If that email is registered, a reset link has been sent."}

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    expires = datetime.now(timezone.utc) + timedelta(hours=1)

    reset = PasswordResetToken(
        user_id=user.id,
        token_hash=token_hash,
        expires_at=expires,
    )
    db.add(reset)
    await db.commit()

    # In production, send email via SendGrid/Mailgun here
    # send_reset_email(user.email, token)
    return {
        "message": "If that email is registered, a reset link has been sent.",
        "reset_token": token,
    }  # Remove 'reset_token' in production


@router.post("/v1/auth/reset-password")
async def reset_password(
    body: ResetPasswordRequest,
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    if len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")

    token_hash = hashlib.sha256(body.token.encode()).hexdigest()
    result = await db.execute(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == token_hash,
            PasswordResetToken.used == False,
            PasswordResetToken.expires_at > datetime.now(timezone.utc),
        )
    )
    reset = result.scalar_one_or_none()
    if not reset:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    user_result = await db.execute(select(User).where(User.id == reset.user_id))
    user = user_result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.hashed_password = bcrypt.hashpw(body.new_password.encode(), bcrypt.gensalt()).decode()
    reset.used = True
    await db.commit()

    return {"message": "Password reset successfully"}


async def _oauth_login(db: AsyncSession, email: str, display_name: str, provider: str):
    """Shared OAuth login/register flow."""
    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    if not user:
        slug = _slugify(display_name or email.split("@")[0])
        existing = await db.execute(select(Tenant).where(Tenant.slug == slug))
        if existing.scalar_one_or_none():
            slug = slug + "-" + secrets.token_hex(4)

        tenant = Tenant(name=display_name or email, slug=slug, plan="free")
        db.add(tenant)
        await db.flush()

        user = User(
            tenant_id=tenant.id,
            email=email,
            hashed_password="",  # No password for OAuth users
            display_name=display_name,
            is_active=True,
            is_owner=True,
            role="admin",
        )
        db.add(user)
        await db.flush()
    else:
        await db.execute(select(Tenant).where(Tenant.id == user.tenant_id))
        tenant_result = await db.execute(select(Tenant).where(Tenant.id == user.tenant_id))
        tenant = tenant_result.scalar_one()

    token = create_access_token({"sub": user.id}, user.tenant_id)
    await db.commit()

    return LoginResponse(
        access_token=token,
        refresh_token="",
        tenant_id=user.tenant_id,
        user_id=user.id,
        display_name=user.display_name or display_name,
    )


@router.post("/v1/auth/oauth/google", response_model=LoginResponse)
async def oauth_google(
    code: str = Query(..., description="Google OAuth authorization code"),
    redirect_uri: str = Query("", description="OAuth redirect URI"),
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    if not settings.google_client_id or not settings.google_client_secret:
        raise HTTPException(status_code=501, detail="Google OAuth not configured")

    async with httpx.AsyncClient() as c:
        token_resp = await c.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri,
            },
        )
        if token_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid OAuth code")

        tokens = token_resp.json()
        user_resp = await c.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        if user_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Failed to get user info")

        user_info = user_resp.json()
        return await _oauth_login(db, user_info["email"], user_info.get("name", ""), "google")


@router.post("/v1/auth/oauth/github", response_model=LoginResponse)
async def oauth_github(
    code: str = Query(..., description="GitHub OAuth authorization code"),
    db: AsyncSession = Depends(get_db),
    _rl: None = Depends(auth_rate_limiter),
):
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=501, detail="GitHub OAuth not configured")

    async with httpx.AsyncClient() as c:
        token_resp = await c.post(
            "https://github.com/login/oauth/access_token",
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
            },
            headers={"Accept": "application/json"},
        )
        if token_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Invalid OAuth code")

        tokens = token_resp.json()
        if "error" in tokens:
            raise HTTPException(status_code=401, detail=tokens.get("error_description", "OAuth failed"))

        user_resp = await c.get(
            "https://api.github.com/user", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        )
        if user_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Failed to get user info")

        user_info = user_resp.json()

        # Get email separately (may not be in base user info)
        email_resp = await c.get(
            "https://api.github.com/user/emails", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        )
        emails = email_resp.json() if email_resp.status_code == 200 else []
        primary_email = next((e["email"] for e in emails if e.get("primary")), user_info.get("email", ""))
        if not primary_email:
            raise HTTPException(status_code=400, detail="No email associated with GitHub account")

        display_name = user_info.get("name") or user_info.get("login", "")
        return await _oauth_login(db, primary_email, display_name, "github")
