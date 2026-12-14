"""Authenticated auth management: API key CRUD, profile, password change."""

from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth import (
    generate_api_key,
    hash_api_key,
    verify_token,
)
from app.models.auth import APIKey, Tenant, User
from app.schemas.auth import (
    APIKeyCreate,
    APIKeyCreatedResponse,
    APIKeyResponse,
    PasswordChangeRequest,
)

router = APIRouter(tags=["auth-management"])


@router.get("/v1/auth/me")
async def get_me(
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")
    user_id = token.get("sub", "")

    tenant_result = await db.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = tenant_result.scalar_one_or_none()

    user = None
    if user_id and not token.get("is_api_key"):
        user_result = await db.execute(select(User).where(User.id == user_id))
        user = user_result.scalar_one_or_none()

    return {
        "tenant_id": tenant_id,
        "tenant_name": tenant.name if tenant else "",
        "tenant_plan": tenant.plan if tenant else "free",
        "user_id": user_id,
        "display_name": user.display_name if user else "",
        "email": user.email if user else "",
        "is_api_key": token.get("is_api_key", False),
    }


@router.post("/v1/auth/api-keys", response_model=APIKeyCreatedResponse)
async def create_api_key(
    body: APIKeyCreate = APIKeyCreate(),
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")

    raw_key = generate_api_key()
    key_hash = hash_api_key(raw_key)
    prefix = raw_key[:8]

    expires_at = None
    if body.expires_in_days:
        expires_at = datetime.now(timezone.utc) + timedelta(days=body.expires_in_days)

    api_key = APIKey(
        tenant_id=tenant_id,
        key_hash=key_hash,
        key_prefix=prefix,
        name=body.name,
        created_by=token.get("sub", ""),
        expires_at=expires_at,
    )
    db.add(api_key)
    await db.flush()
    await db.commit()

    return APIKeyCreatedResponse(
        api_key=raw_key,
        id=api_key.id,
        prefix=prefix,
        name=body.name,
    )


@router.get("/v1/auth/api-keys", response_model=list[APIKeyResponse])
async def list_api_keys(
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")
    result = await db.execute(
        select(APIKey)
        .where(
            APIKey.tenant_id == tenant_id,
            APIKey.is_active == True,
        )
        .order_by(APIKey.created_at.desc())
    )
    keys = result.scalars().all()
    return [
        APIKeyResponse(
            id=k.id,
            prefix=k.key_prefix,
            name=k.name,
            is_active=k.is_active,
            created_at=k.created_at,
            expires_at=k.expires_at,
            last_used_at=k.last_used_at,
        )
        for k in keys
    ]


@router.delete("/v1/auth/api-keys/{key_id}")
async def revoke_api_key(
    key_id: str,
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    tenant_id = token.get("tenant_id", "default")
    result = await db.execute(
        select(APIKey).where(
            APIKey.id == key_id,
            APIKey.tenant_id == tenant_id,
        )
    )
    key = result.scalar_one_or_none()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")

    key.is_active = False
    await db.commit()
    return {"detail": "API key revoked"}


@router.patch("/v1/auth/password")
async def change_password(
    body: PasswordChangeRequest,
    token: dict = Depends(verify_token),
    db: AsyncSession = Depends(get_db),
):
    user_id = token.get("sub", "")
    if not user_id or token.get("is_api_key"):
        raise HTTPException(status_code=403, detail="API keys cannot change password")

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if not bcrypt.checkpw(
        body.current_password.encode(), user.hashed_password.encode()
    ):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    if len(body.new_password) < 8:
        raise HTTPException(
            status_code=400, detail="New password must be at least 8 characters"
        )

    user.hashed_password = bcrypt.hashpw(
        body.new_password.encode(), bcrypt.gensalt()
    ).decode()
    await db.commit()
    return {"detail": "Password changed"}
