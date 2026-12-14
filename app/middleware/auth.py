"""Dual authentication: JWT (Bearer) + API Key (X-API-Key)."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.auth import APIKey

security = HTTPBearer(auto_error=False)


class AuthContext:
    """Unified auth context returned by get_auth_context()."""

    def __init__(
        self,
        tenant_id: str,
        user_id: str = "",
        is_api_key: bool = False,
        key_id: str = "",
        token: dict = None,
    ):
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.is_api_key = is_api_key
        self.key_id = key_id
        self._token = token or {}

    def get(self, key: str, default=None):
        if key in self._token:
            return self._token[key]
        return getattr(self, key, default)


def create_access_token(data: dict, tenant_id: str = "default") -> str:
    to_encode = data.copy()
    to_encode.update({"tenant_id": tenant_id})
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.access_token_expire_minutes
    )
    to_encode.update({"exp": expire})
    return jwt.encode(
        to_encode, settings.jwt_secret_key, algorithm=settings.jwt_algorithm
    )


def create_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def generate_api_key() -> str:
    return "alak_" + secrets.token_hex(20)


async def verify_api_key_from_db(
    request: Request,
    db: AsyncSession,
) -> AuthContext | None:
    api_key = request.headers.get("x-api-key") or request.headers.get("X-API-Key")
    if not api_key:
        return None

    key_hash = hash_api_key(api_key)
    result = await db.execute(
        select(APIKey).where(APIKey.key_hash == key_hash, APIKey.is_active == True)
    )
    key_row = result.scalar_one_or_none()
    if not key_row:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key"
        )

    if key_row.expires_at and key_row.expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="API key expired"
        )

    key_row.last_used_at = datetime.now(timezone.utc)
    await db.commit()

    return AuthContext(
        tenant_id=key_row.tenant_id,
        user_id="",
        is_api_key=True,
        key_id=key_row.id,
        token={
            "sub": f"apikey:{key_row.id}",
            "tenant_id": key_row.tenant_id,
            "is_api_key": True,
        },
    )


async def verify_jwt_from_header(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> AuthContext | None:
    if not credentials:
        return None
    token = credentials.credentials
    try:
        payload = jwt.decode(
            token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm]
        )
        return AuthContext(
            tenant_id=payload.get("tenant_id", "default"),
            user_id=payload.get("sub", ""),
            is_api_key=False,
            key_id="",
            token=payload,
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        )


async def get_auth_context(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    ctx = await verify_api_key_from_db(request, db)
    if ctx:
        return ctx
    ctx = await verify_jwt_from_header(credentials)
    if ctx:
        return ctx
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated"
    )


async def verify_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Backward-compatible: returns a dict with sub, tenant_id, is_api_key.

    Used by all existing routes via Depends(verify_token).
    Also sets request.state for downstream middleware (usage logging, rate limiting).
    """
    ctx = await get_auth_context(request, credentials, db)
    request.state.auth_context = ctx
    request.state.tenant_id = ctx.tenant_id
    request.state.key_id = ctx.key_id
    request.state.user_id = ctx.user_id

    from app.models.auth import Tenant
    result = await db.execute(select(Tenant).where(Tenant.id == ctx.tenant_id))
    tenant_row = result.scalar_one_or_none()
    request.state.plan = tenant_row.plan if tenant_row else "free"

    return ctx._token


async def verify_token_ws(token: str) -> dict:
    """WebSocket token verification — JWT only."""
    try:
        return jwt.decode(
            token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm]
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token"
        )
