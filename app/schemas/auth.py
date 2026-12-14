from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class RegisterRequest(BaseModel):
    email: str
    password: str
    display_name: str = ""
    tenant_name: str = ""


class RegisterResponse(BaseModel):
    tenant_id: str
    user_id: str
    access_token: str
    token_type: str = "bearer"


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    refresh_token: str = ""
    tenant_id: str
    user_id: str
    display_name: str = ""


class TokenRefreshRequest(BaseModel):
    refresh_token: str


class TokenRefreshResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class APIKeyCreate(BaseModel):
    name: str = ""
    expires_in_days: Optional[int] = None


class APIKeyResponse(BaseModel):
    id: str
    prefix: str
    name: str
    is_active: bool
    created_at: datetime
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None


class APIKeyCreatedResponse(BaseModel):
    api_key: str
    id: str
    prefix: str
    name: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


class UsageStatsResponse(BaseModel):
    total_requests: int = 0
    by_endpoint: dict = {}
    by_day: dict = {}
    remaining_quota: int = 0
    plan: str = "free"
    period_start: str = ""
    period_end: str = ""
