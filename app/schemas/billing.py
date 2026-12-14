"""Pydantic schemas for Stripe billing."""

from typing import Optional

from pydantic import BaseModel


class CheckoutSessionRequest(BaseModel):
    price_id: str
    success_url: str = ""
    cancel_url: str = ""


class CheckoutSessionResponse(BaseModel):
    url: str
    session_id: str


class BillingPortalResponse(BaseModel):
    url: str


class SubscriptionResponse(BaseModel):
    plan: str
    status: str
    current_period_end: Optional[str] = None
    cancel_at_period_end: bool = False
    trial_end: Optional[str] = None


class WebhookResponse(BaseModel):
    received: bool
