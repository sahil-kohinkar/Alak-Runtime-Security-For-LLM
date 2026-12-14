"""Stripe billing endpoints — checkout, portal, subscription, webhooks."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.middleware.auth import verify_token
from app.models.auth import Tenant
from app.models.billing import StripeCustomer
from app.schemas.billing import (
    BillingPortalResponse,
    CheckoutSessionRequest,
    CheckoutSessionResponse,
    SubscriptionResponse,
    WebhookResponse,
)

router = APIRouter(tags=["billing"])

stripe = None


def get_stripe():
    global stripe
    if stripe is None and settings.stripe_secret_key:
        import stripe as _stripe

        _stripe.api_key = settings.stripe_secret_key
        stripe = _stripe
    return stripe


@router.post(
    "/v1/billing/create-checkout-session", response_model=CheckoutSessionResponse
)
async def create_checkout_session(
    body: CheckoutSessionRequest,
    req: Request,
    db: AsyncSession = Depends(get_db),
    auth=Depends(verify_token),
):
    s = get_stripe()
    if s is None:
        raise HTTPException(status_code=501, detail="Stripe not configured")

    tenant_id = auth.tenant_id
    result = await db.execute(
        select(StripeCustomer).where(StripeCustomer.tenant_id == tenant_id)
    )
    customer = result.scalar_one_or_none()
    stripe_customer_id = None
    if customer:
        stripe_customer_id = customer.stripe_customer_id

    success_url = (
        body.success_url or f"{settings.dashboard_url}/dashboard?checkout=success"
    )
    cancel_url = (
        body.cancel_url or f"{settings.dashboard_url}/pricing?checkout=cancelled"
    )

    try:
        session = s.checkout.Session.create(
            customer=stripe_customer_id,
            customer_email=None
            if stripe_customer_id
            else (getattr(auth, "email", None) or ""),
            mode="subscription",
            line_items=[{"price": body.price_id, "quantity": 1}],
            success_url=success_url,
            cancel_url=cancel_url,
            client_reference_id=tenant_id,
            metadata={"tenant_id": tenant_id},
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    return CheckoutSessionResponse(url=session.url, session_id=session.id)


@router.get("/v1/billing/portal", response_model=BillingPortalResponse)
async def billing_portal(
    req: Request,
    db: AsyncSession = Depends(get_db),
    auth=Depends(verify_token),
):
    s = get_stripe()
    if s is None:
        raise HTTPException(status_code=501, detail="Stripe not configured")

    result = await db.execute(
        select(StripeCustomer).where(StripeCustomer.tenant_id == auth.tenant_id)
    )
    customer = result.scalar_one_or_none()
    if not customer or not customer.stripe_customer_id:
        raise HTTPException(status_code=404, detail="No Stripe customer found")

    try:
        portal = s.billing_portal.Session.create(
            customer=customer.stripe_customer_id,
            return_url=f"{settings.dashboard_url}/dashboard",
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    return BillingPortalResponse(url=portal.url)


@router.get("/v1/billing/subscription", response_model=SubscriptionResponse)
async def get_subscription(
    req: Request,
    db: AsyncSession = Depends(get_db),
    auth=Depends(verify_token),
):
    result = await db.execute(select(Tenant).where(Tenant.id == auth.tenant_id))
    tenant = result.scalar_one_or_none()
    plan = tenant.plan if tenant else "free"

    result = await db.execute(
        select(StripeCustomer).where(StripeCustomer.tenant_id == auth.tenant_id)
    )
    customer = result.scalar_one_or_none()

    if not customer or not customer.stripe_subscription_id:
        return SubscriptionResponse(
            plan=plan, status="active" if plan != "free" else "active"
        )

    s = get_stripe()
    if s:
        try:
            sub = s.Subscription.retrieve(customer.stripe_subscription_id)
            period_end = (
                datetime.fromtimestamp(
                    sub.current_period_end, tz=timezone.utc
                ).isoformat()
                if sub.current_period_end
                else None
            )
            trial_end = (
                datetime.fromtimestamp(sub.trial_end, tz=timezone.utc).isoformat()
                if sub.trial_end
                else None
            )
            return SubscriptionResponse(
                plan=plan,
                status=sub.status,
                current_period_end=period_end,
                cancel_at_period_end=sub.cancel_at_period_end,
                trial_end=trial_end,
            )
        except Exception:
            pass

    return SubscriptionResponse(
        plan=plan,
        status=customer.subscription_status,
        current_period_end=customer.current_period_end.isoformat()
        if customer.current_period_end
        else None,
        cancel_at_period_end=customer.cancel_at_period_end,
        trial_end=customer.trial_end.isoformat() if customer.trial_end else None,
    )


@router.post("/v1/billing/webhook")
async def stripe_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    s = get_stripe()
    if s is None:
        raise HTTPException(status_code=501, detail="Stripe not configured")

    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")

    try:
        event = s.Webhook.construct_event(
            payload, sig_header, settings.stripe_webhook_secret
        )
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid payload")
    except s.error.SignatureVerificationError:
        raise HTTPException(status_code=400, detail="Invalid signature")

    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        tenant_id = session.get("metadata", {}).get("tenant_id") or session.get(
            "client_reference_id"
        )
        if tenant_id and session.get("customer"):
            result = await db.execute(
                select(StripeCustomer).where(StripeCustomer.tenant_id == tenant_id)
            )
            customer = result.scalar_one_or_none()
            subscription_id = session.get("subscription")
            if customer:
                customer.stripe_customer_id = session["customer"]
                if subscription_id:
                    customer.stripe_subscription_id = subscription_id
                customer.subscription_status = "active"
            else:
                customer = StripeCustomer(
                    tenant_id=tenant_id,
                    stripe_customer_id=session["customer"],
                    stripe_subscription_id=subscription_id or "",
                    subscription_status="active",
                )
                db.add(customer)

            if subscription_id:
                try:
                    sub = s.Subscription.retrieve(subscription_id)
                    await _update_tenant_plan(db, tenant_id, sub)
                except Exception:
                    pass

            await db.commit()

    elif event["type"] == "customer.subscription.updated":
        sub = event["data"]["object"]
        customer_id = sub.get("customer")
        if customer_id:
            result = await db.execute(
                select(StripeCustomer).where(
                    StripeCustomer.stripe_customer_id == customer_id
                )
            )
            customer = result.scalar_one_or_none()
            if customer:
                customer.subscription_status = sub.get("status", "unknown")
                customer.stripe_subscription_id = sub.get(
                    "id", customer.stripe_subscription_id
                )
                if sub.get("current_period_end"):
                    customer.current_period_end = datetime.fromtimestamp(
                        sub["current_period_end"], tz=timezone.utc
                    )
                customer.cancel_at_period_end = sub.get("cancel_at_period_end", False)
                if sub.get("trial_end"):
                    customer.trial_end = datetime.fromtimestamp(
                        sub["trial_end"], tz=timezone.utc
                    )
                await _update_tenant_plan(db, customer.tenant_id, sub)
                await db.commit()

    elif event["type"] == "customer.subscription.deleted":
        sub = event["data"]["object"]
        customer_id = sub.get("customer")
        if customer_id:
            result = await db.execute(
                select(StripeCustomer).where(
                    StripeCustomer.stripe_customer_id == customer_id
                )
            )
            customer = result.scalar_one_or_none()
            if customer:
                customer.subscription_status = "canceled"
                customer.stripe_subscription_id = ""
                result = await db.execute(
                    select(Tenant).where(Tenant.id == customer.tenant_id)
                )
                tenant = result.scalar_one_or_none()
                if tenant:
                    tenant.plan = "free"
                await db.commit()

    return WebhookResponse(received=True)


async def _update_tenant_plan(db: AsyncSession, tenant_id: str, sub) -> None:
    result = await db.execute(select(Tenant).where(Tenant.id == tenant_id))
    tenant = result.scalar_one_or_none()
    if not tenant:
        return

    items = sub.get("items", {}).get("data", [])
    for item in items:
        price_id = item.get("price", {}).get("id", "")
        if price_id in {
            settings.stripe_price_id_enterprise_monthly,
            settings.stripe_price_id_enterprise_yearly,
        }:
            tenant.plan = "enterprise"
            return
        elif price_id in {
            settings.stripe_price_id_pro_monthly,
            settings.stripe_price_id_pro_yearly,
        }:
            tenant.plan = "pro"
            return
        elif price_id in {
            settings.stripe_price_id_hobby_monthly,
            settings.stripe_price_id_hobby_yearly,
        }:
            tenant.plan = "hobby"
            return

    product_id = ""
    for item in items:
        product_id = item.get("price", {}).get("product", "")
        break

    if product_id:
        try:
            s = get_stripe()
            if s:
                s.Product.retrieve(product_id)
                tenant.plan = "pro"
        except Exception:
            pass
