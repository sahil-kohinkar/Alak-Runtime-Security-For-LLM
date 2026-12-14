"""Tests for Stripe billing routes with mocked Stripe API."""

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException, Request

from app.config import settings
from app.schemas.billing import CheckoutSessionRequest


class FakeSignatureVerificationError(Exception):
    pass


class TestBilling:
    """Stripe billing route tests — 16 mocks, 0 external calls."""

    # ─── Checkout Session ───────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_checkout_not_configured(self):
        from app.routers.billing import create_checkout_session

        body = CheckoutSessionRequest(price_id="price_xxx")
        req = MagicMock(spec=Request)
        db = AsyncMock()
        auth = MagicMock()
        auth.tenant_id = "tenant-1"

        with patch("app.routers.billing.get_stripe", return_value=None):
            with pytest.raises(HTTPException) as exc:
                await create_checkout_session(body, req, db, auth)
            assert exc.value.status_code == 501

    @pytest.mark.asyncio(loop_scope="class")
    async def test_checkout_existing_customer(self):
        from app.routers.billing import create_checkout_session

        body = CheckoutSessionRequest(price_id="price_pro_xxx")
        req = MagicMock(spec=Request)
        db_result = MagicMock()
        db_result.scalar_one_or_none.return_value = MagicMock(
            stripe_customer_id="cus_existing"
        )
        db = AsyncMock()
        db.execute.return_value = db_result
        auth = MagicMock(tenant_id="tenant-1", email="test@example.com")

        stripe_mock = MagicMock()
        stripe_session = MagicMock(
            url="https://checkout.stripe.com/test", id="cs_test_123"
        )
        stripe_mock.checkout.Session.create.return_value = stripe_session

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await create_checkout_session(body, req, db, auth)
            assert result.url == "https://checkout.stripe.com/test"
            assert result.session_id == "cs_test_123"
            stripe_mock.checkout.Session.create.assert_called_once_with(
                customer="cus_existing",
                customer_email=None,
                mode="subscription",
                line_items=[{"price": "price_pro_xxx", "quantity": 1}],
                success_url=body.success_url
                or f"{settings.dashboard_url}/dashboard?checkout=success",
                cancel_url=body.cancel_url
                or f"{settings.dashboard_url}/pricing?checkout=cancelled",
                client_reference_id="tenant-1",
                metadata={"tenant_id": "tenant-1"},
            )

    @pytest.mark.asyncio(loop_scope="class")
    async def test_checkout_new_customer(self):
        from app.routers.billing import create_checkout_session

        body = CheckoutSessionRequest(price_id="price_pro_xxx")
        req = MagicMock(spec=Request)
        db_result = MagicMock()
        db_result.scalar_one_or_none.return_value = None
        db = AsyncMock()
        db.execute.return_value = db_result
        auth = MagicMock(tenant_id="tenant-1", email="new@example.com")

        stripe_mock = MagicMock()
        stripe_session = MagicMock(url="https://checkout.stripe.com/new", id="cs_new")
        stripe_mock.checkout.Session.create.return_value = stripe_session

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await create_checkout_session(body, req, db, auth)
            assert result.url == "https://checkout.stripe.com/new"
            kw = stripe_mock.checkout.Session.create.call_args[1]
            assert kw["customer_email"] == "new@example.com"
            assert kw["customer"] is None

    @pytest.mark.asyncio(loop_scope="class")
    async def test_checkout_stripe_error(self):
        from app.routers.billing import create_checkout_session

        body = CheckoutSessionRequest(price_id="price_pro_xxx")
        req = MagicMock(spec=Request)
        db_result = MagicMock()
        db_result.scalar_one_or_none.return_value = None
        db = AsyncMock()
        db.execute.return_value = db_result
        auth = MagicMock(tenant_id="tenant-1")

        stripe_mock = MagicMock()
        stripe_mock.checkout.Session.create.side_effect = Exception("Card declined")

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with pytest.raises(HTTPException) as exc:
                await create_checkout_session(body, req, db, auth)
            assert exc.value.status_code == 400
            assert "Card declined" in exc.value.detail

    # ─── Billing Portal ─────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_portal_not_configured(self):
        from app.routers.billing import billing_portal

        req = MagicMock(spec=Request)
        db = AsyncMock()
        auth = MagicMock(tenant_id="tenant-1")

        with patch("app.routers.billing.get_stripe", return_value=None):
            with pytest.raises(HTTPException) as exc:
                await billing_portal(req, db, auth)
            assert exc.value.status_code == 501

    @pytest.mark.asyncio(loop_scope="class")
    async def test_portal_no_customer(self):
        from app.routers.billing import billing_portal

        req = MagicMock(spec=Request)
        db_result = MagicMock()
        db_result.scalar_one_or_none.return_value = None
        db = AsyncMock()
        db.execute.return_value = db_result
        auth = MagicMock(tenant_id="tenant-1")

        stripe_mock = MagicMock()
        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with pytest.raises(HTTPException) as exc:
                await billing_portal(req, db, auth)
            assert exc.value.status_code == 404

    @pytest.mark.asyncio(loop_scope="class")
    async def test_portal_success(self):
        from app.routers.billing import billing_portal

        req = MagicMock(spec=Request)
        db_result = MagicMock()
        db_result.scalar_one_or_none.return_value = MagicMock(
            stripe_customer_id="cus_existing"
        )
        db = AsyncMock()
        db.execute.return_value = db_result
        auth = MagicMock(tenant_id="tenant-1")

        stripe_mock = MagicMock()
        portal_session = MagicMock(url="https://billing.stripe.com/portal/test")
        stripe_mock.billing_portal.Session.create.return_value = portal_session

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await billing_portal(req, db, auth)
            assert result.url == "https://billing.stripe.com/portal/test"

    # ─── Subscription ──────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_subscription_no_customer(self):
        from app.routers.billing import get_subscription

        req = MagicMock(spec=Request)

        tenant_result = MagicMock()
        tenant_result.scalar_one_or_none.return_value = MagicMock(plan="free")
        customer_result = MagicMock()
        customer_result.scalar_one_or_none.return_value = None
        db = AsyncMock()
        db.execute.side_effect = [tenant_result, customer_result]
        auth = MagicMock(tenant_id="tenant-1")

        result = await get_subscription(req, db, auth)
        assert result.plan == "free"
        assert result.status == "active"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_subscription_no_subscription_id(self):
        from app.routers.billing import get_subscription

        req = MagicMock(spec=Request)

        tenant_result = MagicMock()
        tenant_result.scalar_one_or_none.return_value = MagicMock(plan="pro")
        customer_result = MagicMock()
        existing = MagicMock(stripe_subscription_id="")
        customer_result.scalar_one_or_none.return_value = existing
        db = AsyncMock()
        db.execute.side_effect = [tenant_result, customer_result]
        auth = MagicMock(tenant_id="tenant-1")

        result = await get_subscription(req, db, auth)
        assert result.plan == "pro"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_subscription_with_stripe(self):
        from app.routers.billing import get_subscription

        req = MagicMock(spec=Request)

        tenant_result = MagicMock()
        tenant_result.scalar_one_or_none.return_value = MagicMock(plan="pro")
        customer_result = MagicMock()
        customer_result.scalar_one_or_none.return_value = MagicMock(
            stripe_subscription_id="sub_active"
        )
        db = AsyncMock()
        db.execute.side_effect = [tenant_result, customer_result]
        auth = MagicMock(tenant_id="tenant-1")

        stripe_mock = MagicMock()
        stripe_sub = MagicMock(
            current_period_end=2_000_000_000,
            status="active",
            cancel_at_period_end=False,
            trial_end=None,
        )
        stripe_mock.Subscription.retrieve.return_value = stripe_sub

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await get_subscription(req, db, auth)
            assert result.plan == "pro"
            assert result.status == "active"
            expected = datetime.fromtimestamp(
                2_000_000_000, tz=timezone.utc
            ).isoformat()
            assert result.current_period_end == expected
            assert result.trial_end is None

    # ─── Webhook ──────────────────────────────────────────────────

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_invalid_payload(self):
        from app.routers.billing import stripe_webhook

        req = AsyncMock()
        req.body.return_value = b"invalid"
        req.headers = {"stripe-signature": "sig"}
        db = AsyncMock()

        stripe_mock = MagicMock()
        stripe_mock.Webhook.construct_event.side_effect = ValueError("bad payload")

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with pytest.raises(HTTPException) as exc:
                await stripe_webhook(req, db)
            assert exc.value.status_code == 400
            assert "Invalid payload" in exc.value.detail

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_invalid_signature(self):
        from app.routers.billing import stripe_webhook

        req = AsyncMock()
        req.body.return_value = b"{}"
        req.headers = {"stripe-signature": "bad"}
        db = AsyncMock()

        stripe_mock = MagicMock()
        stripe_mock.error.SignatureVerificationError = FakeSignatureVerificationError
        stripe_mock.Webhook.construct_event.side_effect = (
            FakeSignatureVerificationError("nope")
        )

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with pytest.raises(HTTPException) as exc:
                await stripe_webhook(req, db)
            assert exc.value.status_code == 400
            assert "Invalid signature" in exc.value.detail

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_checkout_completed(self):
        from app.models.billing import StripeCustomer
        from app.routers.billing import stripe_webhook

        event = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": "cus_new123",
                    "subscription": "sub_new123",
                    "metadata": {"tenant_id": "tenant-1"},
                    "client_reference_id": "tenant-1",
                }
            },
        }
        req = AsyncMock()
        req.body.return_value = json.dumps(event).encode()
        req.headers = {"stripe-signature": "sig"}

        cust_result = MagicMock()
        cust_result.scalar_one_or_none.return_value = None

        tenant = MagicMock(plan="free")
        ten_result = MagicMock()
        ten_result.scalar_one_or_none.return_value = tenant

        db = AsyncMock()
        db.add = MagicMock()
        db.execute.side_effect = [cust_result, ten_result]

        stripe_mock = MagicMock()
        stripe_mock.Webhook.construct_event.return_value = event
        stripe_sub = {"items": {"data": [{"price": {"id": "price_pro_xxx"}}]}}
        stripe_mock.Subscription.retrieve.return_value = stripe_sub

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with patch.object(settings, "stripe_price_id_pro", "price_pro_xxx"):
                result = await stripe_webhook(req, db)
                assert result.received is True
                db.add.assert_called_once()
                c = db.add.call_args[0][0]
                assert isinstance(c, StripeCustomer)
                assert c.tenant_id == "tenant-1"
                assert c.stripe_customer_id == "cus_new123"
                db.commit.assert_called_once()
                assert tenant.plan == "pro"

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_checkout_no_subscription(self):
        from app.models.billing import StripeCustomer
        from app.routers.billing import stripe_webhook

        event = {
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": "cus_no_sub",
                    "metadata": {"tenant_id": "tenant-1"},
                    "client_reference_id": "tenant-1",
                }
            },
        }
        req = AsyncMock()
        req.body.return_value = json.dumps(event).encode()
        req.headers = {"stripe-signature": "sig"}

        cust_result = MagicMock()
        cust_result.scalar_one_or_none.return_value = None
        db = AsyncMock()
        db.add = MagicMock()
        db.execute.return_value = cust_result

        stripe_mock = MagicMock()
        stripe_mock.Webhook.construct_event.return_value = event

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await stripe_webhook(req, db)
            assert result.received is True
            db.add.assert_called_once()
            c = db.add.call_args[0][0]
            assert isinstance(c, StripeCustomer)
            assert c.stripe_subscription_id == ""
            db.commit.assert_called_once()

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_subscription_updated(self):
        from app.routers.billing import stripe_webhook

        period_end = 2_000_000_000
        trial_end = 1_900_000_000
        event = {
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "customer": "cus_existing",
                    "id": "sub_updated",
                    "status": "past_due",
                    "current_period_end": period_end,
                    "cancel_at_period_end": True,
                    "trial_end": trial_end,
                    "items": {"data": [{"price": {"id": "price_ent_xxx"}}]},
                }
            },
        }
        req = AsyncMock()
        req.body.return_value = json.dumps(event).encode()
        req.headers = {"stripe-signature": "sig"}

        existing = MagicMock(
            tenant_id="tenant-1",
            subscription_status="active",
            stripe_subscription_id="sub_old",
            cancel_at_period_end=False,
            current_period_end=None,
            trial_end=None,
        )
        cust_result = MagicMock()
        cust_result.scalar_one_or_none.return_value = existing

        tenant = MagicMock(plan="pro")
        ten_result = MagicMock()
        ten_result.scalar_one_or_none.return_value = tenant

        db = AsyncMock()
        db.execute.side_effect = [cust_result, ten_result]

        stripe_mock = MagicMock()
        stripe_mock.Webhook.construct_event.return_value = event

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            with patch.object(settings, "stripe_price_id_enterprise", "price_ent_xxx"):
                result = await stripe_webhook(req, db)
                assert result.received is True
                assert existing.subscription_status == "past_due"
                assert existing.stripe_subscription_id == "sub_updated"
                assert existing.cancel_at_period_end is True
                assert existing.current_period_end == datetime.fromtimestamp(
                    period_end, tz=timezone.utc
                )
                assert existing.trial_end == datetime.fromtimestamp(
                    trial_end, tz=timezone.utc
                )
                assert tenant.plan == "enterprise"
                db.commit.assert_called_once()

    @pytest.mark.asyncio(loop_scope="class")
    async def test_webhook_subscription_deleted(self):
        from app.routers.billing import stripe_webhook

        event = {
            "type": "customer.subscription.deleted",
            "data": {"object": {"customer": "cus_existing"}},
        }
        req = AsyncMock()
        req.body.return_value = json.dumps(event).encode()
        req.headers = {"stripe-signature": "sig"}

        existing = MagicMock(
            tenant_id="tenant-1",
            stripe_subscription_id="sub_to_cancel",
            subscription_status="active",
        )
        cust_result = MagicMock()
        cust_result.scalar_one_or_none.return_value = existing

        tenant = MagicMock(plan="pro")
        ten_result = MagicMock()
        ten_result.scalar_one_or_none.return_value = tenant

        db = AsyncMock()
        db.execute.side_effect = [cust_result, ten_result]

        stripe_mock = MagicMock()
        stripe_mock.Webhook.construct_event.return_value = event

        with patch("app.routers.billing.get_stripe", return_value=stripe_mock):
            result = await stripe_webhook(req, db)
            assert result.received is True
            assert existing.subscription_status == "canceled"
            assert existing.stripe_subscription_id == ""
            assert tenant.plan == "free"
            db.commit.assert_called_once()
