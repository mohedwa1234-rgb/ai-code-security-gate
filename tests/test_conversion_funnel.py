"""Conversion funnel: out-of-scans (402) and landing pricing point to the
$10 top-up (200 scans) and the subscription plans, honestly noting that
card checkout is not live yet while USDC top-up works today."""

import pytest
from fastapi.testclient import TestClient

from gate import billing


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def test_upgrade_block_contents():
    u = billing.upgrade_block()
    assert u["recommended_topup"]["usd"] == 10
    assert u["recommended_topup"]["scans"] == 200
    plans = {p["name"]: p for p in u["subscription_plans"]}
    assert plans["Starter"]["price_usd_month"] == 10
    assert plans["Pro"]["price_usd_month"] == 40
    assert plans["Advanced"]["price_usd_month"] == 120
    assert all(p["trial_days"] == 7 for p in plans.values())
    assert u["pricing_url"].endswith("/#pricing")
    # Honest about card checkout not being live yet.
    assert "opening soon" in u["subscription_note"]


def test_scan_402_points_to_topup_and_plans():
    d = billing.payment_instructions(0, 0)
    assert "$10" in d["message"] and "200 scans" in d["message"]
    assert "Starter $10/mo" in d["message"]
    assert d["upgrade"]["recommended_topup"]["scans"] == 200


def test_tool_402_points_to_topup_and_plans():
    d = billing.tool_payment_instructions("memory", 2, 0, 0)
    assert "$10" in d["message"] and "200" in d["message"]
    assert d["upgrade"]["subscription_plans"][0]["name"] == "Starter"


def test_landing_pricing_section_both_languages(client):
    html = client.get("/").text
    assert 'id="pricing"' in html
    for key in ("pricingTitle", "pricingIntro", "pricingPlans",
                "pricingNote"):
        assert f'data-i18n="{key}"' in html, key
    # English strings live in the I18N dict; Arabic is server-rendered.
    assert "Starter" in html and "$10/mo" in html and "$40/mo" in html
    assert "$120/mo" in html and "7-day free trial" in html
    assert "200 فحص" in html
