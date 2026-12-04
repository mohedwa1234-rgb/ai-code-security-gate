"""Tests for the referral/affiliate program (gate/referrals.py):
30% commission on referred payments for the first 12 months,
affiliate create/stats/payout/bulk endpoints, and ?ref= landing-page wiring."""
import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from gate import billing, referrals

WALLET = "0x1111111111111111111111111111111111111111"
USDC = billing.USDC_BASE
ADMIN = "test-admin-token"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    # api.py reads ADMIN_TOKEN at import; dashboard.py reads it from the
    # environment on every request — set both
    monkeypatch.setenv("ADMIN_TOKEN", ADMIN)
    import gate.api as api
    monkeypatch.setattr(api, "ADMIN_TOKEN", ADMIN)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _fake_receipt(amount_usdc=2_000_000, to_wallet=WALLET, status="0x1"):
    padded_to = "0x000000000000000000000000" + to_wallet[2:]
    padded_from = "0x000000000000000000000000" + "22" * 20
    return {"result": {"status": status, "logs": [{
        "address": USDC,
        "topics": [billing.TRANSFER_SIG, padded_from, padded_to],
        "data": hex(amount_usdc),
    }]}}


def _tx(n):
    return "0x" + ("%02x" % n) * 32


def _admin_headers():
    return {"X-Admin-Token": ADMIN}


def _make_affiliate(client, code="theo", name="Theo Browne", wallet=None):
    body = {"code": code, "name": name}
    if wallet:
        body["wallet"] = wallet
    return client.post("/affiliate/create", json=body,
                       headers=_admin_headers())


# ---- affiliate create ----

def test_create_affiliate_success(client):
    r = _make_affiliate(client, "theo", "Theo Browne",
                        wallet="0x2222222222222222222222222222222222222222")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["code"] == "theo"
    assert body["name"] == "Theo Browne"
    assert body["referral_link"] == (
        "https://ai-code-security-gate.onrender.com/?ref=theo")
    assert body["commission_rate_percent"] == 30
    assert body["commission_window_months"] == 12


def test_create_affiliate_duplicate_rejected(client):
    assert _make_affiliate(client).status_code == 200
    r = _make_affiliate(client)
    assert r.status_code == 400
    assert "already exists" in r.json()["detail"]


def test_create_affiliate_invalid_code(client):
    for bad in ("BAD CODE!", "has space", "", "-lead", "a" * 65):
        r = _make_affiliate(client, bad, "Bad")
        assert r.status_code == 400, bad
        assert "code must be" in r.json()["detail"]
    # uppercase is normalized to lowercase, not rejected
    r = _make_affiliate(client, "Theo", "Theo")
    assert r.status_code == 200
    assert r.json()["code"] == "theo"


def test_create_affiliate_missing_name(client):
    r = client.post("/affiliate/create",
                    json={"code": "theo", "name": "  "},
                    headers=_admin_headers())
    assert r.status_code == 400


def test_create_affiliate_requires_admin(client):
    r = client.post("/affiliate/create", json={"code": "theo", "name": "T"},
                    headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401
    r = client.post("/affiliate/create", json={"code": "theo", "name": "T"})
    assert r.status_code == 401


# ---- buy / topup with ref ----

def test_buy_with_valid_ref_records_30_percent(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=2_000_000))  # $2
    r = client.post("/billing/buy",
                    json={"tx_hash": _tx(0xA1), "name": "acme", "ref": "theo"})
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 1
    assert stats["total_paid_cents"] == 200
    assert stats["commission_earned_cents"] == 60  # 30% of 200
    assert stats["commission_due_cents"] == 60
    assert stats["commission_paid_cents"] == 0


def test_buy_with_unknown_ref_succeeds_with_no_commission(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/buy",
                    json={"tx_hash": _tx(0xA2), "ref": "nobody"})
    assert r.status_code == 200
    assert r.json()["balance_cents"] == 100
    # no event for the known affiliate, and the unknown code has no stats
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 0
    assert stats["total_paid_cents"] == 0
    assert client.get("/affiliate/stats",
                      params={"code": "nobody"}).status_code == 404


def test_buy_without_ref_unchanged(client, monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    r = client.post("/billing/buy", json={"tx_hash": _tx(0xA3)})
    assert r.status_code == 200
    assert r.json()["balance_cents"] == 100


def test_topup_with_ref_records_commission(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    key, _key_id = billing.create_key("client")
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/topup",
                    json={"api_key": key, "tx_hash": _tx(0xB1), "ref": "theo"})
    assert r.status_code == 200
    assert r.json()["credited_cents"] == 100
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 1
    assert stats["total_paid_cents"] == 100
    assert stats["commission_earned_cents"] == 30  # 30% of 100


def test_topup_after_12_months_records_zero_commission(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    key, key_id = billing.create_key("old-client")
    # backdate the key's creation by 400 days (> 12 months)
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    with referrals._connect() as conn:
        referrals._execute(conn, "UPDATE api_keys SET created_at = ? "
                           "WHERE id = ?", (old, key_id))
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/topup",
                    json={"api_key": key, "tx_hash": _tx(0xB2), "ref": "theo"})
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    # event recorded (audit trail) but no commission after the window
    assert stats["referred_customers"] == 1
    assert stats["total_paid_cents"] == 100
    assert stats["commission_earned_cents"] == 0
    assert stats["commission_due_cents"] == 0


def test_record_payment_unknown_affiliate_returns_none():
    assert referrals.record_payment(_tx(0xC1), "nobody", "abc-hash",
                                    "buy", 200) is None


# ---- stats + payout ----

def test_stats_math_and_payout_flow(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=2_000_000))  # $2
    r = client.post("/billing/buy",
                    json={"tx_hash": _tx(0xD1), "ref": "theo"})
    assert r.status_code == 200
    key, _ = billing.create_key("second")
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/topup",
                    json={"api_key": key, "tx_hash": _tx(0xD2), "ref": "theo"})
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 2
    assert stats["total_paid_cents"] == 300
    assert stats["commission_earned_cents"] == 90
    assert stats["commission_due_cents"] == 90
    # pay out 50c of the 90c due
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 50,
                          "tx_hash": _tx(0xE1)}, headers=_admin_headers())
    assert r.status_code == 200
    assert r.json()["commission_due_after_cents"] == 40
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["commission_paid_cents"] == 50
    assert stats["commission_due_cents"] == 40


def test_payout_over_due_rejected(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    client.post("/billing/buy", json={"tx_hash": _tx(0xD3), "ref": "theo"})
    # earned is 30c; asking for 31c must fail
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 31,
                          "tx_hash": _tx(0xE2)}, headers=_admin_headers())
    assert r.status_code == 400
    assert "exceeds commission due" in r.json()["detail"]
    # zero / negative amounts rejected too
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 0,
                          "tx_hash": _tx(0xE3)}, headers=_admin_headers())
    assert r.status_code == 400


def test_payout_duplicate_tx_rejected(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=2_000_000))
    client.post("/billing/buy", json={"tx_hash": _tx(0xD4), "ref": "theo"})
    body = {"code": "theo", "amount_cents": 10, "tx_hash": _tx(0xE4)}
    assert client.post("/affiliate/payout", json=body,
                       headers=_admin_headers()).status_code == 200
    r = client.post("/affiliate/payout", json=body,
                    headers=_admin_headers())
    assert r.status_code == 400
    assert "already recorded" in r.json()["detail"]


def test_payout_unknown_affiliate_404(client):
    r = client.post("/affiliate/payout",
                    json={"code": "ghost", "amount_cents": 10,
                          "tx_hash": _tx(0xE5)}, headers=_admin_headers())
    assert r.status_code == 404


def test_payout_requires_admin(client):
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 10,
                          "tx_hash": _tx(0xE6)},
                    headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401


# ---- bulk create ----

def test_bulk_create_three(client):
    r = client.post("/affiliate/bulk", json={"affiliates": [
        {"code": "theo", "name": "Theo Browne"},
        {"code": "gergely", "name": "Gergely Orosz"},
        {"code": "swyx", "name": "Swyx"},
    ]}, headers=_admin_headers())
    assert r.status_code == 200
    body = r.json()
    assert body["created"] == 3
    assert body["skipped_duplicate"] == 0
    assert body["invalid"] == 0
    assert body["total"] == 3
    assert [x["status"] for x in body["results"]] == ["created"] * 3
    assert body["results"][0]["referral_link"].endswith("/?ref=theo")
    # all three really exist
    for code in ("theo", "gergely", "swyx"):
        assert client.get("/affiliate/stats",
                          params={"code": code}).status_code == 200


def test_bulk_duplicate_and_invalid_do_not_block_rest(client):
    assert _make_affiliate(client, "theo", "Theo").status_code == 200
    r = client.post("/affiliate/bulk", json={"affiliates": [
        {"code": "theo", "name": "Theo again"},          # duplicate
        {"code": "simonw", "name": "Simon Willison"},    # new, valid
        {"code": "bad code!", "name": "Bad"},             # invalid code
        {"code": "noname"},                              # missing name
    ]}, headers=_admin_headers())
    assert r.status_code == 200
    body = r.json()
    assert body["created"] == 1
    assert body["skipped_duplicate"] == 1
    assert body["invalid"] == 2
    assert body["total"] == 4
    statuses = [(x["code"], x["status"]) for x in body["results"]]
    assert statuses == [("theo", "skipped-duplicate"),
                        ("simonw", "created"),
                        ("bad code!", "invalid"),
                        ("noname", "invalid")]
    assert "already exists" in body["results"][0]["reason"]
    assert "code must be" in body["results"][2]["reason"]
    assert "name is required" in body["results"][3]["reason"]
    # the valid one was created despite the bad entries
    assert client.get("/affiliate/stats",
                      params={"code": "simonw"}).status_code == 200


def test_bulk_requires_admin(client):
    r = client.post("/affiliate/bulk",
                    json={"affiliates": [{"code": "theo", "name": "T"}]},
                    headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401


# ---- dashboard admin page ----

def test_admin_dashboard_renders_affiliates_section(client):
    assert _make_affiliate(client, "theo", "Theo Browne").status_code == 200
    r = client.get("/dashboard", params={"key": ADMIN})
    assert r.status_code == 200
    assert "الشركاء (Affiliates)" in r.text
    assert "theo" in r.text
    assert "https://ai-code-security-gate.onrender.com/?ref=theo" in r.text
    assert 'action="/dashboard/affiliates"' in r.text
    assert 'action="/dashboard/affiliates/bulk"' in r.text
    assert "code, name" in r.text
    assert "showAffStats" in r.text
    assert "fillStat" in r.text
    # the login page (no token) must not show the affiliates section
    r2 = client.get("/dashboard")
    assert r2.status_code == 200
    assert "الشركاء (Affiliates)" not in r2.text


def test_dashboard_affiliate_create_form(client):
    r = client.post("/dashboard/affiliates",
                    data={"admin_token": ADMIN, "code": "theo",
                          "name": "Theo Browne", "wallet": ""})
    assert r.status_code == 200
    assert "تم إنشاء الشريك" in r.text
    assert "https://ai-code-security-gate.onrender.com/?ref=theo" in r.text
    assert client.get("/affiliate/stats",
                      params={"code": "theo"}).status_code == 200
    # duplicate shows an error but still returns the admin page (200)
    r2 = client.post("/dashboard/affiliates",
                     data={"admin_token": ADMIN, "code": "theo",
                           "name": "Theo", "wallet": ""})
    assert r2.status_code == 200
    assert "already exists" in r2.text
    # wrong admin token -> 401
    r3 = client.post("/dashboard/affiliates",
                     data={"admin_token": "wrong", "code": "x", "name": "X"})
    assert r3.status_code == 401


def test_dashboard_affiliate_bulk_form(client):
    r = client.post("/dashboard/affiliates/bulk",
                    data={"admin_token": ADMIN,
                          "lines": "theo, Theo Browne\n"
                                   "gergely, Gergely Orosz\n"
                                   "bad code!, Bad\n"})
    assert r.status_code == 200
    assert "تم إنشاء 2" in r.text
    assert "غير صالح 1" in r.text
    assert "skipped-duplicate" not in r.text  # none duplicated here
    assert "invalid" in r.text
    assert client.get("/affiliate/stats",
                      params={"code": "theo"}).status_code == 200
    assert client.get("/affiliate/stats",
                      params={"code": "gergely"}).status_code == 200
    # wrong admin token -> 401
    r2 = client.post("/dashboard/affiliates/bulk",
                     data={"admin_token": "wrong", "lines": "x, X"})
    assert r2.status_code == 401


# ---- landing page ----

def test_landing_referral_section_and_ref_js(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "أحِل وأربح 30%" in r.text
    assert "Refer & earn 30%" in r.text
    # live "My links" area replaces the old static template box
    assert 'id="myLinks"' in r.text
    assert "loadMyLinks()" in r.text
    assert "/affiliate/links?code=" in r.text
    # no hardcoded live domain on the page (gating rule)
    assert "onrender.com" not in r.text
    # the buy form captures ?ref= into localStorage and sends it
    assert "captureRef" in r.text
    assert "gate-ref" in r.text
    assert "localStorage.getItem('gate-ref')" in r.text


# ---- health endpoint: JSON for machines, readable page for browsers ----

def test_health_json_by_default(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "service": "ai-code-security-gate",
                        "version": "0.1.0"}


def test_health_html_for_browsers(client):
    r = client.get("/health",
                   headers={"Accept": "text/html,application/xhtml+xml"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Service is healthy" in r.text
    assert "Back to the gate" in r.text


def test_referral_links_render_as_own_rows(client):
    # رابط الإحالة الطويل كان يظهر مكسوراً وسط الجملة على شاشة الهاتف؛
    # صار كل رابط في صف مستقل بشارة الوسم الخاصة به وزر نسخ
    r = client.get("/")
    assert r.status_code == 200
    assert 'id="refLinksList"' in r.text
    assert "ref-link-row" in r.text
    assert "tag-badge" in r.text
    assert "refLinkExample" not in r.text
