"""Tests for tagged referral links (gate/referrals.py + api.py):
minting a new unique link per extraction, ref+l attribution through
buy/topup, per-link stats with clear statuses (pending/converted,
due/paid) + Arabic labels, and GET /affiliate/links."""
import os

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


def _make_affiliate(client, code="theo", name="Theo Browne"):
    return client.post("/affiliate/create", json={"code": code, "name": name},
                       headers=_admin_headers())


def _mint(client, code="theo", tag="youtube", headers=None):
    return client.post("/affiliate/link", json={"code": code, "tag": tag},
                       headers=headers if headers is not None
                       else _admin_headers())


def _buy(client, tx, ref=None, link_token=None, amount_usdc=2_000_000,
         monkeypatch=None):
    if monkeypatch is not None:
        monkeypatch.setattr(billing, "_rpc",
                            lambda m, p: _fake_receipt(amount_usdc))
    body = {"tx_hash": tx}
    if ref:
        body["ref"] = ref
    if link_token:
        body["link_token"] = link_token
    return client.post("/billing/buy", json=body)


# ---- minting ----

def test_mint_twice_same_tag_yields_two_different_links(client):
    assert _make_affiliate(client).status_code == 200
    r1 = _mint(client, "theo", "youtube")
    r2 = _mint(client, "theo", "youtube")
    assert r1.status_code == 200 and r2.status_code == 200
    b1, b2 = r1.json(), r2.json()
    assert b1["ok"] is True and b2["ok"] is True
    assert b1["code"] == "theo" and b1["tag"] == "youtube"
    assert b1["token"] != b2["token"]
    assert b1["link"] != b2["link"]
    assert b1["link"] == (
        f"https://ai-code-security-gate.onrender.com/?ref=theo&l={b1['token']}")
    assert b2["link"].endswith(f"&l={b2['token']}")
    # both links resolve
    assert referrals.get_link(b1["token"])["tag"] == "youtube"
    assert referrals.get_link(b2["token"])["tag"] == "youtube"


def test_mint_unknown_code_404(client):
    r = _mint(client, "ghost", "youtube")
    assert r.status_code == 404
    assert "unknown affiliate code" in r.json()["detail"]


def test_mint_requires_admin(client):
    assert _make_affiliate(client).status_code == 200
    r = _mint(client, headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401
    r = _mint(client, headers={})
    assert r.status_code == 401


def test_mint_invalid_tag_400(client):
    assert _make_affiliate(client).status_code == 200
    for bad in ("", "   ", "x" * 65):
        r = _mint(client, "theo", bad)
        assert r.status_code == 400, repr(bad)
        assert "tag" in r.json()["detail"]


def test_mint_caller_supplied_token_is_ignored(client):
    assert _make_affiliate(client).status_code == 200
    r = client.post("/affiliate/link",
                    json={"code": "theo", "tag": "youtube",
                          "token": "my-chosen-token"},
                    headers=_admin_headers())
    assert r.status_code == 200
    assert r.json()["token"] != "my-chosen-token"
    assert "my-chosen-token" not in r.json()["link"]


# ---- attribution through buy ----

def test_buy_with_tagged_link_records_attribution(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    token = _mint(client, "theo", "youtube").json()["token"]
    r = _buy(client, _tx(0xA1), ref="theo", link_token=token,
             monkeypatch=monkeypatch)
    assert r.status_code == 200
    key_id = r.json()["key_id"]
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    # top-level fields unchanged
    assert stats["referred_customers"] == 1
    assert stats["total_paid_cents"] == 200
    assert stats["commission_earned_cents"] == 60
    # per-link breakdown
    assert "links" in stats and "referrals" in stats
    by_tag = {x["tag"]: x for x in stats["links"]}
    assert by_tag["youtube"]["token"] == token
    assert by_tag["youtube"]["keys_count"] == 1
    assert by_tag["youtube"]["paid_total_cents"] == 200
    assert by_tag["youtube"]["commission_cents"] == 60
    assert by_tag["youtube"]["commission_due_cents"] == 60
    assert by_tag["youtube"]["commission_paid_cents"] == 0
    assert by_tag["base"]["keys_count"] == 0
    assert by_tag["base"]["token"] is None
    # referrals list: converted, tagged, Arabic labels
    assert len(stats["referrals"]) == 1
    ref = stats["referrals"][0]
    assert ref["key_id"] == key_id
    assert ref["link_token"] == token
    assert ref["tag"] == "youtube"
    assert ref["status"] == "converted"
    assert ref["status_ar"] == "تم الدفع"
    assert ref["paid_total_cents"] == 200
    assert ref["commission_cents"] == 60
    assert ref["commission_status"] == "due"
    assert ref["commission_status_ar"] == "مستحق"


def test_buy_with_ref_only_is_legacy_base_attribution(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    r = _buy(client, _tx(0xA2), ref="theo", monkeypatch=monkeypatch)
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    by_tag = {x["tag"]: x for x in stats["links"]}
    assert by_tag["base"]["keys_count"] == 1
    assert by_tag["base"]["paid_total_cents"] == 200
    assert by_tag["base"]["commission_cents"] == 60
    assert len(stats["referrals"]) == 1
    ref = stats["referrals"][0]
    assert ref["link_token"] is None
    assert ref["tag"] is None
    assert ref["status"] == "converted"


def test_unknown_link_token_falls_back_to_ref(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    r = _buy(client, _tx(0xA3), ref="theo", link_token="bogus-token",
             monkeypatch=monkeypatch)
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 1
    ref = stats["referrals"][0]
    assert ref["link_token"] is None
    assert ref["status"] == "converted"


def test_pending_status_for_key_without_payment(client):
    assert _make_affiliate(client).status_code == 200
    _key, key_id = billing.create_key("pending-client")
    referrals.record_attribution("theo", None, None, key_id,
                                 "key_created", 0, 0, "pending")
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referred_customers"] == 0  # no payment yet
    assert len(stats["referrals"]) == 1
    ref = stats["referrals"][0]
    assert ref["key_id"] == key_id
    assert ref["status"] == "pending"
    assert ref["status_ar"] == "بانتظار الدفع"
    assert ref["paid_total_cents"] == 0
    assert ref["commission_cents"] == 0
    assert ref["commission_status"] == "due"
    assert ref["commission_status_ar"] == "مستحق"
    by_tag = {x["tag"]: x for x in stats["links"]}
    assert by_tag["base"]["keys_count"] == 1
    assert by_tag["base"]["paid_total_cents"] == 0


# ---- attribution through topup ----

def test_topup_with_tagged_link_converts(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    token = _mint(client, "theo", "x").json()["token"]
    key, key_id = billing.create_key("client")
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(1_000_000))  # $1
    r = client.post("/billing/topup",
                    json={"api_key": key, "tx_hash": _tx(0xB1),
                          "ref": "theo", "link_token": token})
    assert r.status_code == 200
    assert r.json()["credited_cents"] == 100
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert len(stats["referrals"]) == 1
    ref = stats["referrals"][0]
    assert ref["key_id"] == key_id
    assert ref["link_token"] == token
    assert ref["tag"] == "x"
    assert ref["status"] == "converted"
    assert ref["paid_total_cents"] == 100
    assert ref["commission_cents"] == 30


# ---- links endpoint ----

def test_links_endpoint_lists_base_plus_tagged(client):
    assert _make_affiliate(client).status_code == 200
    t1 = _mint(client, "theo", "youtube").json()["token"]
    t2 = _mint(client, "theo", "x").json()["token"]
    r = client.get("/affiliate/links", params={"code": "theo"})
    assert r.status_code == 200
    body = r.json()
    assert body["code"] == "theo"
    assert body["name"] == "Theo Browne"
    assert body["referral_link"].endswith("/?ref=theo")
    assert len(body["links"]) == 3
    assert body["links"][0]["tag"] == "base"
    assert body["links"][0]["token"] is None
    tokens = {x["token"] for x in body["links"]}
    assert {t1, t2} <= tokens
    for link in body["links"]:
        assert "keys_count" in link
        assert "paid_total_cents" in link
        assert "commission_cents" in link
        assert "commission_due_cents" in link
        assert "commission_paid_cents" in link


def test_links_unknown_code_404(client):
    r = client.get("/affiliate/links", params={"code": "ghost"})
    assert r.status_code == 404


# ---- payout allocation flips commission status ----

def test_payout_marks_referral_paid(client, monkeypatch):
    assert _make_affiliate(client).status_code == 200
    token = _mint(client, "theo", "youtube").json()["token"]
    r = _buy(client, _tx(0xD1), ref="theo", link_token=token,
             monkeypatch=monkeypatch)
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referrals"][0]["commission_status"] == "due"
    # partial payout keeps it due
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 30,
                          "tx_hash": _tx(0xE1)}, headers=_admin_headers())
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    assert stats["referrals"][0]["commission_status"] == "due"
    assert stats["referrals"][0]["commission_due_cents"] == 30
    assert stats["links"][1]["commission_due_cents"] == 30
    # full payout flips it to paid
    r = client.post("/affiliate/payout",
                    json={"code": "theo", "amount_cents": 30,
                          "tx_hash": _tx(0xE2)}, headers=_admin_headers())
    assert r.status_code == 200
    stats = client.get("/affiliate/stats", params={"code": "theo"}).json()
    ref = stats["referrals"][0]
    assert ref["commission_status"] == "paid"
    assert ref["commission_status_ar"] == "مدفوع"
    assert ref["commission_due_cents"] == 0
    assert stats["links"][1]["commission_due_cents"] == 0
    assert stats["links"][1]["commission_paid_cents"] == 60


# ---- landing page wiring ----

def test_landing_captures_ref_and_link_token(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "gate-ref-link" in r.text
    assert "captureRef" in r.text
    assert "link_token" in r.text
    # tagged links explained (ar + en)
    assert "بوسم خاص" in r.text
    assert "tagged link" in r.text
    # no hardcoded live domain on the page
    assert "onrender.com" not in r.text


# ---- live "My links" display on the landing page ----

def test_landing_my_links_ui(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'id="myLinks"' in r.text
    assert 'id="refCode"' in r.text
    assert 'id="refLinksList"' in r.text
    assert 'id="refLinksMsg"' in r.text
    assert "loadMyLinks()" in r.text
    assert "/affiliate/links?code=" in r.text
    assert "tag-badge" in r.text
    assert "ref-link-row" in r.text
    # friendly errors in both languages
    assert "لا توجد روابط لهذا الكود" in r.text
    assert "No links for this code" in r.text
    assert "تعذّر تحميل الروابط" in r.text
    assert "Could not load the links" in r.text
    # the static template box is gone — real links replace it
    assert "refLinkExample" not in r.text
    assert "onrender.com" not in r.text


def test_links_mohammed_shape(client):
    _make_affiliate(client, code="mohammed", name="Mohammed Edwan")
    assert _mint(client, code="mohammed", tag="main").status_code == 200
    r = client.get("/affiliate/links", params={"code": "mohammed"})
    assert r.status_code == 200
    d = r.json()
    assert d["code"] == "mohammed"
    assert len(d["links"]) == 2
    base, main = d["links"]
    assert base["tag"] == "base"
    assert base["token"] is None
    assert base["link"].endswith("/?ref=mohammed")
    assert main["tag"] == "main"
    assert main["token"]
    assert "l=" + main["token"] in main["link"]
    for row in d["links"]:
        for field in ("keys_count", "paid_total_cents", "commission_cents",
                      "commission_paid_cents", "commission_due_cents"):
            assert field in row
