"""Tests for the self-service buy flow: pay USDC -> get a key with credit
(gate/billing.py apply_purchase + POST /billing/buy + landing-page form)."""
import pytest
from fastapi.testclient import TestClient

from gate import billing

WALLET = "0x1111111111111111111111111111111111111111"
USDC = billing.USDC_BASE


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    yield


def _fake_receipt(amount_usdc=2_000_000, to_wallet=WALLET, status="0x1"):
    padded_to = "0x000000000000000000000000" + to_wallet[2:]
    padded_from = "0x000000000000000000000000" + "22" * 20
    return {"result": {"status": status, "logs": [{
        "address": USDC,
        "topics": [billing.TRANSFER_SIG, padded_from, padded_to],
        "data": hex(amount_usdc),
    }]}}


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


# ---- apply_purchase ----

def test_buy_success_creates_funded_key(monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=2_000_000))  # $2
    result = billing.apply_purchase("0x" + "ab" * 32, "acme")
    assert result["ok"] is True
    assert result["api_key"].startswith("sk-gate-")
    assert result["name"] == "acme"
    assert result["amount_cents"] == 200
    assert result["credited_cents"] == 200
    assert result["balance_cents"] == 200
    assert result["free_scans_left"] == billing.FREE_SCANS_PER_KEY
    # the new key really works
    row = billing.verify_key(result["api_key"])
    assert row and row["id"] == result["key_id"]
    # the same tx cannot fund anything else
    again = billing.apply_purchase("0x" + "ab" * 32)
    assert again["ok"] is False
    assert "already credited" in again["error"]


def test_buy_default_name(monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    result = billing.apply_purchase("0x" + "78" * 32)
    assert result["ok"] is True
    assert result["name"] == "buyer"


def test_buy_tx_already_used_by_topup(monkeypatch):
    key, key_id = billing.create_key("client")
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    topped = billing.apply_topup(key_id, "0x" + "ef" * 32)
    assert topped["ok"] is True
    result = billing.apply_purchase("0x" + "ef" * 32)
    assert result["ok"] is False
    assert "already credited" in result["error"]


def test_buy_tx_cannot_fund_topup_too(monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    bought = billing.apply_purchase("0x" + "cd" * 32)
    assert bought["ok"] is True
    key, key_id = billing.create_key("other")
    again = billing.apply_topup(key_id, "0x" + "cd" * 32)
    assert again["ok"] is False
    assert "already credited" in again["error"]


def test_buy_below_minimum(monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=500_000))  # $0.50
    result = billing.apply_purchase("0x" + "12" * 32)
    assert result["ok"] is False
    assert "minimum" in result["error"]


def test_buy_wrong_recipient(monkeypatch):
    monkeypatch.setattr(
        billing, "_rpc",
        lambda m, p: _fake_receipt(to_wallet="0x3333333333333333333333333333333333333333"))
    result = billing.apply_purchase("0x" + "34" * 32)
    assert result["ok"] is False
    assert "no USDC transfer" in result["error"]


def test_buy_without_wallet_configured(monkeypatch):
    monkeypatch.delenv("RECEIVING_WALLET")
    result = billing.apply_purchase("0x" + "56" * 32)
    assert result["ok"] is False
    assert "not configured" in result["error"]


# ---- POST /billing/buy ----

def test_buy_endpoint_success(client, monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/buy",
                    json={"tx_hash": "0x" + "99" * 32, "name": "acme"})
    assert r.status_code == 200
    body = r.json()
    assert body["api_key"].startswith("sk-gate-")
    assert body["name"] == "acme"
    assert body["balance_cents"] == 100
    assert body["balance_usd"] == 1.0
    assert body["free_scans_left"] == billing.FREE_SCANS_PER_KEY
    assert body["price_cents"] == billing.PRICE_PER_SCAN_CENTS
    assert "will not be shown again" in body["warning"]
    # the bought key works for balance
    r2 = client.get("/billing/balance", headers={"X-API-Key": body["api_key"]})
    assert r2.status_code == 200
    assert r2.json()["balance_cents"] == 100


def test_buy_endpoint_invalid_tx_hash(client):
    r = client.post("/billing/buy", json={"tx_hash": "not-a-hash"})
    assert r.status_code == 400
    assert "invalid tx_hash" in r.json()["detail"]


def test_buy_endpoint_wallet_unconfigured(client, monkeypatch):
    monkeypatch.delenv("RECEIVING_WALLET")
    r = client.post("/billing/buy", json={"tx_hash": "0x" + "aa" * 32})
    assert r.status_code == 503


def test_buy_endpoint_duplicate_tx(client, monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))
    r1 = client.post("/billing/buy", json={"tx_hash": "0x" + "bb" * 32})
    assert r1.status_code == 200
    r2 = client.post("/billing/buy", json={"tx_hash": "0x" + "bb" * 32})
    assert r2.status_code == 400
    assert "already credited" in r2.json()["detail"]


def test_buy_endpoint_below_minimum(client, monkeypatch):
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=500_000))
    r = client.post("/billing/buy", json={"tx_hash": "0x" + "cc" * 32})
    assert r.status_code == 400
    assert "minimum" in r.json()["detail"]


# ---- landing page ----

def test_landing_buy_section_with_wallet(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "__WALLET__" not in r.text
    assert WALLET in r.text
    assert "buyForm" in r.text
    assert "buyTitle" in r.text
    assert "اشترِ مفتاحك" in r.text


def test_landing_buy_section_without_wallet(client, monkeypatch):
    monkeypatch.delenv("RECEIVING_WALLET")
    r = client.get("/")
    assert r.status_code == 200
    assert "__WALLET__" not in r.text
    assert WALLET not in r.text
    assert '<code id="payTo"></code>' in r.text
    assert "buySoon" in r.text
