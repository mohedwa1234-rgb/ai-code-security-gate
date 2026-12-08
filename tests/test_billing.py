"""Tests for pay-per-call billing (gate/billing.py + API + MCP)."""
import os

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


def _make_key(name="client"):
    key, key_id = billing.create_key(name)
    return key, key_id


# ---- keys & charging ----

def test_create_verify_and_wrong_key():
    key, key_id = _make_key()
    assert key.startswith("sk-gate-")
    row = billing.verify_key(key)
    assert row and row["id"] == key_id and row["name"] == "client"
    assert billing.verify_key("sk-gate-nope") is None
    assert billing.verify_key("") is None


def test_free_scans_then_charge_then_insufficient():
    key, key_id = _make_key()
    for _ in range(billing.FREE_SCANS_PER_KEY):
        info = billing.charge(key_id, endpoint="scan")
        assert info["charged_cents"] == 0
    with pytest.raises(billing.InsufficientBalance) as exc:
        billing.charge(key_id, endpoint="scan")
    assert exc.value.balance_cents == 0
    assert exc.value.free_scans_left == 0
    # credit $1 -> 20 paid scans at 5c
    billing.credit(key_id, 100)
    info = billing.charge(key_id, endpoint="scan")
    assert info["charged_cents"] == billing.PRICE_PER_SCAN_CENTS == 5
    assert info["balance_cents"] == 95


# ---- top-up verification (mocked Base RPC) ----

def test_topup_success_and_duplicate(monkeypatch):
    key, key_id = _make_key()
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=2_000_000))  # $2
    result = billing.apply_topup(key_id, "0x" + "ab" * 32)
    assert result["ok"] is True
    assert result["credited_cents"] == 200
    assert result["balance_cents"] == 200
    # same tx again -> rejected
    again = billing.apply_topup(key_id, "0x" + "ab" * 32)
    assert again["ok"] is False
    assert "already credited" in again["error"]


def test_topup_wrong_recipient_and_failed_tx(monkeypatch):
    key, key_id = _make_key()
    monkeypatch.setattr(
        billing, "_rpc",
        lambda m, p: _fake_receipt(to_wallet="0x3333333333333333333333333333333333333333"))
    result = billing.apply_topup(key_id, "0x" + "cd" * 32)
    assert result["ok"] is False
    assert "no USDC transfer" in result["error"]

    monkeypatch.setattr(billing, "_rpc", lambda m, p: _fake_receipt(status="0x0"))
    result = billing.apply_topup(key_id, "0x" + "ef" * 32)
    assert result["ok"] is False
    assert "failed" in result["error"]


def test_topup_below_minimum(monkeypatch):
    key, key_id = _make_key()
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=500_000))  # $0.50
    result = billing.apply_topup(key_id, "0x" + "12" * 32)
    assert result["ok"] is False
    assert "minimum" in result["error"]


def test_topup_without_wallet_configured(monkeypatch):
    monkeypatch.delenv("RECEIVING_WALLET")
    key, key_id = _make_key()
    result = billing.apply_topup(key_id, "0x" + "34" * 32)
    assert result["ok"] is False
    assert "not configured" in result["error"]


# ---- Postgres compatibility (Neon) ----

def test_execute_translates_placeholders_for_postgres(monkeypatch):
    """SQL مكتوب بـ `?` يُترجم إلى `%s` عندما يكون DATABASE_URL مضبوطاً."""
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@host/db")
    seen = {}

    class FakeConn:
        def execute(self, sql, params=()):
            seen["sql"] = sql
            seen["params"] = params

    billing._execute(FakeConn(), "SELECT * FROM api_keys WHERE key_hash = ?", ("x",))
    assert seen["sql"] == "SELECT * FROM api_keys WHERE key_hash = %s"
    assert seen["params"] == ("x",)


def test_execute_keeps_placeholders_for_sqlite(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    seen = {}

    class FakeConn:
        def execute(self, sql, params=()):
            seen["sql"] = sql

    billing._execute(FakeConn(), "SELECT * FROM api_keys WHERE key_hash = ?", ("x",))
    assert seen["sql"] == "SELECT * FROM api_keys WHERE key_hash = ?"


def test_pg_ddl_uses_serial():
    assert "SERIAL PRIMARY KEY" in billing._PG_DDL
    assert "INTEGER PRIMARY KEY" in billing._SQLITE_DDL


# ---- REST API ----

@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def test_scan_requires_key(client):
    """لا تجربة مجانية: /scan بدون مفتاح يرجع 401."""
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": "x = 1"}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_scan_with_key_is_metered(client):
    key, _ = _make_key()
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": 'API_KEY = "sk-live-1234567890abcdef"'}]},
        headers={"X-API-Key": key})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "FAIL"
    assert body["billing"]["charged_cents"] == 0  # first of 20 free
    assert body["billing"]["free_scans_left"] == billing.FREE_SCANS_PER_KEY - 1


def test_scan_invalid_key_401(client):
    r = client.post("/scan", json={"files": []},
                    headers={"X-API-Key": "sk-gate-nope"})
    assert r.status_code == 401


def test_scan_out_of_credit_402(client):
    key, key_id = _make_key()
    for _ in range(billing.FREE_SCANS_PER_KEY):
        billing.charge(key_id, endpoint="scan")
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": "x = 1"}]}, headers={"X-API-Key": key})
    assert r.status_code == 402
    detail = r.json()["detail"]
    assert detail["error"] == "insufficient_balance"
    assert detail["pay"]["token"] == "USDC"
    assert detail["pay"]["network"] == "Base"
    assert detail["price_cents"] == 5


def test_billing_key_admin_and_balance(client, monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "admin-secret")
    import gate.api as api
    monkeypatch.setattr(api, "ADMIN_TOKEN", "admin-secret")
    r = client.post("/billing/key", json={"name": "acme"},
                    headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401
    r = client.post("/billing/key", json={"name": "acme"},
                    headers={"X-Admin-Token": "admin-secret"})
    assert r.status_code == 200
    new_key = r.json()["api_key"]
    assert new_key.startswith("sk-gate-")
    r = client.get("/billing/balance", headers={"X-API-Key": new_key})
    assert r.status_code == 200
    assert r.json()["free_scans_left"] == billing.FREE_SCANS_PER_KEY


def test_billing_credit_admin(client, monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "admin-secret")
    import gate.api as api
    monkeypatch.setattr(api, "ADMIN_TOKEN", "admin-secret")
    r = client.post("/billing/key", json={"name": "gift"},
                    headers={"X-Admin-Token": "admin-secret"})
    assert r.status_code == 200
    key_id = r.json()["key_id"]
    new_key = r.json()["api_key"]
    # wrong admin token
    r = client.post("/billing/credit", json={"key_id": key_id, "cents": 3000},
                    headers={"X-Admin-Token": "wrong"})
    assert r.status_code == 401
    # bad amounts
    for cents in (0, -5, 10_001):
        r = client.post("/billing/credit", json={"key_id": key_id, "cents": cents},
                        headers={"X-Admin-Token": "admin-secret"})
        assert r.status_code == 400
    # unknown key
    r = client.post("/billing/credit", json={"key_id": 999999, "cents": 100},
                    headers={"X-Admin-Token": "admin-secret"})
    assert r.status_code == 404
    # grant $30 (month key): 600 scans of value
    r = client.post("/billing/credit", json={"key_id": key_id, "cents": 3000},
                    headers={"X-Admin-Token": "admin-secret"})
    assert r.status_code == 200
    assert r.json()["balance_cents"] == 3000
    assert r.json()["credited_cents"] == 3000
    r = client.get("/billing/balance", headers={"X-API-Key": new_key})
    assert r.status_code == 200
    assert r.json()["balance_cents"] == 3000


def test_mcp_mounted_on_same_service(client):
    """MCP over HTTP مركَّب على نفس خدمة الـ API — يحمي من كسر الربط
    (lifespan والمسار) عند أي تعديل لاحق."""
    r = client.post("/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2024-11-05",
                                     "capabilities": {},
                                     "clientInfo": {"name": "test", "version": "0"}}},
                    headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 200


def test_billing_topup_endpoint(client, monkeypatch):
    key, key_id = _make_key()
    monkeypatch.setattr(billing, "_rpc",
                        lambda m, p: _fake_receipt(amount_usdc=1_000_000))  # $1
    r = client.post("/billing/topup",
                    json={"api_key": key, "tx_hash": "0x" + "99" * 32})
    assert r.status_code == 200
    assert r.json()["credited_cents"] == 100
    assert r.json()["balance_cents"] == 100
