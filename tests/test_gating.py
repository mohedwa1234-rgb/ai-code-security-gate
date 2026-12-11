"""Tests for paid-only access: no free public API, no free try-it scan.

POST /scan, /scan/batch and /scan/mcp require a valid X-API-Key (401
without one); the 20 free scans per key still apply. The landing page
shows no API base URL and no free scan UI, but keeps the buy section.
POST /webhook/github stays keyless by design (GitHub Action path).
"""
import pytest
from fastapi.testclient import TestClient

from gate import billing

WALLET = "0x1111111111111111111111111111111111111111"
CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n"
SECRET = 'API_KEY = "sk-live-1234567890abcdef"\n'
MCP_CLEAN = {"mcpServers": {"notes": {"command": "npx",
                                      "args": ["-y", "notes-server"],
                                      "env": {}}}}


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _make_key(name="client"):
    key, _ = billing.create_key(name)
    return key


# ---- the three gated endpoints: 401 without a key ----

def test_scan_requires_key(client):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_scan_batch_requires_key(client):
    r = client.post("/scan/batch", json={"files": [
        {"path": "app.py", "content": CLEAN}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_scan_mcp_requires_key(client):
    r = client.post("/scan/mcp", json={"name": "mcp.json",
                                       "config": MCP_CLEAN})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


# ---- with a valid key: works, free scans first ----

def test_scan_with_key_uses_free_scans_first(client):
    key = _make_key()
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": SECRET}]},
        headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "FAIL"
    assert b["billing"]["charged_cents"] == 0
    assert b["billing"]["free_scans_left"] == billing.FREE_SCANS_PER_KEY - 1


def test_scan_empty_files_400_no_charge(client):
    """Empty files list: 400 before any charge — the free pool and the
    paid balance are untouched, and nothing lands in the usage log."""
    key = _make_key()
    row = billing.verify_key(key)
    before_left = billing.free_scans_left(row)
    before_balance = row["balance_cents"]
    r = client.post("/scan", json={"files": []},
                    headers={"X-API-Key": key})
    assert r.status_code == 400, r.text
    after = billing.verify_key(key)
    assert billing.free_scans_left(after) == before_left
    assert after["balance_cents"] == before_balance
    with billing._connect() as conn:
        n = billing._execute(
            conn, "SELECT COUNT(*) AS c FROM usage_log WHERE key_id = ?",
            (row["id"],)).fetchone()["c"]
    assert n == 0


def test_scan_batch_with_key_uses_free_scans_first(client):
    key = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "app.py", "content": CLEAN},
        {"path": "bad.py", "content": SECRET}]},
        headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["clean_count"] == 1 and b["quarantined_count"] == 1
    assert b["billing"]["charged_cents"] == 0
    assert b["billing"]["free_scans_left"] == billing.FREE_SCANS_PER_KEY - 2


def test_scan_mcp_with_key_works(client):
    key = _make_key()
    r = client.post("/scan/mcp", json={"name": "mcp.json",
                                       "config": MCP_CLEAN},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"
    assert r.json()["recommendation"] == "safe to connect"


# ---- the webhook stays keyless (GitHub Action integration) ----

def test_webhook_still_keyless(client):
    r = client.post("/webhook/github", json={
        "repository": "owner/repo", "pull_number": 1,
        "files": [{"path": "app.py", "content": CLEAN}]})
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"


# ---- landing page: no API URL, no free scan UI, buy section kept ----

def test_landing_has_no_api_url(client):
    r = client.get("/")
    assert r.status_code == 200
    t = r.text
    assert "__ORIGIN__" not in t
    assert "onrender.com" not in t
    assert "apiBase" not in t
    assert "استخدام الـ API" not in t
    assert "Using the API" not in t
    assert "نسخ الرابط" not in t


def test_landing_keeps_buy_section_and_dashboard(client):
    r = client.get("/")
    assert r.status_code == 200
    t = r.text
    assert "buyForm" in t
    assert "buyTitle" in t
    assert "اشترِ مفتاحك" in t
    assert "Buy your key" in t
    assert WALLET in t
    assert "dashTitle" in t
    assert "batchTitle" in t
    assert "shieldTitle" in t
    # trial wording: 5 free trial scans, then buy a key
    assert "5 فحوصات تجريبية مجانية" in t
    assert "5 free trial scans" in t
