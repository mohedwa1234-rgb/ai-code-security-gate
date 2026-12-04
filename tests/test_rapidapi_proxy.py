"""Tests for the marketplace proxy paths: requests that arrive through
RapidAPI's or Zyla's proxy carry a shared secret in a header
(X-RapidAPI-Proxy-Secret / X-Origin-Key). Those calls must be accepted
without a gate API key and must not be charged a balance, because the
marketplace bills the subscriber itself (plan quota/overage) and pays us
its share. A wrong secret, or a missing env secret, must never
authenticate anything.
"""
import pytest
from fastapi.testclient import TestClient

from gate import billing

WALLET = "0x1111111111111111111111111111111111111111"
CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n"
SECRET = "API_KEY = 'sk-live-abc123456789'\n"
PROXY_SECRET = "test-proxy-secret"
ZYLA_SECRET = "test-zyla-secret"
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


@pytest.fixture()
def proxy_secret(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", PROXY_SECRET)
    return PROXY_SECRET


@pytest.fixture()
def zyla_secret(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "ZYLA_ORIGIN_SECRET", ZYLA_SECRET)
    return ZYLA_SECRET


def _proxy_headers(secret=PROXY_SECRET):
    return {"X-RapidAPI-Proxy-Secret": secret}


def _zyla_headers(secret=ZYLA_SECRET):
    return {"X-Origin-Key": secret}


# ---- proxy calls: accepted without a gate key, never charged ----

def test_scan_accepts_proxy_secret(client, proxy_secret):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_proxy_headers())
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0


def test_scan_rejects_wrong_proxy_secret(client, proxy_secret):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_proxy_headers("not-the-secret"))
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_scan_rejects_proxy_header_when_secret_unset(client):
    import gate.api as api
    assert api.RAPIDAPI_PROXY_SECRET == ""
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_proxy_headers())
    assert r.status_code == 401


def test_scan_batch_accepts_proxy_secret(client, proxy_secret):
    r = client.post("/scan/batch", json={"files": [
        {"path": "app.py", "content": CLEAN},
        {"path": "bad.py", "content": SECRET}]},
        headers=_proxy_headers())
    assert r.status_code == 200
    body = r.json()
    assert body["clean_count"] == 1
    assert body["quarantined_count"] == 1
    assert body["billing"]["via"] == "rapidapi"
    assert body["billing"]["charged_cents"] == 0


def test_scan_mcp_accepts_proxy_secret(client, proxy_secret):
    r = client.post("/scan/mcp", json={"name": "mcp.json",
                                       "config": MCP_CLEAN},
                    headers=_proxy_headers())
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"


def test_fix_offer_accepts_proxy_secret(client, proxy_secret):
    r = client.post("/scan/batch/fix", json={
        "files": [{"path": "bad.py", "content": SECRET}],
        "confirm": False}, headers=_proxy_headers())
    assert r.status_code == 200
    assert r.json()["status"] == "awaiting_confirmation"


# ---- Zyla proxy: same rules, X-Origin-Key header ----

def test_scan_accepts_zyla_origin_key(client, zyla_secret):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_zyla_headers())
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"
    assert r.json()["billing"]["via"] == "zyla"
    assert r.json()["billing"]["charged_cents"] == 0


def test_scan_rejects_wrong_zyla_origin_key(client, zyla_secret):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_zyla_headers("not-the-secret"))
    assert r.status_code == 401


def test_scan_rejects_zyla_header_when_secret_unset(client):
    import gate.api as api
    assert api.ZYLA_ORIGIN_SECRET == ""
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_zyla_headers())
    assert r.status_code == 401


def test_scan_batch_accepts_zyla_origin_key(client, zyla_secret):
    r = client.post("/scan/batch", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_zyla_headers())
    assert r.status_code == 200
    assert r.json()["billing"]["via"] == "zyla"
    assert r.json()["billing"]["charged_cents"] == 0


# ---- normal key flow is unchanged ----

def test_scan_with_key_still_works(client, proxy_secret):
    key, _ = billing.create_key("client")
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"
    assert "via" not in r.json()["billing"]


def test_scan_without_key_or_proxy_still_401(client, proxy_secret):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]})
    assert r.status_code == 401
