"""Tests for multiple RapidAPI proxy secrets (RAPIDAPI_PROXY_SECRETS).

RapidAPI generates a unique, read-only X-RapidAPI-Proxy-Secret per API
and does not accept a custom secret, so each separately published API
has its own secret. The gate must accept every secret in the
comma-separated RAPIDAPI_PROXY_SECRETS list in addition to the single
RAPIDAPI_PROXY_SECRET value. Zyla is untouched (one listing, one secret).
"""
import pytest
from fastapi.testclient import TestClient

WALLET = "0x1111111111111111111111111111111111111111"
CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n"
SINGLE = "test-single-proxy-secret"
SECRET_ONE = "test-list-secret-one"
SECRET_TWO = "test-list-secret-two"
ZYLA_SECRET = "test-zyla-secret"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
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
def two_list_secrets(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", "")
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS",
                        f"{SECRET_ONE},{SECRET_TWO}")
    return SECRET_ONE, SECRET_TWO


@pytest.fixture()
def single_plus_list(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", SINGLE)
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS",
                        f"{SECRET_ONE},{SECRET_TWO}")
    return SINGLE, SECRET_ONE, SECRET_TWO


def _proxy_headers(secret):
    return {"X-RapidAPI-Proxy-Secret": secret}


def _scan_clean(client, secret):
    return client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers=_proxy_headers(secret))


# ---- any secret in the list is accepted (scan + tools) ----

def test_scan_accepts_first_list_secret(client, two_list_secrets):
    r = _scan_clean(client, SECRET_ONE)
    assert r.status_code == 200
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0


def test_scan_accepts_second_list_secret(client, two_list_secrets):
    r = _scan_clean(client, SECRET_TWO)
    assert r.status_code == 200
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0


def test_tool_accepts_list_secret(client, two_list_secrets):
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers=_proxy_headers(SECRET_TWO))
    assert r.status_code == 200
    # prompt-gate بلا كتلة billing في الرد (شرط Zyla للقائمة 16215)؛
    # القبول بالسر نفسه هو ما يُختبَر هنا.
    assert "billing" not in r.json()


# ---- union: single var + list both work ----

def test_union_single_and_list_both_accepted(client, single_plus_list):
    for secret in (SINGLE, SECRET_ONE, SECRET_TWO):
        r = _scan_clean(client, secret)
        assert r.status_code == 200, secret
        assert r.json()["billing"]["via"] == "rapidapi"


# ---- single-var behavior unchanged when only it is set ----

def test_single_var_only(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", SINGLE)
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS", "")
    assert _scan_clean(client, SINGLE).status_code == 200
    assert _scan_clean(client, SECRET_ONE).status_code == 401


# ---- wrong secret is always rejected ----

def test_wrong_secret_rejected_with_list(client, two_list_secrets):
    r = _scan_clean(client, "not-any-secret")
    assert r.status_code == 401
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers=_proxy_headers("not-any-secret"))
    assert r.status_code == 401


# ---- whitespace and empty entries are tolerated ----

def test_whitespace_and_empty_entries_tolerated(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", "")
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS",
                        f" , {SECRET_ONE} ,, {SECRET_TWO} , ")
    assert _scan_clean(client, SECRET_ONE).status_code == 200
    assert _scan_clean(client, SECRET_TWO).status_code == 200
    assert _scan_clean(client, "not-any-secret").status_code == 401


def test_empty_list_and_empty_single_reject_everything(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", "")
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS", " , , ")
    assert _scan_clean(client, SECRET_ONE).status_code == 401


# ---- Zyla untouched: single secret, same rules ----

def test_zyla_single_secret_unchanged(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", "")
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRETS", "")
    monkeypatch.setattr(api, "ZYLA_ORIGIN_SECRET", ZYLA_SECRET)
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers={"X-Origin-Key": ZYLA_SECRET})
    assert r.status_code == 200
    assert r.json()["billing"]["via"] == "zyla"
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]},
        headers={"X-Origin-Key": "wrong"})
    assert r.status_code == 401
