"""Tests for the free self-service key form (POST /billing/key/free):
email + name -> instant free key, no payment. Abuse limits: one free
key per email, at most 5 free keys per IP per day (hashes only)."""
from datetime import date

import pytest
from fastapi.testclient import TestClient

from gate import billing


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    yield


def _promo_on(monkeypatch):
    monkeypatch.setattr(billing, "PROMO_END", date(2027, 6, 30))
    monkeypatch.setattr(billing, "PROMO_FREE_SCANS", 200)


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def test_free_key_success_promo_200(client, monkeypatch):
    _promo_on(monkeypatch)
    r = client.post("/billing/key/free",
                    json={"email": "alice@example.com", "name": "Alice"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["api_key"].startswith("sk-gate-")
    assert d["key_id"] > 0
    assert d["free_scans_left"] == 200
    assert d["free_scans_total"] == 200
    assert d["balance_cents"] == 0
    assert "Save this key now" in d["warning"]
    # the new key really works
    row = billing.verify_key(d["api_key"])
    assert row and row["id"] == d["key_id"]
    b = client.get("/billing/balance", headers={"X-API-Key": d["api_key"]})
    assert b.status_code == 200
    assert b.json()["free_scans_left"] == 200
    # and it can scan against the free pool
    s = client.post("/scan", headers={"X-API-Key": d["api_key"]},
                    json={"files": [{"path": "a.py", "content": "x = 1\n"}]})
    assert s.status_code == 200, s.text


def test_free_key_after_promo_gets_20(client):
    # conftest turns the promo OFF for every test unless re-enabled.
    r = client.post("/billing/key/free",
                    json={"email": "dave@example.com"})
    assert r.status_code == 200, r.text
    assert r.json()["free_scans_left"] == 20


def test_free_key_one_per_email(client, monkeypatch):
    _promo_on(monkeypatch)
    r1 = client.post("/billing/key/free",
                     json={"email": "bob@example.com"},
                     headers={"X-Forwarded-For": "1.2.3.4"})
    assert r1.status_code == 200, r1.text
    # same email, different case, different network -> still one key
    r2 = client.post("/billing/key/free",
                     json={"email": "  BOB@Example.COM "},
                     headers={"X-Forwarded-For": "9.9.9.9"})
    assert r2.status_code == 429, r2.text
    # the limit message does not say which limit was hit
    assert "one free key per email" in r2.json()["detail"]
    # a different email from another network still works
    r3 = client.post("/billing/key/free",
                     json={"email": "carol@example.com"},
                     headers={"X-Forwarded-For": "9.9.9.9"})
    assert r3.status_code == 200, r3.text


def test_free_key_ip_daily_cap(client, monkeypatch):
    _promo_on(monkeypatch)
    for i in range(5):
        r = client.post("/billing/key/free",
                        json={"email": f"user{i}@example.com"},
                        headers={"X-Forwarded-For": "5.6.7.8"})
        assert r.status_code == 200, r.text
    r = client.post("/billing/key/free",
                    json={"email": "user5@example.com"},
                    headers={"X-Forwarded-For": "5.6.7.8"})
    assert r.status_code == 429, r.text
    # a different network is unaffected
    r = client.post("/billing/key/free",
                    json={"email": "user5@example.com"},
                    headers={"X-Forwarded-For": "6.6.6.6"})
    assert r.status_code == 200, r.text


def test_free_key_invalid_email(client):
    for bad in ["not-an-email", "a@b", "a b@c.com", "", "@example.com",
                "a@.com", "a@example", "x" * 250 + "@example.com"]:
        r = client.post("/billing/key/free", json={"email": bad})
        assert r.status_code == 400, bad
        assert r.json()["detail"] == "invalid email address"


def test_free_key_missing_email_is_422(client):
    r = client.post("/billing/key/free", json={"name": "NoEmail"})
    assert r.status_code == 422


def test_free_key_billing_level_limits(monkeypatch, tmp_path):
    """billing.create_free_key enforces the same limits directly."""
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    _promo_on(monkeypatch)
    d = billing.create_free_key("eve@example.com", "Eve", "iphash-1")
    assert d["free_scans_left"] == 200
    with pytest.raises(billing.FreeKeyLimit):
        billing.create_free_key("eve@example.com", "Eve again", "iphash-2")
    with pytest.raises(billing.InvalidEmail):
        billing.create_free_key("bogus", None, "iphash-1")


def test_free_key_form_renders_on_landing_page(client, monkeypatch):
    _promo_on(monkeypatch)
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    assert 'id="freeEmail"' in html
    assert 'id="freeName"' in html
    assert 'onclick="freeKey()"' in html
    assert "/billing/key/free" in html
    # the free-scan count is injected live (200 while the promo is on)
    assert "200" in html
    assert "Get a free key" in html
    assert "احصل على مفتاح مجاني" in html
