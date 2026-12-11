"""Tests for the shared free keys model (replaces POST /billing/key/free).

Free keys by email are retired (the route returns 410): any well-formed
email used to mint a key, so fake emails farmed unlimited keys. The free
trial is now 5 fixed public shared keys (GET /billing/shared-keys), each
200 scans renewing every 24h with no rollover. billing.create_free_key()
is kept as a billing-level helper only.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from gate import billing


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _shared_key_value(n=0):
    return billing.SHARED_FREE_KEYS[n]


def _age_shared_period(key_id, hours):
    old = (datetime.now(timezone.utc)
           - timedelta(hours=hours)).isoformat()
    with billing._connect() as conn:
        billing._execute(
            conn, "UPDATE api_keys SET free_period_start = ? WHERE id = ?",
            (old, key_id))


def test_free_key_endpoint_retired_410(client):
    for body in ({"email": "alice@example.com", "name": "Alice"},
                 {"email": "fake@gmail.com"},
                 {"name": "NoEmail"},
                 {}):
        r = client.post("/billing/key/free", json=body)
        assert r.status_code == 410, (body, r.text)
        assert "shared" in r.json()["detail"]
    # no key was minted by the retired endpoint
    r = client.get("/billing/shared-keys")
    assert len(r.json()["keys"]) == 5


def test_shared_keys_endpoint_returns_five(client):
    r = client.get("/billing/shared-keys")
    assert r.status_code == 200
    keys = r.json()["keys"]
    assert len(keys) == 5
    for i, k in enumerate(keys, start=1):
        assert k["n"] == i
        assert k["label"] == f"shared-0{i}"
        assert k["key"].startswith("sk-gate-shared-")
        assert k["free_scans_total"] == 200
        assert k["free_scans_left"] == 200
        assert k["resets_at"]


def test_shared_keys_endpoint_is_idempotent(client):
    r1 = client.get("/billing/shared-keys")
    r2 = client.get("/billing/shared-keys")
    assert r1.json() == r2.json()


def test_shared_key_reset_after_24h_no_rollover():
    rows = billing.list_shared_keys()
    row = rows[0]
    key_id = row["id"]
    for _ in range(3):
        billing.charge(key_id, endpoint="scan")
    assert billing.free_scans_left(
        billing.get_key_by_id(key_id)) == 197
    # age the window 25h: next charge resets to a fresh 200 first,
    # so 3 used scans do NOT carry over — left is 199, not 200+197.
    _age_shared_period(key_id, 25)
    info = billing.charge(key_id, endpoint="scan")
    assert info["free_scans_left"] == 199
    assert info["free_scans_total"] == 200
    fresh = billing.get_key_by_id(key_id)
    assert fresh["free_scans_used"] == 1
    assert fresh["free_cents_used"] == 0


def test_shared_key_no_reset_before_24h():
    rows = billing.list_shared_keys()
    row = rows[0]
    key_id = row["id"]
    for _ in range(3):
        billing.charge(key_id, endpoint="scan")
    _age_shared_period(key_id, 1)
    info = billing.charge(key_id, endpoint="scan")
    assert info["free_scans_left"] == 196


def test_shared_key_tool_charge_resets_too():
    rows = billing.list_shared_keys()
    row = rows[1]
    key_id = row["id"]
    billing.charge_tool(key_id, 10, endpoint="tools/prompt-gate")
    assert billing.free_scans_left(
        billing.get_key_by_id(key_id)) == 198  # 10c = 2 scans
    _age_shared_period(key_id, 25)
    info = billing.charge_tool(key_id, 1, endpoint="tools/prompt-gate")
    assert info["free_scans_left"] == 199  # reset, then 1c used
    assert billing.get_key_by_id(key_id)["free_cents_used"] == 1


def test_non_shared_key_unaffected_by_old_period():
    key, key_id = billing.create_key("plain")
    billing.charge(key_id, endpoint="scan")
    assert billing.free_scans_left(
        billing.get_key_by_id(key_id)) == 19  # promo off in tests
    # even with a 25h-old free_period_start, a plain key never resets
    _age_shared_period(key_id, 25)
    info = billing.charge(key_id, endpoint="scan")
    assert info["free_scans_left"] == 18


def test_verify_key_resets_shared_key_lazily():
    rows = billing.list_shared_keys()
    key_id = rows[2]["id"]
    for _ in range(5):
        billing.charge(key_id, endpoint="scan")
    _age_shared_period(key_id, 25)
    row = billing.verify_key(_shared_key_value(2))
    assert billing.free_scans_left(row) == 200


def test_shared_keys_cannot_be_topped_up(client):
    r = client.post("/billing/topup", json={
        "api_key": _shared_key_value(0),
        "tx_hash": "0x" + "ab" * 32})
    assert r.status_code == 400, r.text
    assert "cannot be topped up" in r.json()["detail"]


def test_admin_summary_per_key(client, monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "admin-secret")
    import gate.api as api
    monkeypatch.setattr(api, "ADMIN_TOKEN", "admin-secret")
    key, key_id = billing.create_key("watch")
    billing.charge(key_id, endpoint="/scan")
    billing.charge(key_id, endpoint="/scan")
    billing.charge_tool(key_id, 2, endpoint="tools/prompt-gate")
    r = client.get("/billing/admin/summary",
                   headers={"X-Admin-Token": "admin-secret"})
    assert r.status_code == 200
    body = r.json()
    assert "sk-gate-" not in r.text
    per_key = {row["id"]: row for row in body["per_key"]}
    assert per_key[key_id]["calls"] == 3
    assert per_key[key_id]["first_use"]
    assert per_key[key_id]["last_use"]
    assert per_key[key_id]["first_use"] <= per_key[key_id]["last_use"]
    # the 5 shared keys are listed too, with zero calls and no names
    shared_rows = [row for row in body["per_key"]
                   if row["id"] != key_id]
    assert len(shared_rows) == 5
    assert all(row["calls"] == 0 for row in shared_rows)
    assert all(row["first_use"] is None for row in shared_rows)
    assert all(set(row) == {"id", "created_at", "calls", "first_use",
                            "last_use"} for row in body["per_key"])


def test_create_free_key_billing_helper_kept(monkeypatch, tmp_path):
    """billing.create_free_key stays as a billing-level helper even
    though its HTTP route is retired (410)."""
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    d = billing.create_free_key("eve@example.com", "Eve", "iphash-1")
    assert d["free_scans_left"] == 20  # promo off in tests
    with pytest.raises(billing.FreeKeyLimit):
        billing.create_free_key("eve@example.com", "Eve again", "iphash-2")
    with pytest.raises(billing.InvalidEmail):
        billing.create_free_key("bogus", None, "iphash-1")


def test_shared_keys_section_on_landing_page(client):
    r = client.get("/")
    assert r.status_code == 200
    html = r.text
    assert 'id="sharedKeys"' in html
    assert 'data-i18n="sharedTitle"' in html
    assert "loadSharedKeys" in html
    assert "/billing/shared-keys" in html
    assert "مفاتيح مجانية مشتركة" in html
    assert "Shared free keys" in html
    assert "200" in html
    # the email form is gone entirely
    assert 'id="freeEmail"' not in html
    assert 'id="freeName"' not in html
    assert "freeKey()" not in html
    assert "/billing/key/free" not in html
    # the shared banner is permanent (not promo-gated)
    assert 'id="promoBanner"' in html
    assert "200 free scans" in html
