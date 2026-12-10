"""Tests for per-subscriber identity on marketplace-proxied tool calls.

RapidAPI forwards each subscriber's key in the X-RapidAPI-Key header, so a
proxied call is attributed to ``rapidapi:<sha256 of the subscriber key>`` —
never to the raw key, which is never stored, logged, or returned. Two
different subscriber keys therefore get fully isolated namespaces: separate
memories, escrows, locks, proof chains, budgets, palettes, and tool_usage
rows. A proxied call with no subscriber-key header falls back to the shared
``marketplace:rapidapi`` marker (backward compatible). Zyla forwards no
subscriber-identifying header to the origin, so all Zyla subscribers still
share ``marketplace:zyla``. The subscriber header is only trusted once the
proxy secret has validated the request — a direct request carrying a fake
X-RapidAPI-Key header still needs a gate key.
"""
import hashlib

import pytest
from fastapi.testclient import TestClient

from gate import billing, tools
from conftest import drain_free_pool
from gate.tools import GENESIS_PREV_HASH

WALLET = "0x1111111111111111111111111111111111111111"
RAPIDAPI_SECRET = "test-rapidapi-proxy-secret"
ZYLA_SECRET = "test-zyla-origin-secret"

SUB_A = "sub-key-A"
SUB_B = "sub-key-B"


def _identity(sub_key: str) -> str:
    return "rapidapi:" + hashlib.sha256(sub_key.encode()).hexdigest()


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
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
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", RAPIDAPI_SECRET)
    return RAPIDAPI_SECRET


@pytest.fixture()
def zyla_secret(client, monkeypatch):
    import gate.api as api
    monkeypatch.setattr(api, "ZYLA_ORIGIN_SECRET", ZYLA_SECRET)
    return ZYLA_SECRET


def _rapidapi_headers(sub_key=None, secret=RAPIDAPI_SECRET):
    headers = {"X-RapidAPI-Proxy-Secret": secret}
    if sub_key is not None:
        headers["X-RapidAPI-Key"] = sub_key
    return headers


def _zyla_headers(secret=ZYLA_SECRET):
    return {"X-Origin-Key": secret}


def _usage_for(marker, tool):
    return [u for u in tools.list_usage(marker) if u["tool"] == tool]


def _funded_key(cents=100):
    key, key_id = billing.create_key("identity-test-key")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key


# ---------------------------------------------------------------------------
# RapidAPI: two subscriber keys get isolated memories
# ---------------------------------------------------------------------------

def test_rapidapi_two_subscribers_isolated_memories(client, proxy_secret):
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "store",
                          "memory_content": "A's secret note"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert [m["content"] for m in r.json()["memories"]] == ["A's secret note"]
    # B, same project, sees nothing of A's memory.
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 200
    assert r.json()["count"] == 0
    # Usage is recorded under each subscriber's own hashed identity:
    # A's store + retrieve, and B's (empty) retrieve.
    assert len(_usage_for(_identity(SUB_A), "memory")) == 2
    assert len(_usage_for(_identity(SUB_B), "memory")) == 1
    assert _usage_for("marketplace:rapidapi", "memory") == []


def test_rapidapi_two_subscribers_isolated_escrows(client, proxy_secret):
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "amount_cents": 10000,
                          "action": "create"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    esc_id = r.json()["escrow_id"]
    # B cannot release A's escrow — it does not exist in B's namespace.
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "action": "release",
                          "escrow_id": esc_id},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 404
    # A releases its own escrow: 1% commission recorded.
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "action": "release",
                          "escrow_id": esc_id},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["commission_cents"] == 100
    assert r.json()["billing"]["via"] == "rapidapi"


def test_rapidapi_locks_isolated_per_subscriber(client, proxy_secret):
    # A locks a path; B can lock the same path in its own namespace.
    r = client.post("/tools/locks",
                    json={"file_path": "src/app.py", "agent_id": "a1",
                          "action": "acquire"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["lock_granted"] is True
    r = client.post("/tools/locks",
                    json={"file_path": "src/app.py", "agent_id": "b1",
                          "action": "acquire"},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 200
    assert r.json()["lock_granted"] is True
    # B cannot release A's lock; A still holds its own.
    r = client.post("/tools/locks",
                    json={"file_path": "src/app.py", "agent_id": "b1",
                          "action": "release"},
                    headers=_rapidapi_headers(SUB_B))
    assert r.json()["released"] is True  # B releases B's own lock
    r = client.post("/tools/locks",
                    json={"file_path": "src/app.py", "agent_id": "a1",
                          "action": "acquire"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.json()["lock_granted"] is True  # A renews its own held lock
    assert "renewed" in r.json().get("note", "")


def test_rapidapi_proof_chains_isolated_per_subscriber(client, proxy_secret):
    r = client.post("/tools/proof", json={"action_details": "A did x"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    first_a = r.json()["proof_hash"]
    assert r.json()["prev_hash"] == GENESIS_PREV_HASH
    r = client.post("/tools/proof", json={"action_details": "A did y"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.json()["prev_hash"] == first_a  # chained to A's own proof
    # B starts a fresh chain — its first proof does not chain to A's.
    r = client.post("/tools/proof", json={"action_details": "B did x"},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 200
    assert r.json()["prev_hash"] == GENESIS_PREV_HASH
    assert r.json()["proof_hash"] != first_a


# ---------------------------------------------------------------------------
# RapidAPI: budget + palette config now works via proxy, per subscriber
# ---------------------------------------------------------------------------

def test_rapidapi_spend_authorizes_via_proxy_after_proxied_budget(
        client, proxy_secret):
    r = client.post("/tools/budget",
                    json={"agent_id": "a1", "max_limit_cents": 5000},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["max_limit_cents"] == 5000
    r = client.post("/tools/spend",
                    json={"agent_id": "a1", "amount_cents": 500,
                          "reason": "model call", "action": "spend"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["authorized"] is True
    assert r.json()["current_spent_cents"] == 500
    assert r.json()["remaining_budget_cents"] == 4500
    assert r.json()["billing"]["via"] == "rapidapi"
    # B has no budget: same spend is unauthorized in B's namespace.
    r = client.post("/tools/spend",
                    json={"agent_id": "a1", "amount_cents": 500,
                          "action": "check"},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 200
    assert r.json()["authorized"] is False


def test_rapidapi_brand_check_via_proxy_after_proxied_palette(
        client, proxy_secret):
    r = client.post("/tools/brand-palette",
                    json={"colors": ["#111111", "#FF6600"]},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["count"] == 2
    r = client.post("/tools/brand",
                    json={"extracted_colors": ["#111111", "#FFFFFF"]},
                    headers=_rapidapi_headers(SUB_A))
    assert r.status_code == 200
    assert r.json()["compliance_score"] == 50
    assert r.json()["matching_colors"] == ["#111111"]
    assert r.json()["billing"]["via"] == "rapidapi"
    # B registered no palette: brand check fails for want of one.
    r = client.post("/tools/brand",
                    json={"extracted_colors": ["#111111"]},
                    headers=_rapidapi_headers(SUB_B))
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Fallback: no subscriber-key header -> shared marketplace marker
# ---------------------------------------------------------------------------

def test_rapidapi_no_subscriber_key_falls_back_to_shared_marker(
        client, proxy_secret):
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "store",
                          "memory_content": "shared note"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert [m["content"] for m in r.json()["memories"]] == ["shared note"]
    rows = _usage_for("marketplace:rapidapi", "memory")
    assert len(rows) == 2
    # A subscriber-keyed call must NOT see the shared-marker memory.
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers(SUB_A))
    assert r.json()["count"] == 0


def test_rapidapi_subscriber_key_ignored_without_valid_proxy_secret(client):
    # No proxy secret configured: a forged X-RapidAPI-Key header alone
    # must not authenticate anything — the request falls through to the
    # direct-key check and gets 401.
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers={"X-RapidAPI-Key": SUB_A})
    assert r.status_code == 401
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers(SUB_A, secret="wrong-secret"))
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Zyla: no subscriber header is forwarded, so one shared namespace remains
# ---------------------------------------------------------------------------

def test_zyla_subscribers_share_one_namespace(client, zyla_secret):
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "store",
                          "memory_content": "zyla note"},
                    headers=_zyla_headers())
    assert r.status_code == 200
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_zyla_headers())
    assert r.status_code == 200
    assert [m["content"] for m in r.json()["memories"]] == ["zyla note"]
    assert len(_usage_for("marketplace:zyla", "memory")) == 2
    # Zyla budget + palette config also work, scoped to the shared marker.
    r = client.post("/tools/budget",
                    json={"agent_id": "a1", "max_limit_cents": 1000},
                    headers=_zyla_headers())
    assert r.status_code == 200
    r = client.post("/tools/spend",
                    json={"agent_id": "a1", "amount_cents": 10,
                          "action": "check"},
                    headers=_zyla_headers())
    assert r.json()["authorized"] is True


# ---------------------------------------------------------------------------
# Direct-key flow unchanged
# ---------------------------------------------------------------------------

def test_direct_key_behavior_unchanged(client):
    # no key -> 401
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "retrieve"})
    assert r.status_code == 401
    # unfunded key -> 402 naming the tool and its price
    key, _ = billing.create_key("unfunded-identity")
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "retrieve"},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    assert r.json()["detail"]["tool"] == "memory"
    assert r.json()["detail"]["price_cents"] == 2
    assert "free credit" in str(r.json()["detail"]).lower()
    assert r.json()["detail"]["free_cents_left"] == 0
    # funded key -> success, 2¢ deducted, usage under the key's own hash
    key = _funded_key(100)
    before = billing.verify_key(key)["balance_cents"]
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "store",
                          "memory_content": "direct note"},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 2
    assert billing.verify_key(key)["balance_cents"] == before - 2
    h = billing.verify_key(key)["key_hash"]
    assert _usage_for(h, "memory")
    # direct key cannot see a RapidAPI subscriber's memory
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "retrieve"},
                    headers={"X-API-Key": key})
    assert r.json()["count"] == 1  # only its own note
