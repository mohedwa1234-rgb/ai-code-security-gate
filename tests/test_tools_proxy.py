"""Tests for marketplace-proxied tool calls: requests that arrive through
RapidAPI's or Zyla's proxy carry a shared secret in a header
(X-RapidAPI-Proxy-Secret / X-Origin-Key). Those calls must be accepted
without a gate API key and must not be charged a balance, because the
marketplace bills the subscriber itself. Usage must still be recorded
under a marketplace marker (marketplace:rapidapi / marketplace:zyla),
and the billing block must say so (via + charged_cents 0).

Direct-key flow must be unchanged: 401 without/invalid key, 402 with the
per-tool message on low balance, success + deduction otherwise.
Key-scoped config/usage endpoints (/tools/usage, /tools/budget,
/tools/brand-palette) stay direct-key only and must reject proxied
calls without a key.
"""
import pytest
from fastapi.testclient import TestClient

from gate import billing, tools
from conftest import drain_free_pool

WALLET = "0x1111111111111111111111111111111111111111"
RAPIDAPI_SECRET = "test-rapidapi-proxy-secret"
ZYLA_SECRET = "test-zyla-origin-secret"

TOOL_IDS = ["prompt-gate", "memory", "escrow", "media-check", "locks",
            "proof", "spend", "shadow", "brand"]

PAYLOADS = {
    "prompt-gate": {"text": "hello"},
    "memory": {"project_id": "p1", "action": "retrieve"},
    "escrow": {"agent_id": "a1", "amount_cents": 10000, "action": "create"},
    "locks": {"file_path": "a.py", "agent_id": "a1", "action": "acquire"},
    "proof": {"action_details": "did x"},
    "spend": {"agent_id": "a1", "amount_cents": 5, "action": "check"},
    "shadow": {"log_text": "hello world"},
    "brand": {"extracted_colors": ["#111111"]},
}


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


def _rapidapi_headers(secret=RAPIDAPI_SECRET):
    return {"X-RapidAPI-Proxy-Secret": secret}


def _zyla_headers(secret=ZYLA_SECRET):
    return {"X-Origin-Key": secret}


def _funded_key(cents=100):
    key, key_id = billing.create_key("proxy-test-key")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key


def _usage_for(marker, tool):
    return [u for u in tools.list_usage(marker) if u["tool"] == tool]


# ---------------------------------------------------------------------------
# Proxied calls: accepted without a gate key, never charged, usage recorded
# ---------------------------------------------------------------------------

def test_proxied_prompt_gate_rapidapi(client, proxy_secret):
    r = client.post("/tools/prompt-gate",
                    json={"text": "email me at bob@example.com"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    body = r.json()
    assert "bob@example.com" not in body["sanitized_text"]
    # prompt-gate بلا كتلة billing في الرد (شرط Zyla للقائمة 16215)؛
    # الاستخدام يُسجَّل بـ 0¢ كالمعتاد.
    assert "billing" not in body
    rows = _usage_for("marketplace:rapidapi", "prompt-gate")
    assert len(rows) == 1 and rows[0]["price_cents"] == 0


def test_proxied_memory_store_and_retrieve(client, proxy_secret):
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "store",
                          "memory_content": "prefers Arabic docs"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert r.json()["status"] == "saved"
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert [m["content"] for m in r.json()["memories"]] == ["prefers Arabic docs"]
    assert len(_usage_for("marketplace:rapidapi", "memory")) == 2


def test_proxied_memory_isolated_from_direct_keys(client, proxy_secret):
    client.post("/tools/memory",
                json={"project_id": "proj", "action": "store",
                      "memory_content": "marketplace note"},
                headers=_rapidapi_headers())
    key = _funded_key()
    r = client.post("/tools/memory",
                    json={"project_id": "proj", "action": "retrieve"},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["count"] == 0  # direct key cannot see marketplace memory


def test_proxied_shadow_rapidapi(client, proxy_secret):
    r = client.post("/tools/shadow",
                    json={"log_text": "calling https://api.openai.com/v1/chat "
                                      "with key sk-abc1234567890"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert r.json()["findings_count"] >= 1
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0
    assert _usage_for("marketplace:rapidapi", "shadow")


def test_proxied_brand_rapidapi(client, proxy_secret):
    # A palette for the marketplace identity is seeded directly (the
    # /tools/brand-palette endpoint itself stays direct-key only).
    tools.set_palette("marketplace:rapidapi", ["#111111", "#FF6600"])
    r = client.post("/tools/brand",
                    json={"extracted_colors": ["#111111"]},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert r.json()["compliance_score"] == 100
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0


def test_proxied_prompt_gate_zyla(client, zyla_secret):
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers=_zyla_headers())
    assert r.status_code == 200
    # prompt-gate بلا كتلة billing في الرد (شرط Zyla للقائمة 16215)؛
    # الاستخدام يُسجَّل بـ 0¢ كالمعتاد.
    assert "billing" not in r.json()
    assert _usage_for("marketplace:zyla", "prompt-gate")


@pytest.mark.parametrize("tool_id", [t for t in TOOL_IDS
                                    if t not in ("media-check", "brand")])
def test_proxied_all_other_tools_accepted(client, proxy_secret, tool_id):
    tools.set_palette("marketplace:rapidapi", ["#111111"])
    r = client.post(f"/tools/{tool_id}", json=PAYLOADS[tool_id],
                    headers=_rapidapi_headers())
    assert r.status_code == 200, (tool_id, r.text)
    body = r.json()
    if tool_id == "prompt-gate":
        # prompt-gate بلا كتلة billing في الرد (شرط Zyla للقائمة 16215).
        assert "billing" not in body
    else:
        billing_block = body.get("billing", {})
        assert billing_block.get("via") == "rapidapi"
        assert billing_block.get("charged_cents") == 0
    assert _usage_for("marketplace:rapidapi", tool_id)


def test_proxied_media_check_accepted(client, proxy_secret, monkeypatch):
    monkeypatch.setattr(tools, "fetch_url_bytes",
                        lambda url: (b"\xff\xd8\xff\xe0fake-jpeg", None))
    r = client.post("/tools/media-check",
                    json={"file_url": "https://example.com/photo.jpg"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0
    assert _usage_for("marketplace:rapidapi", "media-check")


def test_proxied_media_check_fetch_failure_is_502_without_usage(
        client, proxy_secret, monkeypatch):
    monkeypatch.setattr(tools, "fetch_url_bytes",
                        lambda url: (None, "fetch failed: unreachable"))
    r = client.post("/tools/media-check",
                    json={"file_url": "https://example.com/nope.jpg"},
                    headers=_rapidapi_headers())
    assert r.status_code == 502
    assert _usage_for("marketplace:rapidapi", "media-check") == []


def test_proxied_escrow_release_records_commission(client, proxy_secret):
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "amount_cents": 10000,
                          "action": "create"},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    esc_id = r.json()["escrow_id"]
    assert r.json()["billing"]["via"] == "rapidapi"
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "action": "release",
                          "escrow_id": esc_id},
                    headers=_rapidapi_headers())
    assert r.status_code == 200
    assert r.json()["commission_cents"] == 100  # 1% of 10000, recorded not deducted
    assert r.json()["billing"]["via"] == "rapidapi"
    assert r.json()["billing"]["charged_cents"] == 0
    rows = _usage_for("marketplace:rapidapi", "escrow")
    assert any(u["price_cents"] == 100 for u in rows)


# ---------------------------------------------------------------------------
# Wrong secret must never authenticate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tool_id", ["prompt-gate", "memory", "shadow", "brand"])
def test_proxied_wrong_secret_rejected(client, proxy_secret, tool_id):
    tools.set_palette("marketplace:rapidapi", ["#111111"])
    r = client.post(f"/tools/{tool_id}", json=PAYLOADS[tool_id],
                    headers=_rapidapi_headers("not-the-secret"))
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_proxied_wrong_zyla_secret_rejected(client, zyla_secret):
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers=_zyla_headers("not-the-secret"))
    assert r.status_code == 401


def test_proxied_no_secret_env_rejected(client, monkeypatch):
    # Neither marketplace secret is configured: a header claiming to be
    # a proxy secret must not authenticate anything.
    import gate.api as api
    monkeypatch.setattr(api, "RAPIDAPI_PROXY_SECRET", "")
    monkeypatch.setattr(api, "ZYLA_ORIGIN_SECRET", "")
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers=_rapidapi_headers())
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Direct-key flow unchanged
# ---------------------------------------------------------------------------

def test_direct_key_401_402_and_success_unchanged(client):
    # no key -> 401
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "retrieve"})
    assert r.status_code == 401
    # unfunded key -> 402 naming the tool and its price
    key, _ = billing.create_key("unfunded")
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    r = client.post("/tools/memory",
                    json={"project_id": "p", "action": "retrieve"},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    assert r.json()["detail"]["tool"] == "memory"
    assert r.json()["detail"]["price_cents"] == 2
    # funded key -> success, 2¢ deducted, usage recorded under the key
    key = _funded_key(100)
    before = billing.verify_key(key)["balance_cents"]
    r = client.post("/tools/prompt-gate", json={"text": "hello"},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    # prompt-gate بلا كتلة billing في الرد (شرط Zyla للقائمة 16215)؛
    # الخصم يُثبَت من الرصيد لا من الرد.
    assert "billing" not in r.json()
    assert billing.verify_key(key)["balance_cents"] == before - 1
    h = billing.verify_key(key)["key_hash"]
    assert _usage_for(h, "prompt-gate")


# ---------------------------------------------------------------------------
# Config/usage endpoints: /tools/usage stays direct-key only, but /tools/budget
# and /tools/brand-palette now accept proxied calls too — scoped strictly to
# the caller's own subscriber identity (per-subscriber isolation).
# ---------------------------------------------------------------------------

def test_usage_still_rejects_proxied_calls_without_key(client, proxy_secret):
    r = client.get("/tools/usage", headers=_rapidapi_headers())
    assert r.status_code == 401


def test_config_endpoints_accept_proxied_calls_scoped_per_subscriber(
        client, proxy_secret):
    # Subscriber A sets a budget + palette through the proxy; subscriber B
    # (a different X-RapidAPI-Key) must not see or use them.
    a = _rapidapi_headers() | {"X-RapidAPI-Key": "sub-key-A"}
    b = _rapidapi_headers() | {"X-RapidAPI-Key": "sub-key-B"}
    r = client.post("/tools/budget",
                    json={"agent_id": "a1", "max_limit_cents": 5000},
                    headers=a)
    assert r.status_code == 200, r.text
    assert r.json()["max_limit_cents"] == 5000
    r = client.post("/tools/brand-palette",
                    json={"colors": ["#111111"]}, headers=a)
    assert r.status_code == 200, r.text
    # B has neither A's budget nor A's palette: spend is unauthorized and
    # brand check fails for want of a palette.
    r = client.post("/tools/spend",
                    json={"agent_id": "a1", "amount_cents": 5,
                          "action": "check"}, headers=b)
    assert r.status_code == 200
    assert r.json()["authorized"] is False
    r = client.post("/tools/brand",
                    json={"extracted_colors": ["#111111"]}, headers=b)
    assert r.status_code == 400
    # A, meanwhile, authorizes against its own budget and its own palette.
    r = client.post("/tools/spend",
                    json={"agent_id": "a1", "amount_cents": 5,
                          "action": "check"}, headers=a)
    assert r.status_code == 200
    assert r.json()["authorized"] is True
    r = client.post("/tools/brand",
                    json={"extracted_colors": ["#111111"]}, headers=a)
    assert r.status_code == 200
    assert r.json()["compliance_score"] == 100


def test_config_endpoints_still_work_with_direct_key(client):
    key = _funded_key()
    r = client.post("/tools/budget",
                    json={"agent_id": "a1", "max_limit_cents": 5000},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    r = client.post("/tools/brand-palette",
                    json={"colors": ["#111111"]},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    r = client.get("/tools/usage", headers={"X-API-Key": key})
    assert r.status_code == 200
