"""Tests for the tools follow-up: per-tool 402 wording, /tools content
negotiation, and the landing-page try-it boxes for all 9 tools."""
import json

import pytest
from fastapi.testclient import TestClient

from gate import billing, tools

WALLET = "0x1111111111111111111111111111111111111111"

TOOL_IDS = ["prompt-gate", "memory", "escrow", "media-check", "locks",
            "proof", "spend", "shadow", "brand"]

# The 8 tools with a per-call charge (escrow has no per-call fee — its
# 1% release commission IS the price, so it can never 402).
TOOL_PRICES = {"prompt-gate": 1, "memory": 2, "media-check": 5, "locks": 1,
               "proof": 2, "spend": 1, "shadow": 10, "brand": 2}

PAYLOADS = {
    "prompt-gate": {"text": "hello"},
    "memory": {"project_id": "p1", "action": "retrieve"},
    "media-check": {"file_url": "https://example.com/photo.jpg"},
    "locks": {"file_path": "a.py", "agent_id": "a1", "action": "acquire"},
    "proof": {"action_details": "did x"},
    "spend": {"agent_id": "a1", "amount_cents": 5, "action": "check"},
    "shadow": {"log_text": "hello world"},
    "brand": {"extracted_colors": ["#112233"]},
}


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _unfunded_key(name="boxes-verify"):
    """A key with no paid balance AND an exhausted free pool, so tool
    calls 402. (Fresh keys start with free scans that now cover tools
    too, so the pool must be drained first.)"""
    key, key_id = billing.create_key(name)
    row = billing.verify_key(key)
    for _ in range(row["free_scans_total"]):
        billing.charge(key_id, endpoint="scan")
    assert billing.free_left_cents(billing.verify_key(key)) == 0
    return key


# ---------------------------------------------------------------------------
# Pillar 1 — each tool has its own independent route
# ---------------------------------------------------------------------------

def test_all_nine_tool_routes_exist():
    from gate.api import app
    for tool_id in TOOL_IDS:
        assert any(getattr(r, "path", None) == f"/tools/{tool_id}"
                   and "POST" in getattr(r, "methods", set())
                   for r in app.routes), tool_id


# ---------------------------------------------------------------------------
# Pillar 2 — tool 402 names the tool and its exact price, and reports the
# (exhausted) free pool — free scans are spent first on tools too
# ---------------------------------------------------------------------------

def test_tool_payment_instructions_unit():
    d = billing.tool_payment_instructions("memory", 2, 0, 0)
    assert d["error"] == "insufficient_balance"
    assert d["tool"] == "memory"
    assert d["price_cents"] == 2
    assert d["price_usd"] == 0.02
    assert d["balance_cents"] == 0
    assert d["free_cents_left"] == 0
    assert "2¢" in d["message"] and "0¢" in d["message"]
    assert "memory" in d["message"]
    assert "free credit" in d["message"]
    assert "free_scans_left" not in d
    assert d["pay"]["network"] == "Base"


def test_scan_402_wording_unchanged(client):
    """The /scan 402 still talks about free scans — only tools changed."""
    key, _ = billing.create_key("scan-402")
    for _ in range(billing.FREE_SCANS_PER_KEY):
        r = client.post("/scan",
                        json={"files": [{"path": "a.py", "content": "x = 1"}]},
                        headers={"X-API-Key": key})
        assert r.status_code == 200
    r = client.post("/scan",
                    json={"files": [{"path": "a.py", "content": "x = 1"}]},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    detail = r.json()["detail"]
    assert "free scans" in detail["message"].lower()
    assert detail["free_scans_left"] == 0


def test_every_charged_tool_402_names_tool_and_price(client, monkeypatch):
    monkeypatch.setattr(tools, "fetch_url_bytes",
                        lambda url: (b"fake-image-bytes", None))
    key = _unfunded_key()
    # brand needs a palette registered first (free config call)
    r = client.post("/tools/brand-palette", json={"colors": ["#112233"]},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    for tool_id, price in TOOL_PRICES.items():
        r = client.post(f"/tools/{tool_id}", json=PAYLOADS[tool_id],
                        headers={"X-API-Key": key})
        assert r.status_code == 402, tool_id
        detail = r.json()["detail"]
        assert detail["error"] == "insufficient_balance", tool_id
        assert detail["tool"] == tool_id, tool_id
        assert detail["price_cents"] == price, tool_id
        assert detail["balance_cents"] == 0, tool_id
        assert f"{price}¢" in detail["message"], tool_id
        assert tool_id in detail["message"], tool_id
        # The 402 reports the exhausted free pool (free scans are spent
        # first on tools too) — and never a free-scans count.
        assert detail["free_cents_left"] == 0, tool_id
        assert "free credit" in detail["message"], tool_id
        assert "free_scans_left" not in detail, tool_id


def test_escrow_create_is_free_for_unfunded_key(client):
    """Escrow has no per-call fee, so an unfunded key can create one."""
    key = _unfunded_key()
    r = client.post("/tools/escrow",
                    json={"agent_id": "a1", "amount_cents": 10000,
                          "action": "create"},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["price_cents"] == 0
    assert r.json()["status"] == "Pending"


# ---------------------------------------------------------------------------
# Content negotiation — GET /tools
# ---------------------------------------------------------------------------

def test_tools_json_by_default(client):
    r = client.get("/tools")
    assert r.status_code == 200
    assert "application/json" in r.headers["content-type"]
    body = r.json()
    assert len(body["tools"]) == 41
    assert len(body["pipelines"]) == 5
    assert {t["id"] for t in body["tools"]} >= set(TOOL_IDS)


def test_tools_html_for_browser_accept(client):
    r = client.get("/tools",
                   headers={"Accept": "text/html,application/xhtml+xml"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    for tool_id in TOOL_IDS:
        assert f"/#tool-{tool_id}" in r.text, tool_id
        assert tool_id in r.text
    assert "1¢" in r.text and "10¢" in r.text


def test_tools_json_with_explicit_json_accept(client):
    r = client.get("/tools", headers={"Accept": "application/json"})
    assert r.status_code == 200
    assert "application/json" in r.headers["content-type"]
    assert len(r.json()["tools"]) == 41
    assert len(r.json()["pipelines"]) == 5


# ---------------------------------------------------------------------------
# Landing page — one try-it box per tool + shared key field
# ---------------------------------------------------------------------------

def test_landing_has_try_it_box_for_each_tool(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    for tool_id in TOOL_IDS:
        assert f'id="tool-{tool_id}"' in r.text, tool_id
    # Shared API-key field, persisted in localStorage, sent only to us.
    assert 'id="toolKey"' in r.text
    assert "gate-api-key" in r.text
    assert "localStorage" in r.text
    # Each box calls the real endpoint through the shared caller.
    assert "callTool" in r.text
    for fn in ("tryPromptGate", "tryMemory", "tryEscrow", "tryMediaCheck",
               "tryLocks", "tryProof", "trySpend", "tryShadow", "tryBrand"):
        assert fn in r.text, fn
    # No free tries are offered for tools on the page.
    assert "toolsNeedKey" in r.text
