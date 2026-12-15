"""Tests for the Agent Tools Suite v1 API (gate/api.py /api/v1/*).

Covers the 30 expansion tools + 5 pipelines: auth (401), metering (402),
dispatch + std_output shape (200), unknown ids (404), bad payloads (400),
the unified catalogs (41 tools + 5 pipelines), the store HTML card
counts, and the scan_try trial-IP record.
"""
import hashlib

import pytest
from fastapi.testclient import TestClient

from gate import api as api_module
from gate import billing, suite_common
from conftest import drain_free_pool

WALLET = "0x1111111111111111111111111111111111111111"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    api_module._try_ip_day["day"] = ""
    api_module._try_ip_day["ips"] = {}
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _make_key(name="v1-client"):
    key, key_id = billing.create_key(name)
    return key, key_id


def _funded_key(cents=500):
    key, key_id = _make_key()
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key, key_id


def _headers(key):
    return {"X-API-Key": key}


# ---------------------------------------------------------------------------
# Auth + metering on /api/v1/tools
# ---------------------------------------------------------------------------

def test_v1_tool_requires_key(client):
    # Owner decision 2026-12-15: public tools work without a key.
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a", "b"], "action": "read"})
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0
    assert r.json()["billing"]["via"] == "keyless"


def test_v1_tool_402_unfunded_key(client):
    key, _ = _make_key()
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a", "b"], "action": "read"},
                    headers=_headers(key))
    # Free on-site: no 402 even at zero balance.
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0


def test_v1_pipeline_requires_key(client):
    # Public pipelines are keyless too (valid payload -> 200, free).
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={"chain": ["a"], "action": "read",
                          "agent_id": "a1", "claims": {"role": "dev"},
                          "resource": "repo"})
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0


def test_v1_pipeline_402_unfunded_key(client):
    key, _ = _make_key()
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={"chain": ["a"], "action": "read",
                          "agent_id": "a1", "claims": {"role": "dev"},
                          "resource": "repo"},
                    headers=_headers(key))
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0


# ---------------------------------------------------------------------------
# 200 + std_output shape, one tool per group
# ---------------------------------------------------------------------------

def test_v1_delegation_chain_group_b(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a", "b"], "action": "read"},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert set(body) >= {"status", "risk_score", "findings", "proof",
                         "artifact", "execution_time_ms", "billing"}
    assert body["status"] == "PASS"
    assert body["risk_score"] == 5
    assert body["billing"]["charged_cents"] == 0  # free on-site
    assert billing.verify_key(key)["balance_cents"] == 500


def test_v1_supply_chain_group_c(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/tools/supply-chain",
                    json={"dependencies": ["requests@2.31.0"],
                          "known_vulns": []},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "PASS"
    assert body["billing"]["charged_cents"] == 0  # free on-site


def test_v1_semantic_gateway_group_d(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/tools/semantic-gateway",
                    json={"text": "hello world", "blocked_topics": []},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "PASS"
    assert body["billing"]["charged_cents"] == 0  # free on-site


# ---------------------------------------------------------------------------
# Unknown ids + bad payloads
# ---------------------------------------------------------------------------

def test_v1_unknown_tool_404(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/tools/no-such-tool", json={},
                    headers=_headers(key))
    assert r.status_code == 404
    assert "unknown tool" in r.json()["detail"]


def test_v1_unknown_pipeline_404(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/pipelines/pipeline-nope", json={},
                    headers=_headers(key))
    assert r.status_code == 404
    assert "unknown pipeline" in r.json()["detail"]


def test_v1_bad_payload_400(client):
    key, _ = _funded_key()
    # delegation-chain without its required 'action'
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a"]},
                    headers=_headers(key))
    assert r.status_code == 400
    # pipeline with a non-boolean fail_fast
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={"chain": ["a"], "action": "read",
                          "agent_id": "a1", "claims": {"role": "dev"},
                          "resource": "repo", "fail_fast": "yes"},
                    headers=_headers(key))
    assert r.status_code == 400
    assert "fail_fast" in r.json()["detail"]


def test_v1_bad_payload_400_charges_nothing(client):
    """A 400 must never charge: validation runs before any deduction."""
    key, _ = _funded_key(500)
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a"]},  # missing required 'action'
                    headers=_headers(key))
    assert r.status_code == 400
    assert billing.verify_key(key)["balance_cents"] == 500
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={"chain": ["a"]},  # missing required params
                    headers=_headers(key))
    assert r.status_code == 400
    assert billing.verify_key(key)["balance_cents"] == 500


# ---------------------------------------------------------------------------
# Pipelines: fail_fast True vs False
# ---------------------------------------------------------------------------

_ZERO_TRUST_FAILING = {
    "chain": ["a", "a"],  # duplicate -> delegation-chain FAILs first
    "action": "read",
    "agent_id": "a1",
    "claims": {"role": "dev"},
    "resource": "repo",
    "policy": {"allow": ["read"]},
}


def test_v1_pipeline_zero_trust_fail_fast_true(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={**_ZERO_TRUST_FAILING, "fail_fast": True},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "FAIL"
    assert body["proof"]["steps_run"] == ["delegation-chain"]
    assert body["proof"]["stopped_at"] == "delegation-chain"
    assert body["proof"]["fail_fast"] is True
    assert body["billing"]["charged_cents"] == 0  # free on-site


def test_v1_pipeline_zero_trust_fail_fast_false(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/pipelines/pipeline-zero-trust",
                    json={**_ZERO_TRUST_FAILING, "fail_fast": False},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "FAIL"
    assert body["proof"]["steps_run"] == ["delegation-chain",
                                          "identity-source",
                                          "dynamic-permissions"]
    assert body["proof"]["stopped_at"] is None
    assert body["proof"]["fail_fast"] is False
    assert body["billing"]["charged_cents"] == 0  # free on-site


# ---------------------------------------------------------------------------
# Catalogs: 41 tools + 5 pipelines everywhere
# ---------------------------------------------------------------------------

def test_v1_list_tools(client):
    r = client.get("/api/v1/tools")
    assert r.status_code == 200
    body = r.json()
    assert len(body["tools"]) == 41
    assert len(body["pipelines"]) == 5
    assert body["currency"] == "USDC on Base"
    assert "FREE" in body["pricing_note"]
    assert "onsite_price_cents: 0" in body["pricing_note"]
    public = [x for x in body["tools"] if x["id"] not in ("scan", "fix")]
    assert all(x["free"] is True and x["onsite_price_cents"] == 0
               for x in public)
    assert all(p["free"] is True for p in body["pipelines"])


def test_v1_list_pipelines(client):
    r = client.get("/api/v1/pipelines")
    assert r.status_code == 200
    body = r.json()
    assert len(body["pipelines"]) == 5
    assert body["currency"] == "USDC on Base"
    ids = {p["id"] for p in body["pipelines"]}
    assert ids == {"pipeline-zero-trust", "pipeline-supply-chain",
                   "pipeline-contextual-firewall", "pipeline-compliance",
                   "pipeline-red-team"}


def test_tools_json_lists_41_plus_5(client):
    r = client.get("/tools")
    assert r.status_code == 200
    body = r.json()
    assert len(body["tools"]) == 41
    assert len(body["pipelines"]) == 5


def test_tools_html_has_41_tool_cards_and_5_pipeline_cards(client):
    r = client.get("/tools",
                   headers={"Accept": "text/html,application/xhtml+xml"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    text = r.text
    assert text.count('class="card"') == 46
    for tool_id in ("delegation-chain", "supply-chain", "semantic-gateway",
                    "eu-ai-act-log", "root-cause", "scan", "fix"):
        assert f'data-tool="{tool_id}"' in text, tool_id
    for pipe_id in ("pipeline-zero-trust", "pipeline-supply-chain",
                    "pipeline-contextual-firewall", "pipeline-compliance",
                    "pipeline-red-team"):
        assert f'data-tool="{pipe_id}"' in text, pipe_id
        assert f'id="modal-{pipe_id}"' in text, pipe_id


# ---------------------------------------------------------------------------
# scan_try: 20/day cap still enforced + trial IP recorded (hash only)
# ---------------------------------------------------------------------------

def test_scan_try_records_trial_ip(client):
    ip = "203.0.113.77"
    ip_hash = hashlib.sha256(ip.encode()).hexdigest()
    assert suite_common.trial_ip_tries(ip_hash) == 0
    r = client.post("/scan/try",
                    json={"files": [{"path": "app.py", "content": "x = 1"}]},
                    headers={"X-Forwarded-For": ip})
    assert r.status_code == 200
    assert suite_common.trial_ip_tries(ip_hash) == 1
    r = client.post("/scan/try",
                    json={"files": [{"path": "app.py", "content": "x = 1"}]},
                    headers={"X-Forwarded-For": ip})
    assert r.status_code == 200
    assert suite_common.trial_ip_tries(ip_hash) == 2


def test_scan_try_cap_still_20_per_day(client):
    ip = "203.0.113.78"
    for _ in range(20):
        r = client.post("/scan/try",
                        json={"files": [{"path": "app.py",
                                         "content": "x = 1"}]},
                        headers={"X-Forwarded-For": ip})
        assert r.status_code == 200
    r = client.post("/scan/try",
                    json={"files": [{"path": "app.py", "content": "x = 1"}]},
                    headers={"X-Forwarded-For": ip})
    assert r.status_code == 429


# ---------------------------------------------------------------------------
# Launch promo: fresh keys spend free scans on tools first (API level)
# ---------------------------------------------------------------------------

def test_v1_tool_uses_free_pool_first(client, monkeypatch):
    from datetime import date
    monkeypatch.setattr(billing, "PROMO_END", date(2027, 6, 30))
    monkeypatch.setattr(billing, "PROMO_FREE_SCANS", 200)
    key, _ = _make_key()  # 200 free scans, zero paid balance
    r = client.post("/api/v1/tools/delegation-chain",
                    json={"chain": ["a", "b"], "action": "read"},
                    headers=_headers(key))
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0
    assert r.json()["billing"]["free_cents_left"] == 1000  # untouched
    assert billing.verify_key(key)["balance_cents"] == 0
