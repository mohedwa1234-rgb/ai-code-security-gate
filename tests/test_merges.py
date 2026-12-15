"""Tests for per-customer tool merges (gate/merges.py + /api/v1/merges).

Covers: auth (401), validation (400), create/list/get/delete scoping
(a key only ever sees its own merges), run (401/402/404, standardized
output, fail_fast, exact sum charging), the scan and fix member steps,
and the landing page showing all 41 tool boxes + 5 pipeline boxes +
the merge section.
"""
import pytest
from fastapi.testclient import TestClient

from gate import billing, merges
from conftest import drain_free_pool

WALLET = "0x1111111111111111111111111111111111111111"

ALL_TOOL_IDS = sorted(merges.VALID_TOOL_IDS)
PIPELINE_IDS = ["pipeline-zero-trust", "pipeline-supply-chain",
                "pipeline-contextual-firewall", "pipeline-compliance",
                "pipeline-red-team"]


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("MERGES_DB", str(tmp_path / "merges.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _funded_key(cents=500):
    key, key_id = billing.create_key("merges-client")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key, key_id


def _headers(key):
    return {"X-API-Key": key}


def _make_merge(client, key, name="group-1",
                tool_ids=("delegation-chain", "identity-source")):
    r = client.post("/api/v1/merges",
                    json={"name": name, "tool_ids": list(tool_ids)},
                    headers=_headers(key))
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def test_create_merge_requires_key(client):
    r = client.post("/api/v1/merges",
                    json={"name": "x", "tool_ids": ["scan"]})
    assert r.status_code == 401


def test_list_merges_requires_key(client):
    assert client.get("/api/v1/merges").status_code == 401


def test_run_merge_requires_key(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key)
    r = client.post(f"/api/v1/merges/{merge['id']}/run", json={})
    assert r.status_code == 401


def test_delete_merge_requires_key(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key)
    r = client.delete(f"/api/v1/merges/{merge['id']}")
    assert r.status_code == 401


def test_bad_key_is_401(client):
    r = client.post("/api/v1/merges",
                    json={"name": "x", "tool_ids": ["scan"]},
                    headers=_headers("sk-gate-nope"))
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def test_create_merge_validation(client):
    key, _ = _funded_key()
    cases = [
        ({"name": "", "tool_ids": ["scan"]}, "empty name"),
        ({"name": "x", "tool_ids": []}, "empty tool list"),
        ({"name": "x", "tool_ids": ["nope"]}, "unknown tool"),
        ({"name": "x", "tool_ids": ["scan", "scan"]}, "duplicate tool"),
        ({"name": "x"}, "missing tool_ids"),
        ({"tool_ids": ["scan"]}, "missing name"),
        ({"name": "x" * 101, "tool_ids": ["scan"]}, "name too long"),
    ]
    for payload, label in cases:
        r = client.post("/api/v1/merges", json=payload,
                        headers=_headers(key))
        assert r.status_code == 400, label


def test_create_merge_price_is_sum(client):
    key, _ = _funded_key()
    merge = _make_merge(
        client, key, tool_ids=["delegation-chain", "identity-source",
                               "scan", "fix"])
    # Public tools free on-site; only scan+fix members price the merge.
    assert merge["price_cents"] == 5 + 25
    assert merge["tool_ids"] == ["delegation-chain", "identity-source",
                                 "scan", "fix"]


# ---------------------------------------------------------------------------
# Per-customer isolation
# ---------------------------------------------------------------------------

def test_merges_are_per_customer_only(client):
    key_a, _ = _funded_key()
    key_b, _ = _funded_key()
    merge = _make_merge(client, key_a)
    # B lists nothing, and A's merge looks non-existent to B.
    assert client.get("/api/v1/merges",
                      headers=_headers(key_b)).json() == {"merges": []}
    assert client.get(f"/api/v1/merges/{merge['id']}",
                      headers=_headers(key_b)).status_code == 404
    assert client.post(f"/api/v1/merges/{merge['id']}/run", json={},
                       headers=_headers(key_b)).status_code == 404
    assert client.delete(f"/api/v1/merges/{merge['id']}",
                         headers=_headers(key_b)).status_code == 404
    # A still sees it.
    mine = client.get("/api/v1/merges", headers=_headers(key_a)).json()
    assert [m["id"] for m in mine["merges"]] == [merge["id"]]


def test_delete_unlinks_only_my_merge(client):
    key_a, _ = _funded_key()
    key_b, _ = _funded_key()
    merge_a = _make_merge(client, key_a, name="a")
    merge_b = _make_merge(client, key_b, name="b")
    r = client.delete(f"/api/v1/merges/{merge_a['id']}",
                      headers=_headers(key_a))
    assert r.status_code == 200
    assert r.json() == {"deleted": True, "id": merge_a["id"]}
    assert client.delete(f"/api/v1/merges/{merge_a['id']}",
                         headers=_headers(key_a)).status_code == 404
    # B's merge is untouched.
    mine_b = client.get("/api/v1/merges", headers=_headers(key_b)).json()
    assert [m["id"] for m in mine_b["merges"]] == [merge_b["id"]]


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def test_run_merge_402_unfunded_key(client):
    key, _ = billing.create_key("merges-unfunded")
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    # A merge with a paid core member (scan) still 402s unfunded.
    merge = _make_merge(client, key, tool_ids=["scan"])
    r = client.post(f"/api/v1/merges/{merge['id']}/run", json={},
                    headers=_headers(key))
    assert r.status_code == 402
    assert r.json()["detail"]["price_cents"] == 5


def test_run_merge_charges_exact_sum_once(client):
    key, key_id = _funded_key(500)
    merge = _make_merge(client, key)
    before = billing.balance_info(billing.verify_key(key))["balance_cents"]
    r = client.post(
        f"/api/v1/merges/{merge['id']}/run",
        json={"inputs": {
            "delegation-chain": {"chain": ["a", "b"], "action": "read"},
            "identity-source": {"agent_id": "a1",
                                "claims": {"role": "reader"}}}},
        headers=_headers(key))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "PASS"
    assert d["proof"]["steps_run"] == ["delegation-chain",
                                       "identity-source"]
    assert d["proof"]["stopped_at"] is None
    assert d["billing"]["charged_cents"] == 0  # public merge is free
    after = billing.balance_info(billing.verify_key(key))["balance_cents"]
    assert before - after == 0


def test_run_merge_fail_fast_stops_at_first_fail(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key)
    cycle_inputs = {"inputs": {
        "delegation-chain": {"chain": ["a", "a"], "action": "read"},
        "identity-source": {"agent_id": "a1", "claims": {}}}}
    r = client.post(f"/api/v1/merges/{merge['id']}/run",
                    json={**cycle_inputs, "fail_fast": True},
                    headers=_headers(key))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "FAIL"
    assert d["proof"]["steps_run"] == ["delegation-chain"]
    assert d["proof"]["stopped_at"] == "delegation-chain"
    assert any("skipped" in f for f in d["findings"])
    r2 = client.post(f"/api/v1/merges/{merge['id']}/run",
                     json={**cycle_inputs, "fail_fast": False},
                     headers=_headers(key))
    assert r2.json()["proof"]["steps_run"] == ["delegation-chain",
                                               "identity-source"]


def test_run_merge_bad_payload_is_400_before_charging(client):
    key, key_id = _funded_key()
    merge = _make_merge(client, key)
    before = billing.balance_info(billing.verify_key(key))["balance_cents"]
    r = client.post(f"/api/v1/merges/{merge['id']}/run",
                    json={"fail_fast": "yes"}, headers=_headers(key))
    assert r.status_code == 400
    r2 = client.post(f"/api/v1/merges/{merge['id']}/run",
                     json={"inputs": "nope"}, headers=_headers(key))
    assert r2.status_code == 400
    after = billing.balance_info(billing.verify_key(key))["balance_cents"]
    assert before == after


def test_run_merge_unknown_id_is_404(client):
    key, _ = _funded_key()
    r = client.post("/api/v1/merges/999/run", json={},
                    headers=_headers(key))
    assert r.status_code == 404


def test_run_merge_scan_step(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key, tool_ids=["scan"])
    r = client.post(
        f"/api/v1/merges/{merge['id']}/run",
        json={"inputs": {"scan": {"files": [{"path": "a.py",
                                             "content": "x = 1"}]}}},
        headers=_headers(key))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "PASS"


def test_run_merge_fix_step_without_confirm_is_warn(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key, tool_ids=["fix"])
    r = client.post(
        f"/api/v1/merges/{merge['id']}/run",
        json={"inputs": {"fix": {"files": [{"path": "a.py",
                                            "content": "x = 1"}],
                                  "confirm": False}}},
        headers=_headers(key))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "WARN"
    assert any("awaiting_confirmation" in f for f in d["findings"])


def test_run_merge_original_tool_step(client):
    key, _ = _funded_key()
    merge = _make_merge(client, key, tool_ids=["prompt-gate", "proof"])
    r = client.post(
        f"/api/v1/merges/{merge['id']}/run",
        json={"inputs": {"prompt-gate": {"text": "hello"},
                         "proof": {"action_details": "did x"}}},
        headers=_headers(key))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "PASS"
    assert d["proof"]["steps_run"] == ["prompt-gate", "proof"]


# ---------------------------------------------------------------------------
# Landing page: all 41 tools + 5 pipelines + merge section
# ---------------------------------------------------------------------------

def test_landing_shows_all_tools_and_pipelines(client):
    r = client.get("/")
    assert r.status_code == 200
    for tool_id in ALL_TOOL_IDS:
        assert f'id="tool-{tool_id}"' in r.text, tool_id
    for pipeline_id in PIPELINE_IDS:
        assert f'id="tool-{pipeline_id}"' in r.text, pipeline_id
    # The 9 original hand-written boxes are untouched.
    for fn in ("tryPromptGate", "tryMemory", "tryEscrow", "tryMediaCheck",
               "tryLocks", "tryProof", "trySpend", "tryShadow", "tryBrand"):
        assert fn in r.text, fn
    assert "tryGenericBox" in r.text


def test_landing_has_merge_section(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'id="mergeSection"' in r.text
    assert 'id="mergeToggleBtn"' in r.text
    assert 'id="mergePanel"' in r.text
    assert 'id="mergeChecklist"' in r.text
    assert 'id="mergeList"' in r.text
    assert "toggleMergePanel" in r.text
    assert "createMerge" in r.text
    assert "unlinkMerge" in r.text
    assert "runMerge" in r.text
    # The merge section sits at the TOP of the page: right under the
    # header/hero, before the scan try-it box and the first tool box.
    assert r.text.index('id="mergeSection"') < r.text.index('id="scanBtn"')
    assert (r.text.index('id="mergeSection"')
            < r.text.index('id="tool-prompt-gate"'))
    for tool_id in ALL_TOOL_IDS:
        assert f'data-merge-tool="{tool_id}"' in r.text, tool_id


def test_merge_section_has_own_key_input(client):
    """Regression: the merge section used to read the single #toolKey input
    far below it, so merging failed with 'paste your key' and there was
    nowhere in the merge section to paste one. It now has its own key
    field, synced with #toolKey through localStorage."""
    r = client.get("/")
    assert r.status_code == 200
    text = r.text
    assert 'id="mergeKey"' in text
    assert 'oninput="saveMergeKey()"' in text
    assert "function mergeKey()" in text
    assert "function saveMergeKey()" in text
    # The key field sits inside the merge panel, before the group name.
    assert text.index('id="mergeKey"') < text.index('id="mergeName"')
    # Every merge call uses the merge key, not the distant tool key.
    for fn in ("loadMerges", "createMerge", "runMerge", "unlinkMerge"):
        body = text[text.index("function %s" % fn):]
        assert "mergeKey()" in body[:1500], fn


def test_shared_keys_section_is_above_buy_section(client):
    """The shared-keys section sits directly under the hero try-it box,
    above the USDC buy section (which is untouched below it)."""
    r = client.get("/")
    assert r.status_code == 200
    text = r.text
    assert text.index('id="sharedKeys"') < text.index('id="buyForm"')
    assert text.index('id="sharedKeys"') < text.index('data-i18n="howTitle"')
    assert text.index('data-i18n="sharedTitle"') < text.index('id="buyBtn"')


def test_every_landing_tool_box_has_batch_scan(client):
    """Every tool box on the landing page (9 hand-written + 30 generated +
    5 pipelines) has a batch-scan control wired to POST /scan/batch."""
    r = client.get("/")
    assert r.status_code == 200
    text = r.text
    assert "async function runToolBatch" in text
    assert "function batchFileLines" in text
    assert text.count("runToolBatch('") == 44
    assert text.count('id="batchFiles-') == 35
    for prefix in ("pg", "mem", "esc", "media", "lock", "proof", "spend",
                   "shadow", "brand"):
        assert f'id="{prefix}BatchFiles"' in text, prefix
        assert f'id="{prefix}BatchOut"' in text, prefix


def test_store_links_to_landing_boxes_and_merge_note(client):
    r = client.get("/tools", headers={"Accept": "text/html"})
    assert r.status_code == 200
    assert "/#mergeSection" in r.text
    # Every card now links to its landing try-it box.
    for tool_id in ALL_TOOL_IDS:
        assert f'href="/#tool-{tool_id}"' in r.text, tool_id
