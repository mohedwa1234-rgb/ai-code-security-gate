"""Tests for the Agent-Tools-Suite foundation (gate/suite_common.py).

Hermetic: every test runs against a throwaway SQLite DB under tmp_path
(SUITE2_DB), never the real suite2.db, and makes no network calls.
"""
import time

import pytest

from gate import suite_common


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    yield


def _spec(**overrides):
    spec = {
        "id": "demo-tool",
        "mcp_name": "demo_tool",
        "title": "Demo Tool",
        "price_cents": 1,
        "description": "A demo tool for tests.",
        "params": [{"name": "text", "type": "string",
                    "description": "Input text.", "required": True}],
        "func": lambda text: text,
    }
    spec.update(overrides)
    return spec


# --- audit log ---------------------------------------------------------------

def test_audit_append_twice_chain_links():
    first = suite_common.append_audit("agent-1", "scan")
    second = suite_common.append_audit("agent-1", "fix")
    assert first["id"] != second["id"]
    assert first["prev_hash"] == "0" * 64
    assert second["prev_hash"] == first["curr_hash"]
    assert len(first["curr_hash"]) == 64
    assert first["timestamp"] and second["timestamp"]


def test_verify_audit_chain_valid():
    suite_common.append_audit("agent-1", "scan")
    suite_common.append_audit("agent-2", "scan")
    result = suite_common.verify_audit_chain()
    assert result == {"valid": True, "checked": 2, "broken_at": None}


def test_verify_audit_chain_empty():
    result = suite_common.verify_audit_chain()
    assert result == {"valid": True, "checked": 0, "broken_at": None}


def test_verify_audit_chain_detects_tampering():
    suite_common.append_audit("agent-1", "scan")
    second = suite_common.append_audit("agent-1", "fix")
    # Tamper with the stored action of the second row, breaking its hash.
    conn = suite_common._connect()
    try:
        suite_common._execute(
            conn, "UPDATE audit_logs SET action = ? WHERE id = ?",
            ("tampered", second["id"]))
        conn.commit()
    finally:
        conn.close()
    result = suite_common.verify_audit_chain()
    assert result["valid"] is False
    assert result["broken_at"] == second["id"]


# --- taint labels ------------------------------------------------------------

def test_taint_set_get_round_trip():
    suite_common.set_taint("sess-1", "user-prompt", True)
    suite_common.set_taint("sess-1", "system-docs", False)
    suite_common.set_taint("sess-2", "user-prompt", True)
    rows = suite_common.get_taint("sess-1")
    assert len(rows) == 2
    assert rows[0]["session_id"] == "sess-1"
    assert rows[0]["data_source"] == "user-prompt"
    assert rows[0]["is_tainted"] is True
    assert rows[1]["data_source"] == "system-docs"
    assert rows[1]["is_tainted"] is False
    assert suite_common.get_taint("sess-2")[0]["is_tainted"] is True
    assert suite_common.get_taint("no-such-session") == []


# --- trial IPs ---------------------------------------------------------------

def test_trial_ip_first_seen_then_repeat_increments():
    first = suite_common.record_trial_ip("203.0.113.7")
    assert first == {"ip_address": "203.0.113.7",
                     "first_seen": first["first_seen"],
                     "tries": 1, "is_new": True}
    second = suite_common.record_trial_ip("203.0.113.7")
    assert second["is_new"] is False
    assert second["tries"] == 2
    assert second["first_seen"] == first["first_seen"]
    third = suite_common.record_trial_ip("203.0.113.7")
    assert third["tries"] == 3
    assert suite_common.trial_ip_tries("203.0.113.7") == 3


def test_trial_ip_tries_unseen_is_zero():
    assert suite_common.trial_ip_tries("198.51.100.99") == 0


# --- standardized output -----------------------------------------------------

def test_std_output_shape():
    started = time.monotonic()
    out = suite_common.std_output(
        "WARN", 42, ["finding one"], proof={"hash": "abc"},
        started_monotonic=started)
    assert out["status"] == "WARN"
    assert out["risk_score"] == 42
    assert out["findings"] == ["finding one"]
    assert out["proof"] == {"hash": "abc"}
    assert out["artifact"] == {"hash": "abc"}
    assert isinstance(out["execution_time_ms"], int)
    assert out["execution_time_ms"] >= 0


def test_std_output_no_timer_is_zero_and_proof_none():
    out = suite_common.std_output("PASS", 0, [])
    assert out["execution_time_ms"] == 0
    assert out["proof"] is None
    assert out["artifact"] is None


def test_std_output_risk_clamp():
    assert suite_common.std_output("PASS", -5, [])["risk_score"] == 0
    assert suite_common.std_output("PASS", 150, [])["risk_score"] == 100
    assert suite_common.std_output("PASS", 100, [])["risk_score"] == 100


def test_std_output_invalid_status_raises():
    with pytest.raises(ValueError):
        suite_common.std_output("MAYBE", 10, [])


def test_std_fail():
    out = suite_common.std_fail("blocked: bad input")
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100
    assert out["findings"] == ["blocked: bad input"]
    assert suite_common.std_fail("x", risk_score=55)["risk_score"] == 55


# --- registry ----------------------------------------------------------------

def test_register_tool_appends_and_returns():
    before = len(suite_common.TOOL_SPECS)
    spec = suite_common.register_tool(_spec())
    assert spec["id"] == "demo-tool"
    assert len(suite_common.TOOL_SPECS) == before + 1
    assert suite_common.TOOL_SPECS[-1] is spec


def test_register_tool_missing_key_raises():
    spec = _spec()
    del spec["mcp_name"]
    with pytest.raises(ValueError, match="mcp_name"):
        suite_common.register_tool(spec)


@pytest.mark.parametrize("missing", ["id", "title", "price_cents",
                                     "description", "params", "func"])
def test_register_tool_each_required_key(missing):
    spec = _spec()
    del spec[missing]
    with pytest.raises(ValueError, match=missing):
        suite_common.register_tool(spec)


def test_register_tool_bad_param_entry_raises():
    spec = _spec(params=[{"name": "text", "type": "string"}])
    with pytest.raises(ValueError, match="description"):
        suite_common.register_tool(spec)


def test_register_tool_params_must_be_list():
    with pytest.raises(ValueError, match="params"):
        suite_common.register_tool(_spec(params={"name": "text"}))


def test_register_tool_func_must_be_callable():
    with pytest.raises(ValueError, match="callable"):
        suite_common.register_tool(_spec(func="not-a-function"))
