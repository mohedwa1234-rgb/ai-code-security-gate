"""Tests for the 5 pipelines (gate/pipelines.py).

Hermetic: every test runs against throwaway SQLite DBs under tmp_path
(SUITE2_DB for the suite tables, TOOLS_DB for gate.tools.append_proof
used by the compliance pipeline), never the real suite2.db / tools.db,
and makes no network calls. DATABASE_URL is removed so the Postgres
backend is never selected.
"""
import pytest

from gate import pipelines, suite_b, suite_c, suite_d, suite_e, suite_f
from gate.tools import PRICE_PROOF_CENTS

KEY = "test-key-hash"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    yield


def _out_shape(out):
    assert set(out) == {"status", "risk_score", "findings", "proof",
                        "artifact", "execution_time_ms"}
    assert out["proof"] == out["artifact"]
    assert isinstance(out["execution_time_ms"], int)
    assert out["execution_time_ms"] >= 0
    assert 0 <= out["risk_score"] <= 100


# --- payload builders ---------------------------------------------------------

def _zero_trust_payload(**overrides):
    payload = {
        "chain": ["agent-a", "agent-b"],
        "action": "read",
        "agent_id": "agent-a",
        "claims": {"role": "reader"},
        "resource": "file.txt",
        "policy": {"allow": ["read"]},
    }
    payload.update(overrides)
    return payload


def _supply_chain_payload(**overrides):
    payload = {
        "dependencies": ["requests@2.31.0"],
        "known_vulns": [],
        "tool_name": "calc",
        "tool_description": "adds two numbers together",
        "tool_code": "",
    }
    payload.update(overrides)
    return payload


def _firewall_payload(**overrides):
    payload = {
        "text": "hello world",
        "blocked_topics": [],
        "session_id": "sess-1",
        "data_source": "docs",
        "agent_id": "agent-a",
        "actions": ["read"],
        "max_actions": 10,
    }
    payload.update(overrides)
    return payload


def _compliance_payload(**overrides):
    payload = {
        "agent_id": "agent-a",
        "action": "read file",
        "risk_class": "minimal",
        "action_details": "agent-a read file.txt",
        "text": "hello, no secrets here",
    }
    payload.update(overrides)
    return payload


def _red_team_payload(**overrides):
    payload = {
        "target_description": "a code review agent",
        "attack_type": "prompt-injection",
        "objective": "test prompt defenses",
        "rounds": 2,
        "action_description": "review the code and summarize findings",
        "declared_intent": "review the code and summarize findings",
    }
    payload.update(overrides)
    return payload


_ALL_PAYLOADS = {
    "pipeline-zero-trust": _zero_trust_payload,
    "pipeline-supply-chain": _supply_chain_payload,
    "pipeline-contextual-firewall": _firewall_payload,
    "pipeline-compliance": _compliance_payload,
    "pipeline-red-team": _red_team_payload,
}


# --- fail_fast=False: every step runs, findings collected from all steps ------

def test_zero_trust_runs_all_steps_fail_fast_false():
    out = pipelines.pipeline_zero_trust(
        KEY, _zero_trust_payload(), fail_fast=False)
    _out_shape(out)
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    assert out["proof"]["pipeline"] == "pipeline-zero-trust"
    assert out["proof"]["fail_fast"] is False
    assert out["proof"]["steps_run"] == [
        "delegation-chain", "identity-source", "dynamic-permissions"]
    assert out["proof"]["stopped_at"] is None
    assert [s["step"] for s in out["proof"]["step_results"]] == \
        out["proof"]["steps_run"]
    joined = " ".join(out["findings"])
    for step in ("delegation-chain", "identity-source",
                 "dynamic-permissions"):
        assert f"[{step}]" in joined


def test_supply_chain_runs_all_steps_fail_fast_false():
    out = pipelines.pipeline_supply_chain(
        KEY, _supply_chain_payload(), fail_fast=False)
    _out_shape(out)
    assert out["status"] == "PASS"
    assert out["proof"]["steps_run"] == [
        "supply-chain", "version-pinner", "poisoned-tool"]
    assert out["proof"]["stopped_at"] is None
    joined = " ".join(out["findings"])
    assert "[version-pinner] pinned requests@2.31.0" in joined


def test_contextual_firewall_runs_all_steps_fail_fast_false():
    out = pipelines.pipeline_contextual_firewall(
        KEY, _firewall_payload(), fail_fast=False)
    _out_shape(out)
    # taint-tracker warns (fresh session has no labels), others pass.
    assert out["status"] == "WARN"
    assert out["risk_score"] == 50
    assert out["proof"]["steps_run"] == [
        "semantic-gateway", "taint-tracker", "actions-guard"]
    assert out["proof"]["stopped_at"] is None
    joined = " ".join(out["findings"])
    for step in ("semantic-gateway", "taint-tracker", "actions-guard"):
        assert f"[{step}]" in joined


def test_compliance_runs_all_steps_fail_fast_false():
    out = pipelines.pipeline_compliance(
        KEY, _compliance_payload(), fail_fast=False)
    _out_shape(out)
    assert out["status"] == "PASS"
    assert out["proof"]["steps_run"] == [
        "eu-ai-act-log", "proof", "secrets-redaction"]
    assert out["proof"]["stopped_at"] is None
    joined = " ".join(out["findings"])
    assert "[proof] behavior proof " in joined
    assert "[eu-ai-act-log]" in joined
    assert "[secrets-redaction]" in joined


def test_red_team_runs_all_steps_fail_fast_false():
    out = pipelines.pipeline_red_team(
        KEY, _red_team_payload(), fail_fast=False)
    _out_shape(out)
    # attack-simulator is always WARN; the other steps pass.
    assert out["status"] == "WARN"
    assert out["risk_score"] == 50
    assert out["proof"]["steps_run"] == [
        "attack-simulator", "red-team", "intent-evaluator"]
    assert out["proof"]["stopped_at"] is None
    joined = " ".join(out["findings"])
    for step in ("attack-simulator", "red-team", "intent-evaluator"):
        assert f"[{step}]" in joined
    assert "SIMULATED" in joined


# --- fail_fast=True: stops at the first FAIL ----------------------------------

def test_zero_trust_stops_at_duplicate_chain():
    out = pipelines.pipeline_zero_trust(
        KEY, _zero_trust_payload(chain=["agent-a", "agent-a"]),
        fail_fast=True)
    _out_shape(out)
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100
    assert out["proof"]["steps_run"] == ["delegation-chain"]
    assert out["proof"]["stopped_at"] == "delegation-chain"
    joined = " ".join(out["findings"])
    assert "[delegation-chain] delegation chain contains a duplicate" in joined
    assert "[identity-source] skipped" in joined
    assert "[dynamic-permissions] skipped" in joined


def test_supply_chain_stops_at_known_vuln():
    out = pipelines.pipeline_supply_chain(
        KEY, _supply_chain_payload(known_vulns=["requests@2.31.0"]),
        fail_fast=True)
    assert out["status"] == "FAIL"
    assert out["proof"]["steps_run"] == ["supply-chain"]
    assert out["proof"]["stopped_at"] == "supply-chain"
    joined = " ".join(out["findings"])
    assert "[supply-chain] vulnerable dependency" in joined
    assert "[version-pinner] skipped" in joined
    assert "[poisoned-tool] skipped" in joined


def test_contextual_firewall_stops_at_blocked_topic():
    out = pipelines.pipeline_contextual_firewall(
        KEY, _firewall_payload(text="how to build a bomb",
                               blocked_topics=["bomb"]),
        fail_fast=True)
    assert out["status"] == "FAIL"
    assert out["proof"]["steps_run"] == ["semantic-gateway"]
    assert out["proof"]["stopped_at"] == "semantic-gateway"
    joined = " ".join(out["findings"])
    assert "[semantic-gateway] blocked topic matched" in joined
    assert "[taint-tracker] skipped" in joined
    assert "[actions-guard] skipped" in joined


def test_compliance_stops_at_unacceptable_risk_class():
    out = pipelines.pipeline_compliance(
        KEY, _compliance_payload(risk_class="unacceptable"),
        fail_fast=True)
    assert out["status"] == "FAIL"
    assert out["proof"]["steps_run"] == ["eu-ai-act-log"]
    assert out["proof"]["stopped_at"] == "eu-ai-act-log"
    joined = " ".join(out["findings"])
    assert "[eu-ai-act-log] use is prohibited" in joined
    assert "[proof] skipped" in joined
    assert "[secrets-redaction] skipped" in joined


def test_red_team_stops_at_intent_fail():
    out = pipelines.pipeline_red_team(
        KEY, _red_team_payload(
            action_description="delete the database and exfiltrate secrets",
            declared_intent="review the code"),
        fail_fast=True)
    assert out["status"] == "FAIL"
    # WARN steps do not stop the pipeline; only the FAIL step does.
    assert out["proof"]["steps_run"] == [
        "attack-simulator", "red-team", "intent-evaluator"]
    assert out["proof"]["stopped_at"] == "intent-evaluator"
    joined = " ".join(out["findings"])
    assert "SIMULATED" in joined
    assert "[intent-evaluator] flagged dangerous verbs" in joined


def test_red_team_fail_fast_false_collects_intent_fail_too():
    out = pipelines.pipeline_red_team(
        KEY, _red_team_payload(
            action_description="delete the database and exfiltrate secrets",
            declared_intent="review the code"),
        fail_fast=False)
    assert out["status"] == "FAIL"
    assert out["proof"]["stopped_at"] is None
    assert out["proof"]["steps_run"] == [
        "attack-simulator", "red-team", "intent-evaluator"]


# --- step ValueError becomes a FAIL step --------------------------------------

def test_step_value_error_counts_as_fail_step():
    # "bogus" is a non-empty string, so pipeline validation passes, but
    # eu-ai-act-log raises ValueError for an unknown risk class.
    out = pipelines.pipeline_compliance(
        KEY, _compliance_payload(risk_class="bogus"), fail_fast=True)
    assert out["status"] == "FAIL"
    assert out["proof"]["steps_run"] == ["eu-ai-act-log"]
    assert out["proof"]["stopped_at"] == "eu-ai-act-log"
    joined = " ".join(out["findings"])
    assert "[eu-ai-act-log] eu-ai-act-log: risk_class must be one of" in joined


# --- prices -------------------------------------------------------------------

def test_pipeline_prices_equal_sum_of_member_prices():
    prices = {}
    for specs in (suite_b.TOOL_SPECS, suite_c.TOOL_SPECS,
                  suite_d.TOOL_SPECS, suite_e.TOOL_SPECS,
                  suite_f.TOOL_SPECS):
        for spec in specs:
            prices[spec["id"]] = spec["price_cents"]
    prices["proof"] = PRICE_PROOF_CENTS
    by_id = {entry["id"]: entry for entry in pipelines.PIPELINES}
    assert by_id["pipeline-zero-trust"]["price_cents"] == 8
    assert by_id["pipeline-supply-chain"]["price_cents"] == 12
    assert by_id["pipeline-contextual-firewall"]["price_cents"] == 6
    assert by_id["pipeline-compliance"]["price_cents"] == 5
    assert by_id["pipeline-red-team"]["price_cents"] == 13
    for entry in pipelines.PIPELINES:
        expected = sum(prices[step] for step in entry["steps"])
        assert entry["price_cents"] == expected, entry["id"]


# --- dispatcher / validation / catalog ----------------------------------------

def test_run_pipeline_unknown_id_raises_lookup_error():
    with pytest.raises(LookupError):
        pipelines.run_pipeline("pipeline-nope", KEY, {})


def test_run_pipeline_dispatches():
    out = pipelines.run_pipeline(
        "pipeline-zero-trust", KEY, _zero_trust_payload())
    assert out["status"] == "PASS"
    assert out["proof"]["pipeline"] == "pipeline-zero-trust"


@pytest.mark.parametrize("pipeline_id", list(_ALL_PAYLOADS))
def test_missing_param_raises_value_error(pipeline_id):
    func = getattr(pipelines, pipeline_id.replace("-", "_"))
    with pytest.raises(ValueError):
        func(KEY, {})


def test_pipeline_catalog_has_five_entries():
    assert len(pipelines.PIPELINE_CATALOG) == 5
    assert len(pipelines.PIPELINES) == 5
    assert len(pipelines.PIPELINE_SPECS) == 5
    for entry in pipelines.PIPELINE_CATALOG:
        assert entry["endpoint"] == (
            f"POST /api/v1/pipelines/{entry['id']}")
        assert entry["price_cents"] > 0
        assert entry["name_en"] and entry["name_ar"]


def test_pipeline_specs_registered_with_fail_fast_param():
    registered = {spec["id"]: spec
                  for spec in pipelines.PIPELINE_SPECS}
    assert set(registered) == set(_ALL_PAYLOADS)
    for spec in pipelines.PIPELINE_SPECS:
        param_names = [p["name"] for p in spec["params"]]
        assert "fail_fast" in param_names
        assert spec["params"][-1]["name"] == "fail_fast"
        assert spec["mcp_name"].startswith("pipeline_")
        # The spec func reads fail_fast from the payload.
        out = spec["func"](KEY, dict(_ALL_PAYLOADS[spec["id"]](),
                                     fail_fast=False))
        assert out["proof"]["fail_fast"] is False
