"""Tests for Group B — Identity & permissions (gate/suite_b.py).

Hermetic: every test runs against a throwaway SQLite DB under tmp_path
(SUITE2_DB), never the real suite2.db, and makes no network calls.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

import pytest

from gate import suite_b, suite_common


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    yield


KEY = "test-key-hash"


def _canon(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


# --- 1. delegation-chain -----------------------------------------------------

def test_delegation_chain_pass():
    out = suite_b.delegation_chain(
        KEY, {"chain": ["a1", "a2"], "action": "read"})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    assert out["proof"] == hashlib.sha256(
        _canon({"chain": ["a1", "a2"], "action": "read"}).encode()).hexdigest()
    assert out["artifact"] == out["proof"]
    assert isinstance(out["execution_time_ms"], int)


def test_delegation_chain_fail_empty():
    out = suite_b.delegation_chain(KEY, {"chain": [], "action": "read"})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100


def test_delegation_chain_fail_duplicate_cycle():
    out = suite_b.delegation_chain(
        KEY, {"chain": ["a1", "a2", "a1"], "action": "read"})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100
    assert "a1" in " ".join(out["findings"])


def test_delegation_chain_fail_too_long():
    chain = [f"a{i}" for i in range(11)]
    out = suite_b.delegation_chain(KEY, {"chain": chain, "action": "read"})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100


def test_delegation_chain_warn_long():
    chain = [f"a{i}" for i in range(6)]
    out = suite_b.delegation_chain(KEY, {"chain": chain, "action": "read"})
    assert out["status"] == "WARN"
    assert out["risk_score"] == 40


@pytest.mark.parametrize("action", ["delete file", "transfer funds",
                                    "publish post", "deploy service",
                                    "DELETE"])
def test_delegation_chain_warn_sensitive_action(action):
    out = suite_b.delegation_chain(
        KEY, {"chain": ["a1"], "action": action})
    assert out["status"] == "WARN"
    assert out["risk_score"] == 40


def test_delegation_chain_missing_params():
    with pytest.raises(ValueError):
        suite_b.delegation_chain(KEY, {"action": "read"})
    with pytest.raises(ValueError):
        suite_b.delegation_chain(KEY, {"chain": ["a1"]})
    with pytest.raises(ValueError):
        suite_b.delegation_chain(KEY, {"chain": "a1", "action": "read"})
    with pytest.raises(ValueError):
        suite_b.delegation_chain(KEY, {"chain": [1], "action": "read"})


# --- 2. identity-source ------------------------------------------------------

def test_identity_source_pass():
    out = suite_b.identity_source(
        KEY, {"agent_id": "a1", "claims": {"role": "writer", "team": "ops"}})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    expected = hashlib.sha256(
        ("a1|role=writer|team=ops").encode()).hexdigest()
    assert out["proof"] == expected


def test_identity_source_warn_no_role():
    out = suite_b.identity_source(
        KEY, {"agent_id": "a1", "claims": {"team": "ops"}})
    assert out["status"] == "WARN"
    assert out["risk_score"] == 40
    assert any("role" in f for f in out["findings"])


def test_identity_source_fail_empty_claims():
    out = suite_b.identity_source(KEY, {"agent_id": "a1", "claims": {}})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100


def test_identity_source_missing_params():
    with pytest.raises(ValueError):
        suite_b.identity_source(KEY, {"claims": {"role": "x"}})
    with pytest.raises(ValueError):
        suite_b.identity_source(KEY, {"agent_id": "a1"})
    with pytest.raises(ValueError):
        suite_b.identity_source(KEY, {"agent_id": "a1", "claims": "role"})


# --- 3. dynamic-permissions --------------------------------------------------

def test_dynamic_permissions_pass():
    out = suite_b.dynamic_permissions(
        KEY, {"agent_id": "a1", "resource": "repo",
              "action": "read", "policy": {"allow": ["read", "write"]}})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5


def test_dynamic_permissions_fail_deny():
    out = suite_b.dynamic_permissions(
        KEY, {"agent_id": "a1", "resource": "repo",
              "action": "delete", "policy": {"deny": ["delete"]}})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100


def test_dynamic_permissions_fail_not_in_allow():
    out = suite_b.dynamic_permissions(
        KEY, {"agent_id": "a1", "resource": "repo",
              "action": "write", "policy": {"allow": ["read"]}})
    assert out["status"] == "FAIL"
    assert out["risk_score"] == 100


def test_dynamic_permissions_warn_no_policy():
    out = suite_b.dynamic_permissions(
        KEY, {"agent_id": "a1", "resource": "repo", "action": "read"})
    assert out["status"] == "WARN"
    assert out["risk_score"] == 40


def test_dynamic_permissions_missing_params():
    with pytest.raises(ValueError):
        suite_b.dynamic_permissions(
            KEY, {"resource": "repo", "action": "read"})
    with pytest.raises(ValueError):
        suite_b.dynamic_permissions(
            KEY, {"agent_id": "a1", "action": "read"})
    with pytest.raises(ValueError):
        suite_b.dynamic_permissions(
            KEY, {"agent_id": "a1", "resource": "repo"})
    with pytest.raises(ValueError):
        suite_b.dynamic_permissions(
            KEY, {"agent_id": "a1", "resource": "repo", "action": "read",
                  "policy": "allow-all"})


# --- 4. ephemeral-credentials -----------------------------------------------

def test_ephemeral_credentials_pass():
    out = suite_b.ephemeral_credentials(
        KEY, {"agent_id": "a1", "scope": "repo:read"})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    cred = out["credential"]
    assert re.fullmatch(r"cred-[0-9a-f]{16}", cred["credential_id"])
    assert cred["token"]
    assert cred["ttl_seconds"] == 300
    assert cred["scope"] == "repo:read"
    # Proof is the hash of the token only — the raw token is not in proof.
    assert out["proof"] == hashlib.sha256(
        cred["token"].encode()).hexdigest()
    assert cred["token"] not in out["proof"]
    assert any("NOT stored" in f for f in out["findings"])
    expires = datetime.fromisoformat(cred["expires_at"])
    delta = (expires - datetime.now(timezone.utc)).total_seconds()
    assert 240 < delta <= 300


def test_ephemeral_credentials_ttl_clamped():
    low = suite_b.ephemeral_credentials(
        KEY, {"agent_id": "a1", "scope": "s", "ttl_seconds": 10})
    assert low["credential"]["ttl_seconds"] == 60
    high = suite_b.ephemeral_credentials(
        KEY, {"agent_id": "a1", "scope": "s", "ttl_seconds": 99999})
    assert high["credential"]["ttl_seconds"] == 3600


def test_ephemeral_credentials_tokens_unique():
    a = suite_b.ephemeral_credentials(KEY, {"agent_id": "a1", "scope": "s"})
    b = suite_b.ephemeral_credentials(KEY, {"agent_id": "a1", "scope": "s"})
    assert a["credential"]["token"] != b["credential"]["token"]
    assert a["credential"]["credential_id"] != b["credential"]["credential_id"]


def test_ephemeral_credentials_missing_params():
    with pytest.raises(ValueError):
        suite_b.ephemeral_credentials(KEY, {"scope": "s"})
    with pytest.raises(ValueError):
        suite_b.ephemeral_credentials(KEY, {"agent_id": "a1"})
    with pytest.raises(ValueError):
        suite_b.ephemeral_credentials(
            KEY, {"agent_id": "a1", "scope": "s", "ttl_seconds": "300"})


# --- 5. auto-revocation ------------------------------------------------------

def test_auto_revocation_pass():
    out = suite_b.auto_revocation(
        KEY, {"agent_id": "a1", "reason": "key leaked",
              "revoke_scopes": ["repo:write", "repo:read"]})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    assert out["revoked_scopes"] == ["repo:write", "repo:read"]
    assert isinstance(out["audit_id"], int)
    assert len(out["proof"]) == 64
    assert suite_common.verify_audit_chain()["valid"] is True


def test_auto_revocation_default_scopes():
    out = suite_b.auto_revocation(
        KEY, {"agent_id": "a1", "reason": "offboarding"})
    assert out["status"] == "PASS"
    assert out["revoked_scopes"] == []


def test_auto_revocation_missing_params():
    with pytest.raises(ValueError):
        suite_b.auto_revocation(KEY, {"reason": "x"})
    with pytest.raises(ValueError):
        suite_b.auto_revocation(KEY, {"agent_id": "a1"})
    with pytest.raises(ValueError):
        suite_b.auto_revocation(
            KEY, {"agent_id": "a1", "reason": "x",
                  "revoke_scopes": "repo:write"})


# --- 6. passport -------------------------------------------------------------

def test_passport_pass():
    claims = {"role": "writer", "team": "ops"}
    out = suite_b.passport(KEY, {"agent_id": "a1", "claims": claims})
    assert out["status"] == "PASS"
    assert out["risk_score"] == 5
    assert re.fullmatch(r"psp-[0-9a-f]{12}", out["passport_id"])
    expected = hashlib.sha256(_canon(
        {"passport_id": out["passport_id"], "agent_id": "a1",
         "claims": claims, "issued_at": out["issued_at"]}).encode()).hexdigest()
    assert out["proof"] == expected
    assert isinstance(out["audit_id"], int)
    assert suite_common.verify_audit_chain()["valid"] is True


def test_passport_warn_empty_claims():
    out = suite_b.passport(KEY, {"agent_id": "a1", "claims": {}})
    assert out["status"] == "WARN"
    assert out["risk_score"] == 40
    assert out["passport_id"].startswith("psp-")


def test_passport_missing_params():
    with pytest.raises(ValueError):
        suite_b.passport(KEY, {"claims": {"role": "x"}})
    with pytest.raises(ValueError):
        suite_b.passport(KEY, {"agent_id": "a1"})


# --- dispatcher --------------------------------------------------------------

def test_run_tool_dispatches():
    out = suite_b.run_tool(
        "identity-source", KEY,
        {"agent_id": "a1", "claims": {"role": "writer"}})
    assert out["status"] == "PASS"


def test_run_tool_unknown_raises():
    with pytest.raises(LookupError):
        suite_b.run_tool("no-such-tool", KEY, {})


# --- catalog & specs ---------------------------------------------------------

EXPECTED_PRICES = {
    "delegation-chain": 3,
    "identity-source": 2,
    "dynamic-permissions": 3,
    "ephemeral-credentials": 2,
    "auto-revocation": 3,
    "passport": 2,
}


def test_catalog_has_six_entries_with_prices():
    assert len(suite_b.CATALOG) == 6
    ids = {entry["id"] for entry in suite_b.CATALOG}
    assert ids == set(EXPECTED_PRICES)
    for entry in suite_b.CATALOG:
        assert entry["price_cents"] == EXPECTED_PRICES[entry["id"]]
        assert entry["endpoint"] == f"POST /api/v1/tools/{entry['id']}"
        assert entry["name_en"] and entry["name_ar"]
        assert entry["description"]


def test_tool_specs_have_six_entries_with_described_params():
    assert len(suite_b.TOOL_SPECS) == 6
    for spec in suite_b.TOOL_SPECS:
        assert spec["id"] in EXPECTED_PRICES
        assert spec["price_cents"] == EXPECTED_PRICES[spec["id"]]
        assert spec["title"] and spec["description"]
        assert spec["params"]
        for param in spec["params"]:
            assert param["description"], f"{spec['id']}.{param['name']}"
            assert "required" in param
        assert callable(spec["func"])


def test_tool_specs_registered_in_suite_common():
    registered = {spec["id"] for spec in suite_common.TOOL_SPECS}
    assert set(EXPECTED_PRICES) <= registered
