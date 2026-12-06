"""Tests for the shared assurance cycle — دورة الأمان المكتملة (gate/assurance.py)."""
import pytest

from gate import assurance, billing, fixer
from gate.policy import load_policy

BAD_PY = "import os\nos.system(user_input)\n"
CLEAN_PY = "def greet(name):\n    return f\"hello {name}\"\n"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield


def _key_with_balance(cents=100):
    key, key_id = billing.create_key("cycle")
    billing.credit(key_id, cents)
    return key, key_id


def test_clean_file_no_fix_no_charge():
    policy = load_policy()
    out = assurance.run_assurance_cycle("app.py", CLEAN_PY, None, policy,
                                        key_id=None)
    assert out["status"] == "clean"


def test_fixer_unavailable_raises(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    policy = load_policy()
    from gate import mcp_shield
    findings = mcp_shield.scan_text_full("bad.py", BAD_PY)
    with pytest.raises(fixer.FixerUnavailable):
        assurance.run_assurance_cycle("bad.py", BAD_PY, findings, policy,
                                      key_id=None)


def test_fixed_file_charges_and_records(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr("gate.fixer.fix_code",
                        lambda path, content, findings: CLEAN_PY)
    policy = load_policy()
    from gate import mcp_shield
    findings = mcp_shield.scan_text_full("bad.py", BAD_PY)
    assert findings, "test file must have findings"
    _, key_id = _key_with_balance(100)
    out = assurance.run_assurance_cycle("bad.py", BAD_PY, findings, policy,
                                        key_id=key_id)
    assert out["status"] == "fixed"
    assert out["content"] == CLEAN_PY
    assert out["charged_cents"] == 25
    assert out["provenance_record_id"] is not None
    assert "ast-verifier" in out["verified_by"] or \
        "independent-secret-check" in out["verified_by"]
    # الرصيد نقص 25
    import sqlite3
    conn = sqlite3.connect(billing._db_path())
    bal = conn.execute("SELECT balance_cents FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()[0]
    assert bal == 75


def test_bad_fix_stays_quarantined_free(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    # المصلح يرجع الكود نفسه كما هو — إعادة الفحص تفشل
    monkeypatch.setattr("gate.fixer.fix_code",
                        lambda path, content, findings: BAD_PY)
    policy = load_policy()
    from gate import mcp_shield
    findings = mcp_shield.scan_text_full("bad.py", BAD_PY)
    _, key_id = _key_with_balance(100)
    out = assurance.run_assurance_cycle("bad.py", BAD_PY, findings, policy,
                                        key_id=key_id)
    assert out["status"] == "still"
    import sqlite3
    conn = sqlite3.connect(billing._db_path())
    bal = conn.execute("SELECT balance_cents FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()[0]
    assert bal == 100  # بلا خصم


def test_no_fix_returned_stays_quarantined(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr("gate.fixer.fix_code",
                        lambda path, content, findings: None)
    policy = load_policy()
    from gate import mcp_shield
    findings = mcp_shield.scan_text_full("bad.py", BAD_PY)
    _, key_id = _key_with_balance(100)
    out = assurance.run_assurance_cycle("bad.py", BAD_PY, findings, policy,
                                        key_id=key_id)
    assert out["status"] == "still"
    assert "did not produce a usable fix" in out["note"]


def test_insufficient_balance_stays_quarantined(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setattr("gate.fixer.fix_code",
                        lambda path, content, findings: CLEAN_PY)
    policy = load_policy()
    from gate import mcp_shield
    findings = mcp_shield.scan_text_full("bad.py", BAD_PY)
    _, key_id = _key_with_balance(10)  # أقل من 25
    out = assurance.run_assurance_cycle("bad.py", BAD_PY, findings, policy,
                                        key_id=key_id)
    assert out["status"] == "still"
    assert "charge failed" in out["note"]
