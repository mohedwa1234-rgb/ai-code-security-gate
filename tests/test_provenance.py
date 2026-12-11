"""Tests for the provenance chain (gate/provenance.py) — hash-chained,
append-only log. No UPDATE/DELETE code paths exist in the module."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from gate import billing, provenance


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _rec(key_id=1, path="bad.py", before="a" * 64, after="b" * 64,
         rules=None):
    return provenance.append_record(
        key_id, path, before, after, rules or ["SECRET_GENERIC_API_KEY"],
        ["builtin-engine"], ["builtin-engine", "ast-verifier"], 25)


def test_append_and_list_and_verify():
    rec = _rec()
    assert rec["id"] is not None
    assert len(rec["record_hash"]) == 64
    records = provenance.list_records(1)
    assert len(records) == 1
    assert records[0]["file_path"] == "bad.py"
    assert records[0]["findings_fixed"] == ["SECRET_GENERIC_API_KEY"]
    assert records[0]["detected_by"] == ["builtin-engine"]
    assert records[0]["verified_by"] == ["builtin-engine", "ast-verifier"]
    assert records[0]["cycle_price_cents"] == 25
    assert records[0]["status"] == "completed"
    assert records[0]["prev_hash"] == provenance.GENESIS_PREV_HASH
    v = provenance.verify_chain(1)
    assert v == {"valid": True, "records_checked": 1, "first_bad_id": None}


def test_chain_of_three_verifies_and_links():
    r1 = _rec(path="a.py")
    r2 = _rec(path="b.py", before="c" * 64, after="d" * 64,
              rules=["COMMAND_INJECTION_OS_SYSTEM"])
    r3 = _rec(path="c.py", before="e" * 64, after="f" * 64,
              rules=["SQL_INJECTION_FSTRING"])
    assert r2["prev_hash"] == r1["record_hash"]
    assert r3["prev_hash"] == r2["record_hash"]
    assert provenance.verify_chain(1)["valid"] is True
    assert provenance.verify_chain(1)["records_checked"] == 3


def test_tampering_breaks_verification(tmp_path, monkeypatch):
    _rec()
    _rec(path="b.py", before="c" * 64, after="d" * 64)
    db = str(tmp_path / "provenance.db")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE provenance_log SET file_sha256_after = ? WHERE id = 1",
                 ("0" * 64,))
    conn.commit()
    conn.close()
    v = provenance.verify_chain(1)
    assert v["valid"] is False
    assert v["first_bad_id"] == 1


def test_tampering_prev_hash_breaks_verification(tmp_path, monkeypatch):
    _rec()
    second = _rec(path="b.py", before="c" * 64, after="d" * 64)
    db = str(tmp_path / "provenance.db")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE provenance_log SET prev_hash = ? WHERE id = ?",
                 ("f" * 64, second["id"]))
    conn.commit()
    conn.close()
    v = provenance.verify_chain(1)
    assert v["valid"] is False
    assert v["first_bad_id"] == second["id"]


def test_no_file_contents_stored():
    _rec()
    records = provenance.list_records(1)
    blob = json.dumps(records)
    assert "supersecret" not in blob
    assert records[0]["file_sha256_before"] == "a" * 64


def test_key_scoped_lists():
    _rec(key_id=1)
    _rec(key_id=1, path="b.py")
    _rec(key_id=2, path="other.py")
    assert len(provenance.list_records(1)) == 2
    assert len(provenance.list_records(2)) == 1
    assert provenance.verify_chain(2)["records_checked"] == 1


def test_endpoints_require_key(client):
    assert client.get("/provenance").status_code == 401
    assert client.get("/provenance/verify").status_code == 401
    assert client.get("/provenance",
                      headers={"X-API-Key": "sk-gate-nope"}).status_code == 401


def test_endpoints_key_scoped(client):
    key1, id1 = billing.create_key("one")
    key2, id2 = billing.create_key("two")
    _rec(key_id=id1)
    r = client.get("/provenance", headers={"X-API-Key": key1})
    assert r.status_code == 200
    assert len(r.json()["records"]) == 1
    r = client.get("/provenance", headers={"X-API-Key": key2})
    assert r.json()["records"] == []
    v = client.get("/provenance/verify", headers={"X-API-Key": key1})
    assert v.json()["valid"] is True
    assert v.json()["records_checked"] == 1


def test_no_record_on_failed_fix(client, monkeypatch):
    from gate import fixer
    key, key_id = billing.create_key("client")
    billing.credit(key_id, 100)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(fixer, "fix_code",
                        lambda p, c, f=None: 'API_KEY = "sk-live-1234567890abcdef"\n')
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py",
                                     "content": 'API_KEY = "sk-live-1234567890abcdef"\n'}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["fixed"] == []
    prov = client.get("/provenance", headers={"X-API-Key": key})
    assert prov.json()["records"] == []
