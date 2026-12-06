"""Tests for the Attestation Badge — ختم توثيق "Verified by the Gate"."""
import pytest
from fastapi.testclient import TestClient

from gate import attest, billing

CLEAN_FILE = {"path": "app.py",
              "content": "def greet(name):\n    return f\"hello {name}\"\n"}
BAD_FILE = {"path": "bad.py",
            "content": "import os\nos.system(user_input)\n"}


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("ATTEST_DB", str(tmp_path / "attest.db"))
    monkeypatch.setenv("ATTEST_SIGNING_KEY", "test-signing-key-123")
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _make_key(name="client"):
    key, _ = billing.create_key(name)
    return key


# ---- unit: sign / verify ----

def test_mint_verify_roundtrip():
    rec = attest.mint_attestation(1, "owner/repo", "abc123", "PASS",
                                  {"app.py": "deadbeef"},
                                  {"critical": 0, "high": 0})
    assert rec["token"]
    out = attest.verify_token(rec["token"])
    assert out["valid"] is True
    assert out["repository"] == "owner/repo"
    assert out["commit"] == "abc123"
    assert out["verdict"] == "PASS"
    assert out["files_sha256"] == {"app.py": "deadbeef"}


def test_tampered_token_invalid():
    rec = attest.mint_attestation(1, "owner/repo", "abc123", "PASS",
                                  {"app.py": "deadbeef"}, {})
    token = rec["token"]
    body, sig = token.split(".", 1)
    tampered = body[:-2] + ("AA" if body[-2:] != "AA" else "BB") + "." + sig
    assert attest.verify_token(tampered)["valid"] is False


def test_unknown_token_invalid():
    other = attest.sign_token({"repository": "owner/repo", "commit": "zzz",
                               "verdict": "PASS", "files_sha256": {},
                               "counts": {}, "issued_at": "2026-01-01",
                               "key_id": 1})
    out = attest.verify_token(other)
    assert out["valid"] is False
    assert "unknown" in out["reason"]


def test_missing_signing_key_fails_loudly(monkeypatch):
    monkeypatch.delenv("ATTEST_SIGNING_KEY")
    with pytest.raises(attest.AttestNotConfigured) as e:
        attest.mint_attestation(1, "owner/repo", "abc123", "PASS", {}, {})
    assert "ATTEST_SIGNING_KEY" in str(e.value)
    assert attest.verify_token("anything")["valid"] is False


def test_lookup_latest():
    attest.mint_attestation(1, "owner/repo", "c1", "PASS", {}, {})
    attest.mint_attestation(1, "owner/repo", "c1", "PASS",
                            {"app.py": "ff"}, {})
    rec = attest.lookup_attestation("owner/repo", "c1")
    assert rec is not None
    assert rec["files_sha256"] == {"app.py": "ff"}
    assert attest.lookup_attestation("owner/repo", "nope") is None


def test_badge_svg_colors():
    green = attest.badge_svg(True, "PASS")
    assert "#2da44e" in green
    assert "PASS" in green
    assert green.startswith("<svg")
    grey = attest.badge_svg(False, None)
    assert "#6e7781" in grey
    assert "not verified" in grey


# ---- endpoint: POST /attest/mint ----

def test_endpoint_mint_pass(client):
    key = _make_key()
    r = client.post("/attest/mint",
                    json={"repository": "owner/repo", "commit": "abc123",
                          "files": [CLEAN_FILE]},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "PASS"
    assert b["token"]
    assert "/attest/verify?token=" in b["verify_url"]
    assert "/attest/badge?token=" in b["badge_url"]
    assert b["badge_markdown"].startswith("[![Verified by the Gate]")
    assert "not a guarantee" in b["honest_note"]
    # الفحص يستهلك من المجاني أولاً — رصيد 0 يبقى 0
    row = billing.verify_key(key)
    assert row["free_scans_used"] == 1


def test_endpoint_mint_fail_scan_400(client):
    key = _make_key()
    r = client.post("/attest/mint",
                    json={"repository": "owner/repo", "commit": "abc123",
                          "files": [BAD_FILE]},
                    headers={"X-API-Key": key})
    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "scan_not_pass"
    assert r.json()["detail"]["verdict"] == "FAIL"


def test_endpoint_mint_requires_key(client):
    r = client.post("/attest/mint",
                    json={"repository": "owner/repo", "commit": "abc123",
                          "files": [CLEAN_FILE]})
    assert r.status_code == 401


def test_endpoint_mint_no_signing_key_503_before_charge(client, monkeypatch):
    monkeypatch.delenv("ATTEST_SIGNING_KEY")
    key = _make_key()
    r = client.post("/attest/mint",
                    json={"repository": "owner/repo", "commit": "abc123",
                          "files": [CLEAN_FILE]},
                    headers={"X-API-Key": key})
    assert r.status_code == 503
    assert "ATTEST_SIGNING_KEY" in r.json()["detail"]
    # بلا خصم قبل فشل الإعداد
    row = billing.verify_key(key)
    assert row["free_scans_used"] == 0


# ---- endpoint: verify / lookup / badge (public) ----

def test_endpoint_verify_and_badge_roundtrip(client):
    key = _make_key()
    mint = client.post("/attest/mint",
                       json={"repository": "owner/repo", "commit": "abc123",
                             "files": [CLEAN_FILE]},
                       headers={"X-API-Key": key}).json()
    token = mint["token"]
    v = client.get("/attest/verify", params={"token": token})
    assert v.status_code == 200
    assert v.json()["valid"] is True
    assert v.json()["commit"] == "abc123"
    bad = client.get("/attest/verify", params={"token": "garbage"})
    assert bad.json()["valid"] is False
    badge = client.get("/attest/badge", params={"token": token})
    assert badge.status_code == 200
    assert "image/svg+xml" in badge.headers["content-type"]
    assert "#2da44e" in badge.text
    assert "PASS" in badge.text
    grey = client.get("/attest/badge", params={"token": "garbage"})
    assert "#6e7781" in grey.text
    assert "not verified" in grey.text


def test_endpoint_lookup(client):
    key = _make_key()
    client.post("/attest/mint",
                json={"repository": "owner/repo", "commit": "abc123",
                      "files": [CLEAN_FILE]},
                headers={"X-API-Key": key})
    ok = client.get("/attest/lookup",
                    params={"repository": "owner/repo", "commit": "abc123"})
    assert ok.status_code == 200
    assert ok.json()["verdict"] == "PASS"
    missing = client.get("/attest/lookup",
                         params={"repository": "owner/repo",
                                 "commit": "nope"})
    assert missing.status_code == 404
