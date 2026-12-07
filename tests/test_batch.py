"""Tests for batch scanning, quarantine list and paid auto-fix."""
import os

import pytest
from fastapi.testclient import TestClient

from gate import billing, fixer

CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n\n\ndef greet(name):\n    return f'hello {name}'\n"
SECRET = 'API_KEY = "sk-live-1234567890abcdef"\n'
WARNY = "eval(user_input)\n"
BAD2 = 'DB_PASSWORD = "supersecret123"\n'


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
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
    key, key_id = billing.create_key(name)
    return key, key_id


def _exhaust_free(key_id):
    for _ in range(billing.FREE_SCANS_PER_KEY):
        try:
            billing.charge(key_id, endpoint="scan")
        except billing.InsufficientBalance:
            break


# ---- POST /scan/batch ----

def test_batch_mixed_counts_and_summary(client):
    key, _ = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "app.py", "content": CLEAN},
        {"path": "bad.py", "content": SECRET},
        {"path": "config.py", "content": BAD2},
    ]}, headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["total"] == 3
    assert b["clean_count"] == 1
    assert b["quarantined_count"] == 2
    assert b["skipped"] == []
    assert b["survivors"] == [{"path": "app.py", "verdict": "PASS"}]
    paths = {q["path"] for q in b["quarantine"]}
    assert paths == {"bad.py", "config.py"}
    for q in b["quarantine"]:
        assert q["verdict"] == "FAIL"
        assert q["findings"]
        assert q["fix_price_cents"] == 25
    assert b["summary_ar"] == ("تم فحص 3 ملف، 1 سليم، 2 تم عزلهم "
                               "(ولم يتم دمجهم لحمايتك)")
    assert "2 quarantined" in b["summary_en"]
    assert b["fix_offer"]["price_per_file_cents"] == 25
    assert b["fix_offer"]["quarantined_count"] == 2
    assert b["fix_offer"]["total_price_cents"] == 50
    md = b["report_markdown"]
    assert "لم تُدمج ولم تُخفَ" in md
    assert "bad.py" in md and "SECRET_GENERIC_API_KEY" in md
    assert "config.py" in md and "SECRET_PASSWORD" in md


def test_batch_warn_lands_in_quarantine(client):
    key, _ = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "w.py", "content": WARNY}]}, headers={"X-API-Key": key})
    b = r.json()
    assert b["clean_count"] == 0
    assert b["quarantined_count"] == 1
    assert b["quarantine"][0]["verdict"] == "WARN"
    assert b["quarantine"][0]["findings"][0]["rule_id"] == "CODE_INJECTION_EVAL"


def test_batch_oversized_skipped_transparently(client):
    big = "x = 1\n" * 40000  # > 200000 chars
    assert len(big) > 200000
    key, _ = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "big.py", "content": big},
        {"path": "ok.py", "content": CLEAN}]}, headers={"X-API-Key": key})
    b = r.json()
    assert b["total"] == 2
    assert b["clean_count"] == 1
    assert b["quarantined_count"] == 0
    assert len(b["skipped"]) == 1
    assert b["skipped"][0]["path"] == "big.py"
    assert "too large" in b["skipped"][0]["reason"]
    assert "تخطي 1 ملف" in b["summary_ar"]
    assert "big.py" in b["report_markdown"]


def test_batch_over_100_files_now_a_job(client):
    """بلا حد 100: 150 ملفاً تعمل كمهمة خلفية (202 + job_id)."""
    key, key_id = _make_key()
    billing.credit(key_id, 1000)  # 150 files: 20 free + 130 x 5c
    files = [{"path": f"f{i}.py", "content": "x = 1"} for i in range(150)]
    r = client.post("/scan/batch", json={"files": files},
                    headers={"X-API-Key": key})
    assert r.status_code == 202, r.text
    b = r.json()
    assert b["job_id"].startswith("job_")
    assert b["status"] == "queued"
    assert b["total_files"] == 150
    assert b["status_url"] == f"/scan/batch/jobs/{b['job_id']}"
    # المهمة تكتمل في الخلفية — نستطلع حتى done
    import time
    job = None
    for _ in range(50):
        g = client.get(f"/scan/batch/jobs/{b['job_id']}",
                       headers={"X-API-Key": key})
        assert g.status_code == 200
        job = g.json()
        if job["status"] == "done":
            break
        time.sleep(0.1)
    assert job["status"] == "done"
    assert job["result"]["total"] == 150
    assert job["result"]["clean_count"] == 150
    assert job["result"]["quarantined_count"] == 0


def test_batch_with_key_uses_free_then_charges(client):
    key, key_id = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN},
        {"path": "b.py", "content": CLEAN}]}, headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 0
    assert r.json()["billing"]["free_scans_left"] == billing.FREE_SCANS_PER_KEY - 2

    _exhaust_free(key_id)  # remaining 18 free
    billing.credit(key_id, 100)  # $1
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN},
        {"path": "b.py", "content": SECRET},
        {"path": "c.py", "content": CLEAN}]}, headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["billing"]["charged_cents"] == 15  # 3 files x 5c
    assert r.json()["billing"]["balance_cents"] == 85


def test_batch_insufficient_balance_402_scans_nothing(client):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN},
        {"path": "b.py", "content": CLEAN}]}, headers={"X-API-Key": key})
    assert r.status_code == 402
    detail = r.json()["detail"]
    assert detail["error"] == "insufficient_balance"
    assert detail["required_cents"] == 10
    assert detail["available_cents"] == 0
    # nothing was deducted
    assert billing.verify_key(key)["balance_cents"] == 0
    assert billing.verify_key(key)["free_scans_used"] == billing.FREE_SCANS_PER_KEY


def test_batch_invalid_key_401(client):
    r = client.post("/scan/batch", json={"files": []},
                    headers={"X-API-Key": "sk-gate-nope"})
    assert r.status_code == 401


def test_batch_requires_key(client):
    """لا تجربة مجانية: /scan/batch بدون مفتاح يرجع 401."""
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


# ---- POST /scan/batch/fix ----

def _key_with_balance(cents=100):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    billing.credit(key_id, cents)
    return key, key_id


def test_fix_requires_key(client):
    r = client.post("/scan/batch/fix", json={"files": [], "confirm": True})
    assert r.status_code == 401


def test_fix_awaiting_confirmation_charges_nothing(client, monkeypatch):
    key, _ = _key_with_balance(100)
    calls = []
    monkeypatch.setattr(fixer, "fix_code",
                        lambda p, c, f=None: calls.append(p) or CLEAN)
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": False},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["status"] == "awaiting_confirmation"
    assert b["price_per_file_cents"] == 25
    assert b["file_count"] == 1
    assert b["total_price_cents"] == 25
    assert b["end_to_end_per_file_cents"] == 30  # 5 scan + 25 cycle
    assert "25 سنت" in b["explanation_ar"]
    assert "30 سنتاً" in b["explanation_ar"]
    assert calls == []  # fixer never called
    assert billing.verify_key(key)["balance_cents"] == 100


def test_fix_confirmed_clean_fix_charges_25c_cycle(client, monkeypatch):
    key, _ = _key_with_balance(100)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(fixer, "fix_code",
                        lambda p, c, f=None: CLEAN)
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert [x["path"] for x in b["fixed"]] == ["bad.py"]
    assert b["fixed"][0]["content"] == CLEAN
    assert b["still_quarantined"] == []
    assert b["charged_cents"] == 25
    assert b["files_charged"] == 1
    assert b["new_balance_cents"] == 75
    assert "تم إكمال دورة الأمان لـ 1 من أصل 1" in b["summary_ar"]
    # double verification is reported and verifiable
    assert b["fixed"][0]["detected_by"] == ["builtin-engine"]
    assert "builtin-engine" in b["fixed"][0]["verified_by"]
    assert "ast-verifier" in b["fixed"][0]["verified_by"]
    assert b["fixed"][0]["cycle_price_cents"] == 25
    # provenance record written for the completed cycle
    assert b["fixed"][0]["provenance_record_id"] is not None
    assert b["fixed"][0]["provenance_record_hash"]
    prov = client.get("/provenance", headers={"X-API-Key": key})
    assert prov.status_code == 200
    assert len(prov.json()["records"]) == 1
    assert prov.json()["records"][0]["file_sha256_after"] is not None
    assert prov.json()["records"][0]["cycle_price_cents"] == 25
    v = client.get("/provenance/verify", headers={"X-API-Key": key})
    assert v.json() == {"valid": True, "records_checked": 1,
                        "first_bad_id": None}


def test_fix_still_bad_stays_quarantined_no_charge(client, monkeypatch):
    key, _ = _key_with_balance(100)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    def fake_fix(path, content, findings=None):
        return SECRET  # fixer returned code that is still bad

    monkeypatch.setattr(fixer, "fix_code", fake_fix)
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["fixed"] == []
    assert len(b["still_quarantined"]) == 1
    assert b["still_quarantined"][0]["path"] == "bad.py"
    assert b["still_quarantined"][0]["verdict"] == "FAIL"
    assert b["charged_cents"] == 0
    assert b["files_charged"] == 0
    assert b["new_balance_cents"] == 100


def test_fix_fixer_returns_none_no_charge(client, monkeypatch):
    key, _ = _key_with_balance(100)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(fixer, "fix_code", lambda p, c, f=None: None)
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    b = r.json()
    assert b["fixed"] == []
    assert len(b["still_quarantined"]) == 1
    assert "no charge" in b["still_quarantined"][0]["note"]
    assert b["charged_cents"] == 0


def test_fix_insufficient_balance_402_fixes_nothing(client, monkeypatch):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    billing.credit(key_id, 5)  # only 5c, need 50c for 2 cycles
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    calls = []
    monkeypatch.setattr(fixer, "fix_code",
                        lambda p, c, f=None: calls.append(p) or CLEAN)
    r = client.post("/scan/batch/fix",
                    json={"files": [
                        {"path": "a.py", "content": SECRET},
                        {"path": "b.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    detail = r.json()["detail"]
    assert detail["required_cents"] == 50
    assert detail["available_cents"] == 5
    assert calls == []
    assert billing.verify_key(key)["balance_cents"] == 5


def test_fix_unconfigured_503(client):
    key, _ = _key_with_balance(100)
    # GEMINI_API_KEY removed by fixture
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 503
    assert "GEMINI_API_KEY" in r.json()["detail"]
    assert billing.verify_key(key)["balance_cents"] == 100


# ---- fixer unit tests (mocked httpx) ----

class _FakeResp:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


def _gemini_ok(text):
    return _FakeResp(200, {"candidates": [
        {"content": {"parts": [{"text": text}]}}]})


def test_fixer_strips_fences(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(fixer.httpx, "post",
                        lambda *a, **k: _gemini_ok("```python\nx = 1\n```"))
    assert fixer.fix_code("a.py", SECRET, []) == "x = 1"


def test_fixer_unchanged_returns_none(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(fixer.httpx, "post",
                        lambda *a, **k: _gemini_ok(SECRET))
    assert fixer.fix_code("a.py", SECRET, []) is None


def test_fixer_empty_returns_none(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(fixer.httpx, "post",
                        lambda *a, **k: _gemini_ok("   "))
    assert fixer.fix_code("a.py", SECRET, []) is None


def test_fixer_quota_429(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(fixer.httpx, "post",
                        lambda *a, **k: _FakeResp(429))
    with pytest.raises(fixer.FixerQuotaExhausted):
        fixer.fix_code("a.py", SECRET, [])


def test_fixer_no_key_raises(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(fixer.FixerUnavailable):
        fixer.fix_code("a.py", SECRET, [])


def test_fixer_does_not_send_key_in_url(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "secret-key-123")
    seen = {}

    def fake_post(url, headers=None, **kwargs):
        seen["url"] = url
        seen["headers"] = headers
        return _gemini_ok("x = 1")

    monkeypatch.setattr(fixer.httpx, "post", fake_post)
    fixer.fix_code("a.py", SECRET, [])
    assert "secret-key-123" not in seen["url"]
    assert seen["headers"]["x-goog-api-key"] == "secret-key-123"
