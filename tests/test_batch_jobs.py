"""Tests for uncapped batch jobs: background execution, live progress,
key-scoped tracking, and the combined-PDF data completeness.
"""
import time

import pytest
from fastapi.testclient import TestClient

from gate import billing, fixer, merges

CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n\n\ndef greet(name):\n    return f'hello {name}'\n"
SECRET = 'API_KEY = "sk-live-1234567890abcdef"\n'


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("JOBS_DB", str(tmp_path / "jobs.db"))
    monkeypatch.setenv("MERGES_DB", str(tmp_path / "merges.db"))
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


def _poll_job(client, job_id, key, timeout=15.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        g = client.get(f"/scan/batch/jobs/{job_id}",
                       headers={"X-API-Key": key})
        assert g.status_code == 200, g.text
        last = g.json()
        if last["status"] in ("done", "failed", "interrupted"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} did not finish in {timeout}s: {last}")


# ---- uncapped scan jobs ----

def test_scan_150_files_background_job(client):
    key, key_id = _make_key()
    billing.credit(key_id, 1000)  # 150 files: 20 free + 130 x 5c
    files = [{"path": f"f{i}.py", "content": CLEAN} for i in range(150)]
    r = client.post("/scan/batch", json={"files": files},
                    headers={"X-API-Key": key})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    job = _poll_job(client, job_id, key)
    assert job["status"] == "done"
    assert job["kind"] == "scan"
    assert job["job_id"] == job_id
    assert job["total_files"] == 150
    assert job["scanned_files"] == 150
    assert job["clean_count"] == 150
    assert job["quarantined_count"] == 0
    res = job["result"]
    assert res["total"] == 150
    assert len(res["survivors"]) == 150
    assert res["quarantine"] == []
    # automatic tracking: the job stays retrievable and listed
    lst = client.get("/scan/batch/jobs", headers={"X-API-Key": key})
    assert lst.status_code == 200
    assert any(j["job_id"] == job_id for j in lst.json()["jobs"])


def test_scan_small_batch_still_sync_with_job_id(client):
    key, _ = _make_key()
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN},
        {"path": "b.py", "content": SECRET}]},
        headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["total"] == 2
    assert b["clean_count"] == 1
    assert b["quarantined_count"] == 1
    assert b["job_id"].startswith("job_")
    # the same result is retrievable through the job endpoint
    job = client.get(f"/scan/batch/jobs/{b['job_id']}",
                     headers={"X-API-Key": key}).json()
    assert job["status"] == "done"
    assert job["result"]["total"] == 2
    assert job["result"]["quarantined_count"] == 1


def test_scan_job_oversized_file_skipped_transparently(client):
    key, key_id = _make_key()
    billing.credit(key_id, 1000)  # 149 to scan: 20 free + 129 x 5c
    big = "x = 1\n" * 40000  # > 200000 chars
    files = [{"path": f"f{i}.py", "content": CLEAN} for i in range(149)]
    files.append({"path": "big.py", "content": big})
    r = client.post("/scan/batch", json={"files": files},
                    headers={"X-API-Key": key})
    assert r.status_code == 202
    job = _poll_job(client, r.json()["job_id"], key)
    assert job["status"] == "done"
    assert job["scanned_files"] == 149
    assert job["skipped_count"] == 1
    res = job["result"]
    assert len(res["skipped"]) == 1
    assert res["skipped"][0]["path"] == "big.py"
    assert "big.py" in res["report_markdown"]


def test_scan_job_insufficient_balance_402_creates_no_job(client):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    files = [{"path": f"f{i}.py", "content": CLEAN} for i in range(150)]
    r = client.post("/scan/batch", json={"files": files},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    assert r.json()["detail"]["error"] == "insufficient_balance"
    lst = client.get("/scan/batch/jobs", headers={"X-API-Key": key})
    assert lst.json()["jobs"] == []
    assert billing.verify_key(key)["balance_cents"] == 0


def test_job_endpoints_require_key_and_scope(client):
    key, _ = _make_key()
    other_key, _ = _make_key("other")
    r = client.post("/scan/batch", json={"files": [
        {"path": "a.py", "content": CLEAN}]}, headers={"X-API-Key": key})
    job_id = r.json()["job_id"]
    # no key -> 401
    assert client.get(f"/scan/batch/jobs/{job_id}").status_code == 401
    assert client.get("/scan/batch/jobs").status_code == 401
    # another key's job looks non-existent -> 404
    assert client.get(f"/scan/batch/jobs/{job_id}",
                      headers={"X-API-Key": other_key}).status_code == 404
    assert client.get("/scan/batch/jobs/nope",
                      headers={"X-API-Key": key}).status_code == 404
    # the owner can list it
    lst = client.get("/scan/batch/jobs", headers={"X-API-Key": key})
    assert len(lst.json()["jobs"]) == 1


def test_combined_pdf_data_complete_all_files_listed(client):
    """ما يبنيه زر PDF الموحد: نتيجة المهمة فيها كل الملفات — السليمة
    والمعزولة والمتخطاة — فلا يغيب ملف عن التقرير."""
    key, key_id = _make_key()
    billing.credit(key_id, 1000)  # 150 to scan: 20 free + 130 x 5c
    big = "x = 1\n" * 40000
    files = ([{"path": f"ok{i}.py", "content": CLEAN} for i in range(100)]
             + [{"path": "bad.py", "content": SECRET}]
             + [{"path": f"ok{i}.py", "content": CLEAN} for i in range(100, 149)]
             + [{"path": "big.py", "content": big}])
    assert len(files) == 151
    r = client.post("/scan/batch", json={"files": files},
                    headers={"X-API-Key": key})
    assert r.status_code == 202
    job = _poll_job(client, r.json()["job_id"], key)
    res = job["result"]
    assert len(res["survivors"]) == 149
    assert len(res["quarantine"]) == 1
    assert res["quarantine"][0]["path"] == "bad.py"
    assert res["quarantine"][0]["findings"]
    assert len(res["skipped"]) == 1
    assert res["skipped"][0]["path"] == "big.py"
    # every submitted file appears exactly once across the three lists
    listed = ([s["path"] for s in res["survivors"]]
              + [q["path"] for q in res["quarantine"]]
              + [s["path"] for s in res["skipped"]])
    assert sorted(listed) == sorted(f["path"] for f in files)
    # fix follow-up present for the PDF's follow-up section
    assert res["fix_offer"]["quarantined_count"] == 1
    assert res["fix_offer"]["total_price_cents"] == 25
    # quarantine is visible in the markdown report too
    assert "bad.py" in res["report_markdown"]
    assert "big.py" in res["report_markdown"]


# ---- uncapped fix jobs ----

def test_fix_150_files_background_job(client, monkeypatch):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    billing.credit(key_id, 150 * 25)  # $37.50 for 150 cycles
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(fixer, "fix_code", lambda p, c, f=None: CLEAN)
    files = [{"path": f"bad{i}.py", "content": SECRET} for i in range(150)]
    r = client.post("/scan/batch/fix",
                    json={"files": files, "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 202, r.text
    job = _poll_job(client, r.json()["job_id"], key, timeout=30.0)
    assert job["status"] == "done"
    assert job["kind"] == "fix"
    res = job["result"]
    assert len(res["fixed"]) == 150
    assert res["still_quarantined"] == []
    assert res["charged_cents"] == 150 * 25
    assert res["files_charged"] == 150
    assert "تم إكمال دورة الأمان لـ 150 من أصل 150" in res["summary_ar"]


def test_fix_job_insufficient_balance_402(client, monkeypatch):
    key, key_id = _make_key()
    _exhaust_free(key_id)
    billing.credit(key_id, 5)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    files = [{"path": f"bad{i}.py", "content": SECRET} for i in range(150)]
    r = client.post("/scan/batch/fix",
                    json={"files": files, "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 402
    lst = client.get("/scan/batch/jobs", headers={"X-API-Key": key})
    assert lst.json()["jobs"] == []


# ---- merges: the cap follows the catalog ----

def test_merge_cap_is_catalog_size_not_hardcoded(client):
    assert merges.MAX_TOOLS_PER_MERGE == len(merges.PRICE_BY_ID)
    key, _ = _make_key()
    all_tools = sorted(merges.PRICE_BY_ID)
    r = client.post("/api/v1/merges",
                    json={"name": "everything", "tool_ids": all_tools},
                    headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["tool_ids"] == all_tools
