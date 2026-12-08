"""Tests for the capped try-it box: POST /scan/try and the landing page.

POST /scan/try is the only keyless scan path besides the GitHub webhook:
exactly one file, max 10KB, no billing, no telemetry — plus an in-memory
per-IP daily cap of 20 as an abuse backstop. The 5-try browser limit is
enforced client-side (localStorage `gate-try-left`); the landing page
carries the try box + counter and still shows no API URL.
POST /scan (and /scan/batch, /scan/mcp) still require X-API-Key (401).
"""
import pytest
from fastapi.testclient import TestClient

from gate import api as api_module
from gate import billing

WALLET = "0x1111111111111111111111111111111111111111"
CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n"
SECRET = 'API_KEY = "sk-live-1234567890abcdef"\n'


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    api_module._try_ip_day["day"] = ""
    api_module._try_ip_day["ips"] = {}
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _try(client, content, ip="203.0.113.1"):
    return client.post("/scan/try", json={"files": [
        {"path": "app.py", "content": content}]},
        headers={"X-Forwarded-For": ip})


# ---- POST /scan/try: success paths ----

def test_try_clean_pass(client):
    r = _try(client, CLEAN)
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "PASS"
    assert b["counts"]["critical"] == 0
    assert b["secrets"] == 0
    assert b["reasons"] == []
    assert b["findings"] == []
    assert b["files_scanned"] == 1
    assert "billing" not in b


def test_try_secret_fail(client):
    r = _try(client, SECRET)
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "FAIL"
    assert b["secrets"] == 1
    assert b["findings"]
    assert b["findings"][0]["rule_id"] == "SECRET_GENERIC_API_KEY"
    assert b["files_scanned"] == 1


# ---- POST /scan/try: validation ----

def test_try_zero_files(client):
    r = client.post("/scan/try", json={"files": []},
                    headers={"X-Forwarded-For": "203.0.113.2"})
    assert r.status_code == 400


def test_try_two_files(client):
    r = client.post("/scan/try", json={"files": [
        {"path": "a.py", "content": CLEAN},
        {"path": "b.py", "content": CLEAN}]},
        headers={"X-Forwarded-For": "203.0.113.3"})
    assert r.status_code == 400


def test_try_oversized_content(client):
    r = _try(client, "x" * 10001, ip="203.0.113.4")
    assert r.status_code == 400


def test_try_exactly_10kb_ok(client):
    r = _try(client, "x" * 10000, ip="203.0.113.5")
    assert r.status_code == 200
    assert r.json()["files_scanned"] == 1


# ---- POST /scan/try: per-IP daily cap (backstop) ----

def test_try_ip_daily_cap_21st_is_429(client):
    ip = "203.0.113.9"
    for _ in range(20):
        r = _try(client, CLEAN, ip=ip)
        assert r.status_code == 200
    r = _try(client, CLEAN, ip=ip)
    assert r.status_code == 429


def test_try_ip_cap_is_per_ip(client):
    for _ in range(20):
        r = _try(client, CLEAN, ip="203.0.113.10")
        assert r.status_code == 200
    # a different IP is unaffected
    r = _try(client, CLEAN, ip="203.0.113.11")
    assert r.status_code == 200


def test_try_failed_validation_does_not_consume_cap(client):
    ip = "203.0.113.12"
    for _ in range(5):
        r = client.post("/scan/try", json={"files": []},
                        headers={"X-Forwarded-For": ip})
        assert r.status_code == 400
    r = _try(client, CLEAN, ip=ip)
    assert r.status_code == 200


# ---- landing page: try box present, no API URL ----

def test_landing_try_box_present(client):
    r = client.get("/")
    assert r.status_code == 200
    t = r.text
    assert 'id="code"' in t
    assert 'id="scanBtn"' in t
    assert 'id="out"' in t
    assert 'id="verdict"' in t
    assert 'id="tryLeft"' in t
    assert 'id="tryDone"' in t
    assert "gate-try-left" in t
    assert "scanTry()" in t
    assert "/scan/try" in t
    # storage-safe: no unguarded localStorage read may abort the script and
    # silently kill the scan button (scanTry never defined) when the browser
    # blocks site data — the try box must degrade to in-memory storage
    assert "function lsGet" in t
    assert "lsGet('gate-lang')" in t
    assert "localStorage.getItem('gate-lang')" not in t
    assert "localStorage.getItem(TRY_KEY)" not in t
    assert "فحوصات مجانية متبقية" in t
    assert "Free trial scans left" in t
    assert "جرّب الفحص" in t
    assert "Try a scan" in t
    # still no API URL anywhere on the page
    assert "apiBase" not in t
    assert "onrender.com" not in t
    assert "__ORIGIN__" not in t
    assert "استخدام الـ API" not in t
    # buy section still present
    assert "buyForm" in t
    assert WALLET in t


# ---- no regression: keyed API still gated ----

def test_scan_without_key_still_401(client):
    r = client.post("/scan", json={"files": [
        {"path": "app.py", "content": CLEAN}]})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid API key"


def test_try_does_not_consume_key_free_scans(client):
    key, _ = billing.create_key("client")
    r = _try(client, CLEAN, ip="203.0.113.20")
    assert r.status_code == 200
    row = billing.verify_key(key)
    assert row["free_scans_used"] == 0

def test_landing_script_parses(client, tmp_path):
    """Regression: a JS syntax error anywhere in the landing script kills
    every button on the page (scanTry is never defined) with zero feedback.
    The script lives inside a Python string, so a backslash-n literal
    becomes a real newline and breaks parsing — node --check catches it."""
    import re
    import shutil
    import subprocess

    if shutil.which("node") is None:
        pytest.skip("node not available")
    r = client.get("/")
    assert r.status_code == 200
    blocks = re.findall(r"<script>(.*?)</script>", r.text, re.S)
    main = next((b for b in blocks if "async function scanTry" in b), None)
    assert main is not None
    p = tmp_path / "landing.js"
    p.write_text(main, encoding="utf-8")
    res = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
