"""Tests for the Command Center (gate/telemetry.py + gate/dashboard.py)."""
import os
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gate import billing, dashboard, telemetry

KEY_A = 101
KEY_B = 202


@pytest.fixture(autouse=True)
def _tmp_dbs(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TELEMETRY_DB", str(tmp_path / "telemetry.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                "ALL_PROXY", "all_proxy", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(var, raising=False)
    yield


def _days_ago(n):
    return (datetime.now(timezone.utc) - timedelta(days=n)).isoformat()


def _quar(path, rules=("SECRET_GENERIC_API_KEY",), verdict="FAIL"):
    return {"path": path, "verdict": verdict,
            "findings": [{"rule_id": r} for r in rules]}


# ---- Gate Score math ----

def test_score_starts_at_100_with_no_data():
    assert dashboard.gate_score(KEY_A) == 100


def test_score_drops_two_per_quarantined_file():
    telemetry.record_batch_scan(KEY_A, 5, 3, [_quar("bad.py"), _quar("cfg.py")])
    assert dashboard.gate_score(KEY_A) == 96  # 100 - 2*2


def test_score_rises_one_per_completed_cycle():
    telemetry.record_batch_scan(KEY_A, 5, 3, [_quar("bad.py"), _quar("cfg.py")])
    telemetry.record_cycle_completed(KEY_A, "bad.py")
    assert dashboard.gate_score(KEY_A) == 97  # 96 + 1


def test_score_clamps_at_zero_and_hundred():
    items = [_quar(f"bad{i}.py") for i in range(60)]
    telemetry.record_batch_scan(KEY_A, 60, 0, items)
    assert dashboard.gate_score(KEY_A) == 0  # 100 - 120 -> 0
    for i in range(60):
        telemetry.record_cycle_completed(KEY_A, f"bad{i}.py")
    # 100 - 120 + 60 = 40 (each cycle adds back only 1 point)
    assert dashboard.gate_score(KEY_A) == 40
    for i in range(60):
        telemetry.record_cycle_completed(KEY_A, f"bad{i}.py")
    assert dashboard.gate_score(KEY_A) == 100  # capped, never above 100


def test_score_window_excludes_old_events():
    telemetry.record_batch_scan(KEY_A, 2, 0, [_quar("old.py")],
                                created_at=_days_ago(40))
    assert dashboard.gate_score(KEY_A, days=30) == 100  # too old to count
    assert dashboard.gate_score(KEY_A, days=60) == 98


# ---- stats aggregation ----

def _seed_mixed_history():
    # today: 10 scanned, 8 clean, 2 quarantined
    telemetry.record_batch_scan(
        KEY_A, 10, 8, [_quar("a.py"), _quar("b.py")], created_at=_days_ago(0))
    # 3 days ago: 5 scanned, 5 clean, 0 quarantined
    telemetry.record_batch_scan(KEY_A, 5, 5, [], created_at=_days_ago(3))
    # 10 days ago: 4 scanned, 3 clean, 1 quarantined + 1 cycle completed
    telemetry.record_batch_scan(
        KEY_A, 4, 3, [_quar("c.py")], created_at=_days_ago(10))
    telemetry.record_cycle_completed(KEY_A, "c.py", created_at=_days_ago(10))


def test_stats_totals_and_fix_rate():
    _seed_mixed_history()
    s = dashboard.get_stats(KEY_A, days=30)
    assert s["files_scanned"] == 19
    assert s["clean_count"] == 16
    assert s["quarantined_count"] == 3
    assert s["cycles_completed"] == 1
    assert s["fix_success_rate"] == 0.33  # rounded to 2 decimals
    assert s["gate_score"] == 100 - 2 * 3 + 1  # 95
    assert s["open_quarantine_count"] == 2  # a.py, b.py still open
    assert {it["file_path"] for it in s["open_quarantine"]} == {"a.py", "b.py"}


def test_stats_deltas_last_7d_vs_prev_7d():
    _seed_mixed_history()
    s = dashboard.get_stats(KEY_A, days=30)
    d = s["deltas"]
    assert d["files_scanned"] == {"last_7d": 15, "prev_7d": 4, "delta": 11}
    assert d["quarantined_count"] == {"last_7d": 2, "prev_7d": 1, "delta": 1}
    assert d["cycles_completed"] == {"last_7d": 0, "prev_7d": 1, "delta": -1}


def test_stats_fix_rate_zero_when_nothing_quarantined():
    telemetry.record_batch_scan(KEY_A, 3, 3, [])
    s = dashboard.get_stats(KEY_A, days=30)
    assert s["fix_success_rate"] == 0
    assert s["gate_score"] == 100


def test_stats_key_scoping():
    _seed_mixed_history()
    telemetry.record_batch_scan(
        KEY_B, 100, 0, [_quar("evil.py") for _ in range(50)])
    s_a = dashboard.get_stats(KEY_A, days=30)
    assert s_a["files_scanned"] == 19
    assert s_a["quarantined_count"] == 3
    s_b = dashboard.get_stats(KEY_B, days=30)
    assert s_b["files_scanned"] == 100
    assert s_b["quarantined_count"] == 50
    assert s_b["gate_score"] == 0


def test_daily_series_fills_empty_days():
    telemetry.record_batch_scan(KEY_A, 4, 3, [_quar("a.py")],
                                created_at=_days_ago(0))
    series = dashboard.daily_series(KEY_A, days=14)
    assert len(series) == 14
    assert series[-1]["date"] == datetime.now(timezone.utc).date().isoformat()
    assert series[-1] == {**series[-1], "scanned": 4, "quarantined": 1,
                          "fixed": 0}
    assert all(s["scanned"] == 0 for s in series[:-1])


# ---- quarantine lifecycle ----

def test_quarantine_open_then_fixed():
    telemetry.record_batch_scan(KEY_A, 2, 1, [_quar("bad.py")])
    open_items = telemetry.open_quarantine(KEY_A)
    assert len(open_items) == 1
    assert open_items[0]["file_path"] == "bad.py"
    assert open_items[0]["status"] == "open"
    assert open_items[0]["rules"] == ["SECRET_GENERIC_API_KEY"]
    assert open_items[0]["fixed_at"] is None

    assert telemetry.record_cycle_completed(KEY_A, "bad.py") is True
    assert telemetry.open_quarantine(KEY_A) == []
    fixed = telemetry.fixed_items_since(KEY_A, _days_ago(1))
    assert len(fixed) == 1 and fixed[0]["file_path"] == "bad.py"


def test_cycle_without_open_item_still_records_event():
    assert telemetry.record_cycle_completed(KEY_A, "ghost.py") is True
    s = dashboard.get_stats(KEY_A, days=30)
    assert s["cycles_completed"] == 1
    assert s["open_quarantine_count"] == 0


def test_record_functions_return_false_on_broken_db(monkeypatch):
    monkeypatch.setenv("TELEMETRY_DB", "/nonexistent-dir-xyz/telemetry.db")
    assert telemetry.record_batch_scan(KEY_A, 1, 1, []) is False
    assert telemetry.record_cycle_completed(KEY_A, "x.py") is False


# ---- HTML + report ----

def test_html_renders_with_zero_data():
    html = dashboard.render_dashboard(KEY_A)
    assert "100" in html  # score with no data
    assert "Gate Score" in html
    assert "لا توجد عناصر معزولة مفتوحة" in html
    assert "لا توجد سجلات إثبات بعد" in html
    assert "<svg" in html  # chart present even with zeros


def test_html_renders_with_data():
    _seed_mixed_history()
    html = dashboard.render_dashboard(KEY_A)
    assert "95" in html  # score
    assert "a.py" in html and "b.py" in html  # open quarantine queue
    assert "SECRET_GENERIC_API_KEY" in html
    assert "سلسلة الأدلة" in html


def test_executive_report_contents():
    _seed_mixed_history()
    md = dashboard.executive_report(KEY_A, days=7)
    assert "Gate Score" in md
    assert "فُحص **15** ملفاً" in md  # 7-day window only (10 today + 5 three days ago)
    assert "a.py" in md and "b.py" in md  # still needs attention
    assert "التوصية" in md
    assert "2 ملفاً معزولاً" in md or "2 ملف" in md


def test_executive_report_score_comparison():
    telemetry.record_batch_scan(KEY_A, 2, 0, [_quar("old.py")],
                                created_at=_days_ago(10))
    md = dashboard.executive_report(KEY_A, days=7)
    assert "قبل 7 أيام" in md


# ---- router endpoints ----

def _router_client():
    app = FastAPI()
    app.include_router(dashboard.router)
    return TestClient(app)


def test_router_dashboard_login_page():
    c = _router_client()
    # no key -> 200 friendly login page, not a JSON 401 / black screen
    r = c.get("/dashboard")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "<form" in r.text
    assert "مفتاح API" in r.text
    assert "ADMIN_TOKEN" in r.text
    assert "أو الصق رمز الإدارة" in r.text
    assert "المفتاح غير صالح" not in r.text
    # invalid key -> 200 login page WITH the invalid-key note
    r = c.get("/dashboard?key=sk-gate-nope")
    assert r.status_code == 200
    assert "المفتاح غير صالح — تأكد منه وحاول مجدداً" in r.text
    assert "<form" in r.text
    # valid key -> the real dashboard
    key, key_id = billing.create_key("client")
    r = c.get(f"/dashboard?key={key}")
    assert r.status_code == 200
    assert "Gate Score" in r.text


def test_router_dashboard_admin_page(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "test-admin-123")
    c = _router_client()
    key, _ = billing.create_key("client-one")
    r = c.get("/dashboard?key=test-admin-123")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "إدارة مفاتيح" in r.text
    assert "client-one" in r.text
    assert "المفاتيح القديمة لا يمكن عرض قيمتها" in r.text
    assert "إنشاء مفتاح جديد" in r.text
    # existing key value is never shown on the admin page
    assert key not in r.text
    # admin page is not the dashboard
    assert "Gate Score" not in r.text


def test_router_create_key_with_admin_token(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "test-admin-123")
    c = _router_client()
    r = c.post("/dashboard/keys",
               data={"admin_token": "test-admin-123", "name": "new-client"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    # the full new key is shown once in the visible code block...
    assert r.text.count("<code>sk-gate-") == 1
    # ...and the direct dashboard link carries it
    assert "/dashboard?key=sk-gate-" in r.text
    assert "لن يظهر مجدداً" in r.text
    # the created key actually opens the dashboard
    m = re.search(r"<code>(sk-gate-[^<]+)</code>", r.text)
    assert m is not None
    new_key = m.group(1)
    r2 = c.get(f"/dashboard?key={new_key}")
    assert r2.status_code == 200
    assert "Gate Score" in r2.text


def test_router_create_key_wrong_admin_token(monkeypatch):
    monkeypatch.setenv("ADMIN_TOKEN", "test-admin-123")
    c = _router_client()
    r = c.post("/dashboard/keys",
               data={"admin_token": "wrong-token", "name": "x"})
    assert r.status_code == 401


def test_router_stats_and_report_still_401_without_key():
    c = _router_client()
    assert c.get("/dashboard/stats").status_code == 401
    assert c.get("/dashboard/report").status_code == 401
    assert c.get("/dashboard/stats?key=sk-gate-nope").status_code == 401
    assert c.get("/dashboard/report?key=sk-gate-nope").status_code == 401


def test_router_stats_key_scoping():
    c = _router_client()
    key_a, _ = billing.create_key("a")
    key_b, _ = billing.create_key("b")
    # seed telemetry directly under key A's id
    row_a = billing.verify_key(key_a)
    telemetry.record_batch_scan(row_a["id"], 4, 3, [_quar("a.py")])
    r = c.get("/dashboard/stats", headers={"X-API-Key": key_a})
    assert r.status_code == 200
    assert r.json()["files_scanned"] == 4
    assert r.json()["quarantined_count"] == 1
    # key B sees only its own (empty) data
    r = c.get("/dashboard/stats", headers={"X-API-Key": key_b})
    assert r.json()["files_scanned"] == 0
    assert r.json()["gate_score"] == 100
    # query-param key also works
    r = c.get(f"/dashboard/stats?key={key_a}")
    assert r.status_code == 200 and r.json()["files_scanned"] == 4
    # no key at all -> 401
    assert c.get("/dashboard/stats").status_code == 401


def test_router_report_returns_markdown():
    c = _router_client()
    key, key_id = billing.create_key("client")
    telemetry.record_batch_scan(key_id, 2, 1, [_quar("bad.py")])
    r = c.get(f"/dashboard/report?key={key}")
    assert r.status_code == 200
    assert "text/plain" in r.headers["content-type"]
    assert "تقرير الوضع الأمني" in r.text
    assert "bad.py" in r.text
    assert c.get("/dashboard/report").status_code == 401
