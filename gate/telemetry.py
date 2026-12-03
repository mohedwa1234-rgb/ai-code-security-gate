"""Telemetry — أحداث الاستخدام وقائمة العزل للوحة تحكم الإدارة.

تُسجَّل هنا أحداث الفحص الجماعي والدورات المكتملة، وتُبنى عليها لوحة
التحكم (Gate Score والإحصاءات والاتجاهات). لا يُخزَّن محتوى الملفات
أبداً: فقط المسارات والأعداد ومعرّفات القواعد.

التخزين: Postgres عندما يتوفر DATABASE_URL (مثل Neon)، وإلا SQLite
محلي (telemetry.db) — نفس نمط billing.py. الجداول تُنشأ عند الطلب
(CREATE TABLE IF NOT EXISTS)، ودوال التسجيل آمنة: لا تكسر تدفق
الفحص/الإصلاح أبداً — عند فشل الكتابة ترجع False بدلاً من رفع استثناء.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

EVENT_BATCH_SCAN = "batch_scan"
EVENT_CYCLE_COMPLETED = "cycle_completed"


def _backend() -> str:
    """'pg' عندما يتوفر DATABASE_URL، وإلا 'sqlite' محلي."""
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "TELEMETRY_DB",
        Path(__file__).resolve().parent.parent / "telemetry.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    api_key_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_clean INTEGER NOT NULL DEFAULT 0,
    files_quarantined INTEGER NOT NULL DEFAULT 0,
    cycles_completed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS quarantine_items (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    api_key_id INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    verdict TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    fixed_at TEXT
);
"""

# Postgres: نفس الجداول، مع SERIAL للمفاتيح الرقمية.
_PG_DDL = _SQLITE_DDL.replace("id INTEGER PRIMARY KEY", "id SERIAL PRIMARY KEY")


def _connect():
    if _backend() == "pg":
        import psycopg
        from psycopg.rows import dict_row
        conn = psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)
        statements = [s.strip() for s in _PG_DDL.split(";") if s.strip()]
        with conn.cursor() as cur:
            for stmt in statements:
                cur.execute(stmt)
        conn.commit()
        return conn
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.executescript(_SQLITE_DDL)
    return conn


def _execute(conn, sql, params=()):
    """نفّذ SQL على أي قاعدة — يترجم `?` إلى `%s` لـ Postgres."""
    if _backend() == "pg":
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def _rule_ids(item: dict) -> list[str]:
    """معرّفات القواعد من عنصر معزول — من findings (rule_id) أو rules."""
    if item.get("rules"):
        return [str(r) for r in item["rules"]]
    ids: list[str] = []
    for f in item.get("findings") or []:
        rid = f.get("rule_id") if isinstance(f, dict) else None
        if rid and str(rid) not in ids:
            ids.append(str(rid))
    return ids


def _row_to_dict(row: dict, parse_rules: bool = False) -> dict:
    d = dict(row)
    if parse_rules:
        try:
            d["rules"] = json.loads(d.pop("rules_json", "[]") or "[]")
        except (ValueError, TypeError):
            d["rules"] = []
    return d


# ---- writes (safe: never raise into the scan/fix flow) ----

def record_batch_scan(api_key_id: int, files_scanned: int, files_clean: int,
                      quarantined_items, created_at: str | None = None) -> bool:
    """سجّل فحصاً جماعياً: صف أحداث واحد + صف عزل لكل ملف معزول.
    quarantined_items: قائمة عناصر {path, verdict, findings} (نفس شكل
    قائمة العزل التي يرجعها POST /scan/batch). created_at اختياري
    (للفحص/الاختبار) — الافتراضي الآن. ترجع True عند النجاح."""
    created_at = created_at or _now()
    items = list(quarantined_items or [])
    try:
        with _connect() as conn:
            _execute(
                conn,
                "INSERT INTO usage_events (created_at, api_key_id, event_type, "
                "files_scanned, files_clean, files_quarantined, cycles_completed) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)",
                (created_at, int(api_key_id), EVENT_BATCH_SCAN,
                 int(files_scanned), int(files_clean), len(items)))
            for item in items:
                _execute(
                    conn,
                    "INSERT INTO quarantine_items (created_at, api_key_id, "
                    "file_path, verdict, rules_json, status, fixed_at) "
                    "VALUES (?, ?, ?, ?, ?, 'open', NULL)",
                    (created_at, int(api_key_id), str(item.get("path", "")),
                     str(item.get("verdict", "FAIL")),
                     json.dumps(_rule_ids(item))))
        return True
    except Exception:
        return False


def record_cycle_completed(api_key_id: int, file_path: str,
                           created_at: str | None = None) -> bool:
    """سجّل دورة أمان مكتملة: صف أحداث (cycles_completed=1) + تحويل أحدث
    عنصر عزل مفتوح مطابق (نفس المفتاح والمسار) إلى fixed مع fixed_at.
    إن لم يوجد عنصر مفتوح مطابق، يُسجَّل حدث الدورة فقط. ترجع True عند
    النجاح."""
    created_at = created_at or _now()
    try:
        with _connect() as conn:
            _execute(
                conn,
                "INSERT INTO usage_events (created_at, api_key_id, event_type, "
                "files_scanned, files_clean, files_quarantined, cycles_completed) "
                "VALUES (?, ?, ?, 0, 0, 0, 1)",
                (created_at, int(api_key_id), EVENT_CYCLE_COMPLETED))
            row = _execute(
                conn,
                "SELECT id FROM quarantine_items WHERE api_key_id = ? "
                "AND file_path = ? AND status = 'open' "
                "ORDER BY id DESC LIMIT 1",
                (int(api_key_id), str(file_path))).fetchone()
            if row is not None:
                _execute(
                    conn,
                    "UPDATE quarantine_items SET status = 'fixed', fixed_at = ? "
                    "WHERE id = ?", (created_at, dict(row)["id"]))
        return True
    except Exception:
        return False


# ---- reads (for the dashboard) ----

def events_between(api_key_id: int, start_iso: str,
                   end_iso: str | None = None) -> list[dict]:
    """أحداث مفتاح واحد في [start_iso, end_iso) — end_iso None تعني
    حتى الآن. المقارنة نصية على ISO UTC (نفس الصيغة دائماً)."""
    with _connect() as conn:
        if end_iso is None:
            rows = _execute(
                conn,
                "SELECT * FROM usage_events WHERE api_key_id = ? "
                "AND created_at >= ? ORDER BY created_at ASC, id ASC",
                (int(api_key_id), start_iso)).fetchall()
        else:
            rows = _execute(
                conn,
                "SELECT * FROM usage_events WHERE api_key_id = ? "
                "AND created_at >= ? AND created_at < ? "
                "ORDER BY created_at ASC, id ASC",
                (int(api_key_id), start_iso, end_iso)).fetchall()
        return [dict(r) for r in rows]


def events_since(api_key_id: int, since_iso: str) -> list[dict]:
    return events_between(api_key_id, since_iso)


def open_quarantine(api_key_id: int, limit: int = 20) -> list[dict]:
    """عناصر العزل المفتوحة لمفتاح واحد — الأحدث أولاً."""
    limit = max(1, min(int(limit), 100))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM quarantine_items WHERE api_key_id = ? "
            "AND status = 'open' ORDER BY id DESC LIMIT ?",
            (int(api_key_id), limit)).fetchall()
        return [_row_to_dict(r, parse_rules=True) for r in rows]


def quarantine_items_since(api_key_id: int, since_iso: str) -> list[dict]:
    """كل عناصر العزل التي أُنشئت منذ since_iso — الأحدث أولاً."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM quarantine_items WHERE api_key_id = ? "
            "AND created_at >= ? ORDER BY id DESC",
            (int(api_key_id), since_iso)).fetchall()
        return [_row_to_dict(r, parse_rules=True) for r in rows]


def fixed_items_since(api_key_id: int, since_iso: str) -> list[dict]:
    """عناصر العزل التي أُصلحت (fixed_at) منذ since_iso — الأحدث أولاً."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM quarantine_items WHERE api_key_id = ? "
            "AND status = 'fixed' AND fixed_at >= ? ORDER BY fixed_at DESC",
            (int(api_key_id), since_iso)).fetchall()
        return [_row_to_dict(r, parse_rules=True) for r in rows]
