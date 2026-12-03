"""Provenance — سلسلة أدلة (سجل إثبات) للكود المُصلح.

كل دورة أمان مكتملة (فحص + إصلاح + تحقق مزدوج) تُسجَّل هنا في سجل
مُلحَق فقط (append-only) ومرتبط بالهاش:
  record_hash = sha256(prev_hash + canonical JSON of the record)
حيث prev_hash هو هاش السجل السابق لنفس المفتاح (أو 64 صفراً لأول سجل).
أي تعديل لاحق لأي سجل يكسر السلسلة، ويُكتشف عبر GET /provenance/verify.

ما يُسجَّل: بصمات SHA-256 للملف قبل الإصلاح وبعده، معرّفات القواعد التي
أُصلحت، من اكتشف ومن تحقّق، سعر الدورة، وحالة الإكمال.
ما لا يُسجَّل أبداً: محتوى الملفات (الأصل قد يحوي أسراراً مكشوفة)، ولا
المفتاح الخام (فقط معرّف المفتاح api_key_id).

السلسلة خاصة بكل مفتاح API (per-key chain): كل عميل يرى سلسلته هو فقط،
والتحقق يعيد حساب سلسلة المفتاح نفسه.
التخزين: Postgres عندما يتوفر DATABASE_URL (مثل Neon)، وإلا SQLite محلي
— نفس نمط billing.py. لا توجد أي دالة UPDATE أو DELETE في هذا الملف:
إلحاق وقراءة فقط.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

GENESIS_PREV_HASH = "0" * 64


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "PROVENANCE_DB",
        Path(__file__).resolve().parent.parent / "provenance.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS provenance_log (
    id INTEGER PRIMARY KEY,
    api_key_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_sha256_before TEXT NOT NULL,
    file_sha256_after TEXT NOT NULL,
    findings_fixed TEXT NOT NULL,
    detected_by TEXT NOT NULL,
    verified_by TEXT NOT NULL,
    cycle_price_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);
"""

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
    if _backend() == "pg":
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def _canonical(record: dict) -> str:
    """JSON قانوني (canonical) للسجل — مفاتيح مرتبة، بلا مسافات."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


def _hash_record(prev_hash: str, record: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(record)).encode()).hexdigest()


def append_record(api_key_id: int, file_path: str, file_sha256_before: str,
                  file_sha256_after: str, findings_fixed: list,
                  detected_by: list, verified_by: list,
                  cycle_price_cents: int,
                  status: str = "completed") -> dict:
    """ألحق سجل دورة مكتملة — يرجع {id, record_hash, prev_hash}.
    يُستدعى فقط عند اكتمال دورة (إصلاح + تحقق مزدوج ناجح)."""
    created_at = _now()
    with _connect() as conn:
        last = _execute(
            conn,
            "SELECT record_hash FROM provenance_log WHERE api_key_id = ? "
            "ORDER BY id DESC LIMIT 1",
            (api_key_id,)).fetchone()
        prev_hash = dict(last)["record_hash"] if last else GENESIS_PREV_HASH
        record = {
            "api_key_id": api_key_id,
            "created_at": created_at,
            "file_path": file_path,
            "file_sha256_before": file_sha256_before,
            "file_sha256_after": file_sha256_after,
            "findings_fixed": list(findings_fixed or []),
            "detected_by": list(detected_by or []),
            "verified_by": list(verified_by or []),
            "cycle_price_cents": int(cycle_price_cents),
            "status": status,
        }
        record_hash = _hash_record(prev_hash, record)
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO provenance_log (api_key_id, created_at, file_path, "
                "file_sha256_before, file_sha256_after, findings_fixed, "
                "detected_by, verified_by, cycle_price_cents, status, "
                "prev_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "RETURNING id",
                (api_key_id, created_at, file_path, file_sha256_before,
                 file_sha256_after, json.dumps(record["findings_fixed"]),
                 json.dumps(record["detected_by"]),
                 json.dumps(record["verified_by"]), int(cycle_price_cents),
                 status, prev_hash, record_hash))
            record_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO provenance_log (api_key_id, created_at, file_path, "
                "file_sha256_before, file_sha256_after, findings_fixed, "
                "detected_by, verified_by, cycle_price_cents, status, "
                "prev_hash, record_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (api_key_id, created_at, file_path, file_sha256_before,
                 file_sha256_after, json.dumps(record["findings_fixed"]),
                 json.dumps(record["detected_by"]),
                 json.dumps(record["verified_by"]), int(cycle_price_cents),
                 status, prev_hash, record_hash))
            record_id = cur.lastrowid
        return {"id": record_id, "record_hash": record_hash,
                "prev_hash": prev_hash}


def _row_to_dict(row: dict) -> dict:
    d = dict(row)
    for field in ("findings_fixed", "detected_by", "verified_by"):
        try:
            d[field] = json.loads(d[field]) if isinstance(d[field], str) else d[field]
        except (ValueError, TypeError):
            d[field] = []
    return d


def list_records(api_key_id: int, limit: int = 50) -> list[dict]:
    """سجلات مفتاح واحد — الأحدث أولاً (بحد أقصى 200)."""
    limit = max(1, min(int(limit), 200))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM provenance_log WHERE api_key_id = ? "
            "ORDER BY id DESC LIMIT ?",
            (api_key_id, limit)).fetchall()
        return [_row_to_dict(r) for r in rows]


def verify_chain(api_key_id: int) -> dict:
    """أعد حساب سلسلة مفتاح واحد من البداية — يرجع
    {valid, records_checked, first_bad_id}."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM provenance_log WHERE api_key_id = ? ORDER BY id ASC",
            (api_key_id,)).fetchall()
    expected_prev = GENESIS_PREV_HASH
    for row in rows:
        d = _row_to_dict(row)
        record = {
            "api_key_id": d["api_key_id"],
            "created_at": d["created_at"],
            "file_path": d["file_path"],
            "file_sha256_before": d["file_sha256_before"],
            "file_sha256_after": d["file_sha256_after"],
            "findings_fixed": d["findings_fixed"],
            "detected_by": d["detected_by"],
            "verified_by": d["verified_by"],
            "cycle_price_cents": d["cycle_price_cents"],
            "status": d["status"],
        }
        if d["prev_hash"] != expected_prev:
            return {"valid": False, "records_checked": len(rows),
                    "first_bad_id": d["id"]}
        if _hash_record(d["prev_hash"], record) != d["record_hash"]:
            return {"valid": False, "records_checked": len(rows),
                    "first_bad_id": d["id"]}
        expected_prev = d["record_hash"]
    return {"valid": True, "records_checked": len(rows), "first_bad_id": None}
