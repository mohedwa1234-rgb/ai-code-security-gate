"""Background batch jobs (مهام الدفعات الخلفية).

A batch scan (POST /scan/batch) or batch fix (POST /scan/batch/fix) with
more files than the synchronous threshold runs as a background job: the
endpoint returns 202 with a job_id immediately, a worker thread does the
work, and the caller polls GET /scan/batch/jobs/<id> for live progress
and the final result. Small batches still run inline, but they also get
a job row — every batch is tracked automatically, nothing is hidden.

Storage follows the dual-DB pattern of gate/billing.py and gate/merges.py:
Postgres when DATABASE_URL is set (Neon on Render), else local SQLite
(jobs.db, JOBS_DB env override). Jobs are scoped by API key: a key can
only see its own jobs. Marketplace-proxied calls have no gate key id,
so they never create jobs (they run synchronously, as before).

If the process restarts while a job is running (deploy, Render sleep),
the job's thread dies with it; on startup, stale queued/running jobs
are marked 'interrupted' so a polling client never waits forever.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("queued", "running", "done", "failed", "interrupted")


def _backend() -> str:
    """'pg' عندما يتوفر DATABASE_URL (Neon)، وإلا 'sqlite' محلي."""
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "JOBS_DB", Path(__file__).resolve().parent.parent / "jobs.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS batch_jobs (
    id TEXT PRIMARY KEY,
    key_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    total_files INTEGER NOT NULL DEFAULT 0,
    scanned_files INTEGER NOT NULL DEFAULT 0,
    clean_count INTEGER NOT NULL DEFAULT 0,
    quarantined_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    charged_cents INTEGER NOT NULL DEFAULT 0,
    result_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

# Postgres: نفس الجدول، بلا تغيير (المفاتيح نصية أصلاً).
_PG_DDL = _SQLITE_DDL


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


def _row_to_job(row) -> dict:
    job = dict(row)
    job["job_id"] = job.pop("id")
    raw = job.get("result_json")
    job["result"] = json.loads(raw) if raw else None
    del job["result_json"]
    return job


def create_job(key_id: int, kind: str, total_files: int) -> str:
    """أنشئ مهمة بحالة queued، وأرجع معرّفها."""
    job_id = "job_" + secrets.token_hex(10)
    now = _now()
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO batch_jobs (id, key_id, kind, status, "
                 "total_files, scanned_files, clean_count, "
                 "quarantined_count, skipped_count, charged_cents, "
                 "result_json, error, created_at, updated_at) "
                 "VALUES (?, ?, ?, 'queued', ?, 0, 0, 0, 0, 0, NULL, NULL, ?, ?)",
                 (job_id, key_id, kind, total_files, now, now))
        conn.commit()
    return job_id


def get_job(job_id: str) -> dict | None:
    """مهمة واحدة مع نتيجتها (إن اكتملت)، أو None."""
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM batch_jobs WHERE id = ?",
                       (job_id,)).fetchone()
    if row is None:
        return None
    return _row_to_job(row)


def list_jobs(key_id: int, limit: int = 20) -> list[dict]:
    """أحدث مهام مفتاح واحد، الأحدث أولاً."""
    limit = max(1, min(int(limit), 100))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM batch_jobs WHERE key_id = ? "
            "ORDER BY created_at DESC, id DESC LIMIT ?",
            (key_id, limit)).fetchall()
    return [_row_to_job(r) for r in rows]


def update_progress(job_id: str, scanned_files: int, clean_count: int,
                    quarantined_count: int, skipped_count: int,
                    charged_cents: int) -> None:
    """حدّث تقدّم مهمة جارية (دون تغيير حالتها)."""
    with _connect() as conn:
        _execute(conn,
                 "UPDATE batch_jobs SET status = 'running', "
                 "scanned_files = ?, clean_count = ?, "
                 "quarantined_count = ?, skipped_count = ?, "
                 "charged_cents = ?, updated_at = ? WHERE id = ?",
                 (scanned_files, clean_count, quarantined_count,
                  skipped_count, charged_cents, _now(), job_id))
        conn.commit()


def finish_job(job_id: str, status: str, result: dict | None = None,
               error: str | None = None) -> None:
    """أنهِ مهمة: 'done' مع النتيجة الكاملة، أو 'failed' مع رسالة خطأ."""
    if status not in ("done", "failed"):
        raise ValueError(f"bad terminal status: {status}")
    with _connect() as conn:
        _execute(conn,
                 "UPDATE batch_jobs SET status = ?, result_json = ?, "
                 "error = ?, updated_at = ? WHERE id = ?",
                 (status,
                  json.dumps(result, ensure_ascii=False) if result is not None else None,
                  error, _now(), job_id))
        conn.commit()


def mark_stale_interrupted() -> int:
    """علّم المهام العالقة (queued/running) من تشغيل سابق 'interrupted'.

    تُستدعى عند إقلاع الخدمة: خيط عامل مات مع العملية السابقة لن يكمل
    أبداً، فلا يصح أن يبقى العميل ينتظر. ترجع عدد المهام المعلَّمة.
    لا تنشئ ملف SQLite إن لم يكن موجوداً (الاختبارات تقلع التطبيق
    مراراً دون أي مهام).
    """
    if _backend() == "sqlite" and not _db_path().exists():
        return 0
    with _connect() as conn:
        cur = _execute(
            conn,
            "UPDATE batch_jobs SET status = 'interrupted', "
            "error = 'service restarted while the job was running — "
            "please resubmit the batch', updated_at = ? "
            "WHERE status IN ('queued', 'running')",
            (_now(),))
        conn.commit()
        return cur.rowcount
