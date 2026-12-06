"""Attestation Badge — ختم توثيق "Verified by the Gate".

بعد أن يرجع الفحص PASS، تصدر الخدمة إثباتاً موقَّعاً (Attestation)
لمستودع + commit محددين: رمز HMAC-SHA256 لا يمكن تزويره بلا مفتاح
التوقيع، ومحفوظ في قاعدة البيانات للتحقق والبحث.

الرمز: base64url(canonical JSON) + "." + base64url(HMAC-SHA256(key, payload))
الحمولة: {repository, commit, verdict, files_sha256, counts, issued_at, key_id}

المفتاح: متغير البيئة ATTEST_SIGNING_KEY — يُقرأ وقت الاستدعاء (لا قيمة
مضمّنة أبداً). غيابه عند الإصدار يفشل بصوت عالٍ (503 مع تعليمات الإعداد)،
وغيابه عند التحقق يجعل كل رمز غير صالح (لا يمكن التحقق من توقيع بلا مفتاح).

الصدق: الختم يوثّق نتيجة فحص في لحظة زمنية محددة — ليس ضماناً لأمان
مستقبلي. الرمز نفسه لا يحمل أي محتوى ملفات، بل بصمات SHA-256 فقط.

التخزين: Postgres عندما يتوفر DATABASE_URL (Neon)، وإلا SQLite محلي
(ATTEST_DB أو attest.db) — نفس نمط billing.py / provenance.py.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SETUP_HINT = (
    "ATTEST_SIGNING_KEY is not configured on the server. Generate a random "
    "secret (e.g. `openssl rand -hex 32`) and set it as the ATTEST_SIGNING_KEY "
    "environment variable on Render, then redeploy. The same key must stay "
    "set for all future verifications — changing it invalidates every "
    "attestation issued before the change."
)


class AttestNotConfigured(Exception):
    """مفتاح التوقيع غير مضبوط — لا يمكن إصدار أو التحقق من أي إثبات."""


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "ATTEST_DB", Path(__file__).resolve().parent.parent / "attest.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS attestations (
    id INTEGER PRIMARY KEY,
    token_hash TEXT UNIQUE NOT NULL,
    repository TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    verdict TEXT NOT NULL,
    files_sha256 TEXT NOT NULL,
    counts TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    created_at TEXT NOT NULL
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


def _signing_key() -> str:
    return os.environ.get("ATTEST_SIGNING_KEY", "").strip()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def sign_token(payload: dict) -> str:
    """وقّع حمولة إثبات — يرفع AttestNotConfigured عند غياب المفتاح."""
    key = _signing_key()
    if not key:
        raise AttestNotConfigured(SETUP_HINT)
    body = _b64url(_canonical(payload).encode("utf-8"))
    sig = hmac.new(key.encode("utf-8"), body.encode("ascii"),
                   hashlib.sha256).digest()
    return body + "." + _b64url(sig)


def decode_token(token: str) -> dict | None:
    """تحقق من توقيع الرمز وأعد حمولته — أو None عند أي خلل (بلا استثناء).
    غياب المفتاح يجعل التحقق مستحيلاً فيرجع None أيضاً."""
    key = _signing_key()
    if not key or not isinstance(token, str):
        return None
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(key.encode("utf-8"), body.encode("ascii"),
                            hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url(expected), sig):
            return None
        payload = json.loads(_b64url_decode(body))
    except (ValueError, TypeError, KeyError):
        return None
    return payload if isinstance(payload, dict) else None


def mint_attestation(key_id: int, repository: str, commit: str,
                     verdict: str, files_sha256: dict,
                     counts: dict) -> dict:
    """أصدر إثباتاً واحفظه — يرفع AttestNotConfigured عند غياب المفتاح.
    يرجع {token, repository, commit, verdict, issued_at}."""
    payload = {
        "repository": repository,
        "commit": commit,
        "verdict": verdict,
        "files_sha256": files_sha256,
        "counts": counts,
        "issued_at": _now(),
        "key_id": int(key_id),
    }
    token = sign_token(payload)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as conn:
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO attestations (token_hash, repository, commit_sha, "
                "verdict, files_sha256, counts, key_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                (token_hash, repository, commit, verdict,
                 json.dumps(files_sha256), json.dumps(counts),
                 int(key_id), payload["issued_at"]))
            record_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO attestations (token_hash, repository, commit_sha, "
                "verdict, files_sha256, counts, key_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (token_hash, repository, commit, verdict,
                 json.dumps(files_sha256), json.dumps(counts),
                 int(key_id), payload["issued_at"]))
            record_id = cur.lastrowid
    return {"id": record_id, "token": token, "repository": repository,
            "commit": commit, "verdict": verdict,
            "issued_at": payload["issued_at"]}


def _row_to_dict(row: dict) -> dict:
    d = dict(row)
    for field in ("files_sha256", "counts"):
        try:
            d[field] = json.loads(d[field]) if isinstance(d[field], str) else d[field]
        except (ValueError, TypeError):
            d[field] = {}
    d.pop("token_hash", None)
    return d


def verify_token(token: str) -> dict:
    """تحقق من رمز إثبات: توقيع HMAC + وجوده في قاعدة البيانات.
    يرجع {valid, reason?, repository?, commit?, verdict?, issued_at?,
    files_sha256?, counts?} — بلا مفتاح توقيع مضبوط يرجع valid=False."""
    if not _signing_key():
        return {"valid": False,
                "reason": "attestation signing key is not configured on "
                          "the server (ATTEST_SIGNING_KEY)"}
    payload = decode_token(token or "")
    if payload is None:
        return {"valid": False, "reason": "bad signature or malformed token"}
    token_hash = hashlib.sha256((token or "").encode("utf-8")).hexdigest()
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM attestations WHERE token_hash = ?",
                       (token_hash,)).fetchone()
    if row is None:
        return {"valid": False, "reason": "unknown attestation (not issued "
                                          "by this service)"}
    record = _row_to_dict(row)
    return {"valid": True, "repository": record["repository"],
            "commit": record["commit_sha"], "verdict": record["verdict"],
            "issued_at": record["created_at"],
            "files_sha256": record["files_sha256"],
            "counts": record["counts"]}


def lookup_attestation(repository: str, commit: str) -> dict | None:
    """أحدث إثبات لمستودع + commit — أو None."""
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM attestations WHERE repository = ? AND commit_sha = ? "
            "ORDER BY id DESC LIMIT 1",
            (repository, commit)).fetchone()
    return _row_to_dict(row) if row else None


def badge_svg(valid: bool, verdict: str | None = None) -> str:
    """شارة SVG للتضمين في README: خضراء PASS عند إثبات صالح، رمادية
    "not verified" عند غير ذلك. نص صريح: الختم يوثّق فحصاً في لحظة ما."""
    if valid and verdict == "PASS":
        label, status, color = "Verified by the Gate", "PASS", "#2da44e"
    elif valid:
        label, status, color = "Verified by the Gate", str(verdict or "?"), "#8250df"
    else:
        label, status, color = "Verified by the Gate", "not verified", "#6e7781"
    label_w = max(120, len(label) * 7 + 16)
    status_w = max(52, len(status) * 8 + 16)
    total = label_w + status_w
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{label}: {status}">'
        f'<title>{label}: {status}</title>'
        f'<linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/></linearGradient>'
        f'<rect rx="3" width="{total}" height="20" fill="#555"/>'
        f'<rect rx="3" x="{label_w}" width="{status_w}" height="20" fill="{color}"/>'
        f'<rect rx="3" width="{total}" height="20" fill="url(#s)"/>'
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{label_w // 2}" y="15">{label}</text>'
        f'<text x="{label_w + status_w // 2}" y="15">{status}</text>'
        f'</g></svg>'
    )
