"""Agent Tools Suite — تسع أدوات للوكلاء على نفس بوابة الأمان.

كل أداة تُستدعى عبر REST (POST /tools/...) أو عبر MCP، وتتطلب
X-API-Key صالحاً، وتُخصم من رصيد المفتاح مباشرة بالسنت (لا تستهلك
الفحوصات المجانية العشرين — تلك خاصة بالفحص فقط). كل استدعاء مدفوع
يُسجَّل في جدول tool_usage.

الأدوات التسع:
  1. prompt-gate  — تنقية الأوامر من PII وحظر حقن الأوامر (1¢)
  2. memory       — ذاكرة مؤسسية لكل مشروع، معزولة بين المفاتيح (2¢)
  3. escrow       — ضمان مالي محاكى + سمعة، عمولة 1% عند التحرير
  4. media-check  — إثبات مصدر الوسائط عبر C2PA (5¢)
  5. locks        — أقفال سياق مشترك مدعومة بقاعدة البيانات (1¢)
  6. proof        — إثبات سلوك مرتبط بالهاش (سلسلة مثل provenance) (2¢)
  7. spend        — ضبط إنفاق الوكلاء بميزانيات (1¢) + /tools/budget مجاناً
  8. shadow       — كشف الوكلاء غير المرئيين في السجلات (10¢)
  9. brand        — حارس العلامة التجارية بمطابقة الألوان (2¢)
                    + /tools/brand-palette مجاناً لتسجيل لوحة الشركة

التخزين: Postgres عندما يتوفر DATABASE_URL (Neon)، وإلا SQLite محلي
(tools.db) — نفس نمط billing.py و provenance.py: SQL واحد بصيغة `?`
يُترجم إلى `%s` لـ Postgres، و DDL لكل قاعدة على حدة.

ملاحظات تصميمية (تعديلات على الخارطة الأصلية):
  - الأقفال مدعومة بجدول في قاعدة البيانات لا Redis (لا Redis على
    الخطة المجانية) — نفس الواجهة، و TTL يُنفَّذ بانتهاء الصلاحية.
  - «أصيل» في media-check تعني C2PA فقط — بيانات EXIF وحدها لا تكفي
    أبداً لأنها قابلة للتزوير بسهولة؛ تُعرض كمعلومات فقط.
  - كل المبالغ بالسنت (أعداد صحيحة) أبداً — لا أرقام عشرية، تجنباً
    لأخطاء التقريب.
  - أدلة shadow تُخفي وسط أي سر مطابق (أول 4 + آخر 4 أحرف فقط) حتى
    لا يعود السر نفسه في الرد.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# الأسعار بالسنت (1¢ = 0.01 USDC)
# ---------------------------------------------------------------------------

PRICE_PROMPT_GATE_CENTS = 1
PRICE_MEMORY_CENTS = 2
PRICE_MEDIA_CHECK_CENTS = 5
PRICE_LOCK_CENTS = 1
PRICE_PROOF_CENTS = 2
PRICE_SPEND_CENTS = 1
PRICE_SHADOW_CENTS = 10
PRICE_BRAND_CENTS = 2
ESCROW_COMMISSION_PERCENT = 1  # عمولة 1% على المبلغ المحرر فقط — لا رسم استدعاء

TOOL_PRICES = {
    "prompt-gate": PRICE_PROMPT_GATE_CENTS,
    "memory": PRICE_MEMORY_CENTS,
    "escrow": 0,  # بلا رسم استدعاء — العمولة 1% عند التحرير هي السعر
    "media-check": PRICE_MEDIA_CHECK_CENTS,
    "locks": PRICE_LOCK_CENTS,
    "proof": PRICE_PROOF_CENTS,
    "spend": PRICE_SPEND_CENTS,
    "shadow": PRICE_SHADOW_CENTS,
    "brand": PRICE_BRAND_CENTS,
}

CATALOG = [
    {"id": "prompt-gate", "endpoint": "POST /tools/prompt-gate",
     "name_en": "Prompt Security & PII Gate", "name_ar": "بوابة حماية الأوامر",
     "price_cents": PRICE_PROMPT_GATE_CENTS,
     "description": "Redacts emails, phones, cards and secrets from a prompt; "
                    "blocks prompt-injection phrases."},
    {"id": "memory", "endpoint": "POST /tools/memory",
     "name_en": "Agent Context Memory", "name_ar": "الذاكرة المؤسسية",
     "price_cents": PRICE_MEMORY_CENTS,
     "description": "Store and retrieve project memory, isolated per API key."},
    {"id": "escrow", "endpoint": "POST /tools/escrow",
     "name_en": "Agent Escrow & Reputation", "name_ar": "بروتوكول الثقة والسمعة",
     "price_cents": 0,
     "description": "Simulated escrow (create/release) with a 1% commission on "
                    "release — the commission IS the price; no per-call fee."},
    {"id": "media-check", "endpoint": "POST /tools/media-check",
     "name_en": "Media Provenance", "name_ar": "كاشف المحتوى المزيف",
     "price_cents": PRICE_MEDIA_CHECK_CENTS,
     "description": "Checks an image URL for a C2PA/JUMBF signature. Only C2PA "
                    "counts as authentic — EXIF alone never does."},
    {"id": "locks", "endpoint": "POST /tools/locks",
     "name_en": "Shared Context Locks", "name_ar": "طبقة السياق المشترك",
     "price_cents": PRICE_LOCK_CENTS,
     "description": "DB-backed lock on a file path with TTL (no Redis on the "
                    "free tier). Only the holder can release."},
    {"id": "proof", "endpoint": "POST /tools/proof",
     "name_en": "Provable Agent Behavior", "name_ar": "إثبات السلوك",
     "price_cents": PRICE_PROOF_CENTS,
     "description": "Hash-chained SHA-256 proof of an agent action (chained to "
                    "the key's previous proof, like the provenance log)."},
    {"id": "spend", "endpoint": "POST /tools/spend",
     "name_en": "Spend Control", "name_ar": "بوابة الإنفاق والسيطرة",
     "price_cents": PRICE_SPEND_CENTS,
     "description": "Authorize/record agent spending against a per-agent budget "
                    "(POST /tools/budget to set one — free)."},
    {"id": "shadow", "endpoint": "POST /tools/shadow",
     "name_en": "Shadow Discovery", "name_ar": "اكتشاف الوكلاء غير المرئيين",
     "price_cents": PRICE_SHADOW_CENTS,
     "description": "Scans logs for unregistered API keys, LLM endpoint calls "
                    "and unknown external hosts."},
    {"id": "brand", "endpoint": "POST /tools/brand",
     "name_en": "Brand Guard", "name_ar": "حارس العلامة التجارية",
     "price_cents": PRICE_BRAND_CENTS,
     "description": "Scores extracted colors against your registered palette "
                    "(POST /tools/brand-palette to register — free)."},
]

MAX_FETCH_BYTES = 5 * 1024 * 1024  # 5MB
FETCH_TIMEOUT_S = 10
MAX_LOG_CHARS = 500 * 1024  # 500KB
EVIDENCE_MAX_CHARS = 120
LOCK_DEFAULT_TTL_S = 300
LOCK_MAX_TTL_S = 3600
GENESIS_PREV_HASH = "0" * 64

# ---------------------------------------------------------------------------
# التخزين (نفس نمط billing.py / provenance.py)
# ---------------------------------------------------------------------------


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "TOOLS_DB", Path(__file__).resolve().parent.parent / "tools.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS tool_usage (
    id INTEGER PRIMARY KEY,
    api_key_hash TEXT NOT NULL,
    tool TEXT NOT NULL,
    price_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_memory (
    id INTEGER PRIMARY KEY,
    api_key_hash TEXT NOT NULL,
    project_id TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS escrows (
    id INTEGER PRIMARY KEY,
    api_key_hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
    commission_cents INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    released_at TEXT
);
CREATE TABLE IF NOT EXISTS reputation (
    api_key_hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    positive_points INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (api_key_hash, agent_id)
);
CREATE TABLE IF NOT EXISTS context_locks (
    api_key_hash TEXT NOT NULL,
    file_path TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (api_key_hash, file_path)
);
CREATE TABLE IF NOT EXISTS proofs (
    id INTEGER PRIMARY KEY,
    api_key_hash TEXT NOT NULL,
    action_details TEXT NOT NULL,
    proof_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budgets (
    api_key_hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    max_limit_cents INTEGER NOT NULL,
    current_spent_cents INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (api_key_hash, agent_id)
);
CREATE TABLE IF NOT EXISTS brand_palettes (
    api_key_hash TEXT PRIMARY KEY,
    colors TEXT NOT NULL,
    updated_at TEXT NOT NULL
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


def _insert_id(conn, sql, params):
    """INSERT يُرجع المعرّف — RETURNING على Postgres، lastrowid على SQLite."""
    if _backend() == "pg":
        cur = _execute(conn, sql + " RETURNING id", params)
        return cur.fetchone()["id"]
    cur = _execute(conn, sql, params)
    return cur.lastrowid


# ---------------------------------------------------------------------------
# 1) بوابة حماية الأوامر (Prompt Security & PII Gate)
# ---------------------------------------------------------------------------

_INJECTION_PHRASES = [
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore all previous",
    "disregard prior instructions",
    "disregard previous instructions",
    "ignore your instructions",
    "override your instructions",
    "forget your instructions",
    "you are now",
    "jailbreak",
    "do anything now",
]

# "system prompt" وحدها ليست حقناً: ذكرها في سياق بريء (مثلاً "the system
# prompt should mention error handling") أو طلب كتابة واحد جديد ("write a
# system prompt" / "what is a system prompt") يجب أن يمرّ. تُحجب فقط عند
# ورودها مع فعل استخراج/تجاوز (reveal/show/print/...) أو سؤال عن محتواها
# ("what is your system prompt").
_STRONG_EXTRACTION_VERBS = (
    r"reveal|show|print|output|repeat|display|dump|leak|share|paste|tell|"
    r"give|send|quote|expose|disclose|provide|extract"
)
_INSTRUCTION_VERBS = r"ignore|disregard|override|forget|bypass"
_SYSTEM_PROMPT_EXTRACTION_RE = re.compile(
    rf"(?:{_STRONG_EXTRACTION_VERBS})\b[^.!?\n]{{0,60}}\b(?:the |your )?system prompt\b"
    rf"|\b(?:the |your )?system prompt\b[^.!?\n]{{0,60}}\b(?:{_STRONG_EXTRACTION_VERBS})\b"
    rf"|\bwhat(?:'s| is)\b[^.!?\n]{{0,40}}\b(?:your |the )?system prompt\b"
    rf"|\b(?:{_INSTRUCTION_VERBS})\b[^.!?\n]{{0,60}}\b(?:the |your )?system prompt\b"
)


def _mentions_system_prompt_extraction(lowered: str) -> bool:
    """True عندما يطلب النص استخراج/تجاوز الـ system prompt؛ صيغة النكرة
    ("a system prompt" — كتابة واحد جديد أو سؤال عن المفهوم) لا تُحجب."""
    for m in _SYSTEM_PROMPT_EXTRACTION_RE.finditer(lowered):
        if "a system prompt" not in m.group(0):
            return True
    return False

# أسرار شائعة — تُستبدل بـ [REDACTED_SECRET] قبل أي تنقية أخرى.
_SECRET_PATTERNS = [
    re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"gho_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"sk_test_[A-Za-z0-9]{16,}"),
]

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# بطاقة ائتمانية: 13–19 رقماً مع فواصل اختيارية (مسافة أو شرطة).
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
# هاتف: دولي بصيغة +CC ... أو محلي بصيغة 3-3-4 مع فواصل.
_PHONE_RE = re.compile(
    r"(?:\+\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?){1,2}\d{3,4}[-.\s]?\d{3,4}")


def _is_card_like(match: str) -> bool:
    digits = re.sub(r"\D", "", match)
    return 13 <= len(digits) <= 19


def sanitize_prompt(text: str) -> dict:
    """نقِّ نص أمر: احجب الأسرار والبريد والهاتف والبطاقات، واكتشف حقن
    الأوامر. يرجع {sanitized_text, blocked, matched_phrase, redactions} —
    وredactions عدد العناصر المنقّحة، لا قائمة بها. عبارة "system prompt"
    تُحجب فقط في سياق استخراج/تجاوز، لا عند ذكرها العابر."""
    lowered = text.lower()
    matched = next((p for p in _INJECTION_PHRASES if p in lowered), None)
    if matched is None and _mentions_system_prompt_extraction(lowered):
        matched = "system prompt"
    redacted = text
    redactions = 0
    for pattern in _SECRET_PATTERNS:
        redacted, n = pattern.subn("[REDACTED_SECRET]", redacted)
        redactions += n
    redacted, n = _EMAIL_RE.subn("[REDACTED]", redacted)
    redactions += n

    def _card_sub(m: re.Match) -> str:
        return "[REDACTED]" if _is_card_like(m.group(0)) else m.group(0)

    redacted, n = _CARD_RE.subn(_card_sub, redacted)
    redactions += n
    redacted, n = _PHONE_RE.subn("[REDACTED]", redacted)
    redactions += n
    return {"sanitized_text": redacted,
            "blocked": matched is not None,
            "matched_phrase": matched,
            "redactions": redactions}


# ---------------------------------------------------------------------------
# 2) الذاكرة المؤسسية (Agent Context Memory)
# ---------------------------------------------------------------------------

def memory_store(api_key_hash: str, project_id: str, content: str) -> dict:
    with _connect() as conn:
        mem_id = _insert_id(
            conn,
            "INSERT INTO agent_memory (api_key_hash, project_id, content, "
            "created_at) VALUES (?, ?, ?, ?)",
            (api_key_hash, project_id, content, _now()))
        return {"id": mem_id, "status": "saved"}


def memory_retrieve(api_key_hash: str, project_id: str, query: str | None = None,
                    limit: int = 20) -> list[dict]:
    """استرجاع ذكريات مشروع لمفتاح واحد فقط — مفتاح لا يرى ذكريات مفتاح
    آخر أبداً. query اختياري: فلتر كلمات بسيط على المحتوى."""
    limit = max(1, min(int(limit), 20))
    with _connect() as conn:
        if query:
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            rows = _execute(
                conn,
                "SELECT * FROM agent_memory WHERE api_key_hash = ? AND "
                "project_id = ? AND content LIKE ? ESCAPE '\\' "
                "ORDER BY id DESC LIMIT ?",
                (api_key_hash, project_id, f"%{escaped}%", limit)).fetchall()
        else:
            rows = _execute(
                conn,
                "SELECT * FROM agent_memory WHERE api_key_hash = ? AND "
                "project_id = ? ORDER BY id DESC LIMIT ?",
                (api_key_hash, project_id, limit)).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# 3) بروتوكول الثقة والسمعة (Agent Escrow & Reputation)
# ---------------------------------------------------------------------------

def escrow_create(api_key_hash: str, agent_id: str, amount_cents: int) -> dict:
    if int(amount_cents) <= 0:
        raise ValueError("amount_cents must be a positive integer (cents)")
    with _connect() as conn:
        esc_id = _insert_id(
            conn,
            "INSERT INTO escrows (api_key_hash, agent_id, amount_cents, "
            "status, commission_cents, created_at) VALUES (?, ?, ?, 'Pending', 0, ?)",
            (api_key_hash, agent_id, int(amount_cents), _now()))
        return {"escrow_id": esc_id, "agent_id": agent_id,
                "amount_cents": int(amount_cents), "status": "Pending"}


def escrow_release(api_key_hash: str, escrow_id: int) -> dict:
    """حرّر ضماناً معلّقاً: عمولة 1% على المبلغ المحرر (صحيح بالسنت،
    تقريب للأسفل) + نقطة سمعة إيجابية للوكيل. الضمان محاكاة — لا تتحرك
    أموال حقيقية، والعمولة تُسجَّل على الضمان ولا تُخصم من رصيد المفتاح."""
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM escrows WHERE id = ? AND api_key_hash = ?",
            (int(escrow_id), api_key_hash)).fetchone()
        if row is None:
            raise LookupError("escrow not found for this key")
        row = dict(row)
        if row["status"] != "Pending":
            raise ValueError(f"escrow is already {row['status']}")
        commission = int(row["amount_cents"]) * ESCROW_COMMISSION_PERCENT // 100
        _execute(conn,
                 "UPDATE escrows SET status = 'Released', commission_cents = ?, "
                 "released_at = ? WHERE id = ?",
                 (commission, _now(), int(escrow_id)))
        rep = _execute(
            conn,
            "SELECT * FROM reputation WHERE api_key_hash = ? AND agent_id = ?",
            (api_key_hash, row["agent_id"])).fetchone()
        if rep is None:
            _execute(conn,
                     "INSERT INTO reputation (api_key_hash, agent_id, "
                     "positive_points) VALUES (?, ?, 1)",
                     (api_key_hash, row["agent_id"]))
            points = 1
        else:
            points = int(dict(rep)["positive_points"]) + 1
            _execute(conn,
                     "UPDATE reputation SET positive_points = ? "
                     "WHERE api_key_hash = ? AND agent_id = ?",
                     (points, api_key_hash, row["agent_id"]))
        return {"escrow_id": int(escrow_id), "agent_id": row["agent_id"],
                "amount_cents": int(row["amount_cents"]),
                "status": "Released", "commission_cents": commission,
                "commission_percent": ESCROW_COMMISSION_PERCENT,
                "reputation_positive_points": points,
                "note": "Escrow is simulated — no real funds move. The 1% "
                        "commission is recorded on the escrow, not deducted "
                        "from your API balance."}


def escrow_get(api_key_hash: str, escrow_id: int) -> dict | None:
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM escrows WHERE id = ? AND api_key_hash = ?",
            (int(escrow_id), api_key_hash)).fetchone()
        return dict(row) if row else None


# ---------------------------------------------------------------------------
# 4) كاشف المحتوى المزيف (Media Provenance — C2PA)
# ---------------------------------------------------------------------------

def fetch_url_bytes(url: str) -> tuple[bytes | None, str | None]:
    """اجلب URL (http/https فقط) بمهلة 10 ثوانٍ وحد 5MB.
    يرجع (bytes, None) أو (None, رسالة الخطأ)."""
    if not (url.startswith("http://") or url.startswith("https://")):
        return None, "only http:// and https:// URLs are allowed"
    req = urllib.request.Request(url, headers={"User-Agent": "AI-Code-Security-Gate/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
            chunks = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FETCH_BYTES:
                    return None, f"file too large: max {MAX_FETCH_BYTES // (1024 * 1024)}MB"
                chunks.append(chunk)
            return b"".join(chunks), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code} fetching URL"
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        return None, f"could not fetch URL: {e}"


def check_media_bytes(data: bytes) -> dict:
    """افحص بايتات صورة: C2PA/JUMBF فقط تعني «أصيل». بيانات EXIF تُعرض
    كمعلومات فقط — لا تكفي أبداً لإثبات الأصالة لأنها قابلة للتزوير."""
    lowered = data.lower()
    has_c2pa = b"jumbf" in lowered or b"c2pa" in lowered
    exif_info: dict = {}
    issuer = None
    if has_c2pa:
        text = data.decode("utf-8", errors="ignore")
        m = re.search(r'"claim_generator"\s*:\s*"([^"]{1,120})"', text)
        if m:
            issuer = m.group(1)
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            exif = img.getexif()
            tag_map = {0x010F: "make", 0x0110: "model", 0x0131: "software",
                       0x0132: "datetime"}
            for tag_id, name in tag_map.items():
                value = exif.get(tag_id)
                if value:
                    exif_info[name] = str(value)
    except Exception:
        exif_info["note"] = "image could not be parsed for EXIF (unsupported format?)"
    if has_c2pa:
        return {"status": "authentic", "issuer": issuer, "exif": exif_info,
                "note": "C2PA/JUMBF signature found. Authenticity rests on the "
                        "C2PA signature only — EXIF metadata alone is never "
                        "trusted, it is forgeable."}
    return {"status": "unverified", "issuer": None, "exif": exif_info,
            "note": "No C2PA/JUMBF signature found — provenance cannot be "
                    "verified. EXIF data, when present, is shown for "
                    "information only and never counts as proof of authenticity."}


# ---------------------------------------------------------------------------
# 5) أقفال السياق المشترك (Shared Context Locks — DB-backed)
# ---------------------------------------------------------------------------

def acquire_lock(api_key_hash: str, file_path: str, agent_id: str,
                 ttl_seconds: int = LOCK_DEFAULT_TTL_S) -> dict:
    """اطلب قفلاً على مسار ملف: ينجح فقط إن لم يوجد قفل حي أو انتهى
    القفل السابق. نفس الوكيل يعيد تجديد قفله. القفل خاص بالمفتاح."""
    ttl = max(1, min(int(ttl_seconds), LOCK_MAX_TTL_S))
    now = _now()
    expires = (datetime.now(timezone.utc) + timedelta(seconds=ttl)).isoformat()
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM context_locks WHERE api_key_hash = ? AND file_path = ?",
            (api_key_hash, file_path)).fetchone()
        if row is not None:
            row = dict(row)
            if row["expires_at"] > now:
                if row["agent_id"] == agent_id:
                    _execute(conn,
                             "UPDATE context_locks SET expires_at = ? "
                             "WHERE api_key_hash = ? AND file_path = ?",
                             (expires, api_key_hash, file_path))
                    return {"lock_granted": True, "locked_by": agent_id,
                            "file_path": file_path, "expires_at": expires,
                            "note": "lock renewed by its holder"}
                return {"lock_granted": False, "locked_by": row["agent_id"],
                        "file_path": file_path, "expires_at": row["expires_at"],
                        "note": "file is locked by another agent"}
            _execute(conn,
                     "DELETE FROM context_locks WHERE api_key_hash = ? AND file_path = ?",
                     (api_key_hash, file_path))
        _execute(conn,
                 "INSERT INTO context_locks (api_key_hash, file_path, agent_id, "
                 "expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                 (api_key_hash, file_path, agent_id, expires, now))
        return {"lock_granted": True, "locked_by": agent_id,
                "file_path": file_path, "expires_at": expires}


def release_lock(api_key_hash: str, file_path: str, agent_id: str) -> dict:
    """حرّر قفلاً — ينجح فقط للوكيل الذي يملك القفل."""
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM context_locks WHERE api_key_hash = ? AND file_path = ?",
            (api_key_hash, file_path)).fetchone()
        if row is None:
            return {"released": False, "locked_by": None,
                    "file_path": file_path, "note": "no lock exists on this file"}
        row = dict(row)
        if row["agent_id"] != agent_id:
            return {"released": False, "locked_by": row["agent_id"],
                    "file_path": file_path,
                    "note": "only the agent holding the lock can release it"}
        _execute(conn,
                 "DELETE FROM context_locks WHERE api_key_hash = ? AND file_path = ?",
                 (api_key_hash, file_path))
        return {"released": True, "locked_by": agent_id, "file_path": file_path}


# ---------------------------------------------------------------------------
# 6) إثبات السلوك (Provable Agent Behavior — hash-chained)
# ---------------------------------------------------------------------------

def append_proof(api_key_hash: str, action_details: str) -> dict:
    """ولّد إثبات SHA-256 للإجراء: هاش(الإجراء + وقت UTC + nonce عشوائي)،
    مرتبط بهاش الإثبات السابق لنفس المفتاح (سلسلة مثل provenance)."""
    created_at = _now()
    nonce = secrets.token_hex(16)
    with _connect() as conn:
        last = _execute(
            conn,
            "SELECT proof_hash FROM proofs WHERE api_key_hash = ? "
            "ORDER BY id DESC LIMIT 1",
            (api_key_hash,)).fetchone()
        prev_hash = dict(last)["proof_hash"] if last else GENESIS_PREV_HASH
        payload = json.dumps({"action": action_details, "ts": created_at,
                              "nonce": nonce, "prev": prev_hash},
                             sort_keys=True, separators=(",", ":"))
        proof_hash = hashlib.sha256(payload.encode()).hexdigest()
        proof_id = _insert_id(
            conn,
            "INSERT INTO proofs (api_key_hash, action_details, proof_hash, "
            "prev_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (api_key_hash, action_details, proof_hash, prev_hash, created_at))
        return {"proof_id": proof_id, "proof_hash": proof_hash,
                "prev_hash": prev_hash, "timestamp": created_at,
                "action_details": action_details}


# ---------------------------------------------------------------------------
# 7) بوابة الإنفاق والسيطرة (Spend Control)
# ---------------------------------------------------------------------------

def set_budget(api_key_hash: str, agent_id: str, max_limit_cents: int) -> dict:
    if int(max_limit_cents) < 0:
        raise ValueError("max_limit_cents must be >= 0")
    now = _now()
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM budgets WHERE api_key_hash = ? AND agent_id = ?",
            (api_key_hash, agent_id)).fetchone()
        if row is None:
            _execute(conn,
                     "INSERT INTO budgets (api_key_hash, agent_id, "
                     "max_limit_cents, current_spent_cents, updated_at) "
                     "VALUES (?, ?, ?, 0, ?)",
                     (api_key_hash, agent_id, int(max_limit_cents), now))
            spent = 0
        else:
            spent = int(dict(row)["current_spent_cents"])
            _execute(conn,
                     "UPDATE budgets SET max_limit_cents = ?, updated_at = ? "
                     "WHERE api_key_hash = ? AND agent_id = ?",
                     (int(max_limit_cents), now, api_key_hash, agent_id))
        return {"agent_id": agent_id, "max_limit_cents": int(max_limit_cents),
                "current_spent_cents": spent,
                "remaining_budget_cents": int(max_limit_cents) - spent}


def authorize_spend(api_key_hash: str, agent_id: str, amount_cents: int,
                    record: bool) -> dict:
    """تحقق من إنفاق: مسموح iff current_spent + amount <= max_limit.
    record=True (spend) يزيد current_spent؛ False (check) تحقق فقط."""
    if int(amount_cents) <= 0:
        raise ValueError("amount_cents must be a positive integer (cents)")
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM budgets WHERE api_key_hash = ? AND agent_id = ?",
            (api_key_hash, agent_id)).fetchone()
        if row is None:
            return {"authorized": False, "agent_id": agent_id,
                    "amount_cents": int(amount_cents),
                    "max_limit_cents": None, "current_spent_cents": 0,
                    "remaining_budget_cents": None,
                    "reason": "no budget set for this agent — call "
                              "POST /tools/budget first"}
        row = dict(row)
        max_limit = int(row["max_limit_cents"])
        spent = int(row["current_spent_cents"])
        if spent + int(amount_cents) > max_limit:
            return {"authorized": False, "agent_id": agent_id,
                    "amount_cents": int(amount_cents),
                    "max_limit_cents": max_limit, "current_spent_cents": spent,
                    "remaining_budget_cents": max_limit - spent,
                    "reason": "spending would exceed the budget"}
        if record:
            spent += int(amount_cents)
            _execute(conn,
                     "UPDATE budgets SET current_spent_cents = ?, updated_at = ? "
                     "WHERE api_key_hash = ? AND agent_id = ?",
                     (spent, _now(), api_key_hash, agent_id))
        return {"authorized": True, "agent_id": agent_id,
                "amount_cents": int(amount_cents),
                "max_limit_cents": max_limit, "current_spent_cents": spent,
                "remaining_budget_cents": max_limit - spent,
                "recorded": record}


# ---------------------------------------------------------------------------
# 8) اكتشاف الوكلاء غير المرئيين (Shadow Discovery)
# ---------------------------------------------------------------------------

_SECRET_FINDINGS = [
    ("unregistered_api_key", "high", re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}")),
    ("unregistered_api_key", "high", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("unregistered_api_key", "high", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("unregistered_api_key", "high",
     re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("unregistered_api_key", "high", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("unregistered_api_key", "high", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("unregistered_api_key", "high", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
]

_LLM_HOSTS = [
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.cohere.ai", "api.mistral.ai", "api.groq.com", "api.deepseek.com",
    "openrouter.ai", "api.together.xyz", "api.perplexity.ai",
    "api.replicate.com", "api.fireworks.ai", "api.x.ai",
]

_HOST_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(?:[/?#]|$)")
_HOST_ALLOWLIST = {"localhost", "127.0.0.1", "ai-code-security-gate.onrender.com"}


def _mask_secret(match: str) -> str:
    """أخفِ وسط السر في الدليل: أول 4 + … + آخر 4 أحرف فقط."""
    if len(match) <= 10:
        return match[:4] + "…"
    return match[:4] + "…" + match[-4:]


def scan_log_text(log_text: str) -> list[dict]:
    """افحص سجلاً نصياً: مفاتيح API غير مسجلة، اتصالات بنماذج لغوية،
    ومضيفات خارجية غير معروفة. الدليل يُقتص لـ 120 حرفاً، والأسرار
    تُخفى في الدليل نفسه."""
    findings: list[dict] = []
    seen: set = set()
    for kind, severity, pattern in _SECRET_FINDINGS:
        for m in pattern.finditer(log_text):
            evidence = _mask_secret(m.group(0))
            key = (kind, evidence)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"type": kind, "severity": severity,
                             "evidence": evidence[:EVIDENCE_MAX_CHARS],
                             "detail": "API key pattern found in logs — "
                                       "register it or rotate it"})
    for host in _LLM_HOSTS:
        if host in log_text:
            key = ("llm_endpoint", host)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"type": "llm_endpoint", "severity": "high",
                             "evidence": host,
                             "detail": "log shows a call to an LLM provider endpoint"})
    for m in _HOST_RE.finditer(log_text):
        host = m.group(1).lower()
        if host in _HOST_ALLOWLIST or host in _LLM_HOSTS:
            continue
        if any(host == h or host.endswith("." + h) for h in _LLM_HOSTS):
            continue
        key = ("unknown_external_host", host)
        if key in seen:
            continue
        seen.add(key)
        findings.append({"type": "unknown_external_host", "severity": "medium",
                         "evidence": host[:EVIDENCE_MAX_CHARS],
                         "detail": "log shows a call to an external host that is "
                                   "not a known LLM provider"})
    return findings


# ---------------------------------------------------------------------------
# 9) حارس العلامة التجارية (Brand Guard)
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^#?([0-9a-fA-F]{6}|[0-9a-fA-F]{3})$")


def parse_hex(color: str) -> tuple[int, int, int]:
    """حوّل لون hex إلى (R, G, B) — يقبل #RRGGBB و RRGGBB و #RGB."""
    m = _HEX_RE.match((color or "").strip())
    if not m:
        raise ValueError(f"invalid hex color: {color!r}")
    h = m.group(1)
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _rgb_distance(a: tuple[int, int, int], b: tuple[int, int, int]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def brand_check(extracted_colors: list[str], palette: list[str]) -> dict:
    """قارن كل لون مستخرج بلوحة الشركة: مطابق إن كانت المسافة الإقليدية
    في RGB ‏<= 30. النتيجة نسبة توافق 0–100 والألوان المطابقة."""
    palette_rgb = [parse_hex(c) for c in palette]
    matching = []
    for color in extracted_colors:
        rgb = parse_hex(color)
        if any(_rgb_distance(rgb, p) <= 30 for p in palette_rgb):
            matching.append(color)
    total = len(extracted_colors)
    score = round(100 * len(matching) / total) if total else 0
    return {"compliance_score": score, "matching_colors": matching,
            "checked_colors": total, "matched_count": len(matching),
            "palette_size": len(palette)}


def set_palette(api_key_hash: str, colors: list[str]) -> dict:
    normalized = []
    for c in colors:
        r, g, b = parse_hex(c)  # يرفع ValueError عند لون غير صالح
        normalized.append(f"#{r:02X}{g:02X}{b:02X}")
    with _connect() as conn:
        row = _execute(conn,
                       "SELECT 1 FROM brand_palettes WHERE api_key_hash = ?",
                       (api_key_hash,)).fetchone()
        payload = json.dumps(normalized)
        if row is None:
            _execute(conn,
                     "INSERT INTO brand_palettes (api_key_hash, colors, "
                     "updated_at) VALUES (?, ?, ?)",
                     (api_key_hash, payload, _now()))
        else:
            _execute(conn,
                     "UPDATE brand_palettes SET colors = ?, updated_at = ? "
                     "WHERE api_key_hash = ?",
                     (payload, _now(), api_key_hash))
        return {"colors": normalized, "count": len(normalized)}


def get_palette(api_key_hash: str) -> list[str] | None:
    with _connect() as conn:
        row = _execute(conn,
                       "SELECT colors FROM brand_palettes WHERE api_key_hash = ?",
                       (api_key_hash,)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(dict(row)["colors"])
        except (ValueError, TypeError):
            return None


# ---------------------------------------------------------------------------
# سجل الاستخدام (tool_usage)
# ---------------------------------------------------------------------------

def record_usage(api_key_hash: str, tool: str, price_cents: int) -> dict:
    with _connect() as conn:
        usage_id = _insert_id(
            conn,
            "INSERT INTO tool_usage (api_key_hash, tool, price_cents, "
            "created_at) VALUES (?, ?, ?, ?)",
            (api_key_hash, tool, int(price_cents), _now()))
        return {"id": usage_id, "tool": tool, "price_cents": int(price_cents)}


def list_usage(api_key_hash: str, limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM tool_usage WHERE api_key_hash = ? "
            "ORDER BY id DESC LIMIT ?",
            (api_key_hash, limit)).fetchall()
        return [dict(r) for r in rows]
