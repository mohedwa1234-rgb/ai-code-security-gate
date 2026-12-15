"""Billing — الدفع لكل استدعاء بالـ USDC (شبكة Base).
السعر: 5 سنت للفحص الواحد. كل مفتاح يبدأ برصيد مجاني: كل فحص مجاني
يساوي 5 سنت من الرصيد المجاني، ويُصرف أولاً على الفحص والأدوات
وخطوط الأنابيب، ثم يُخصم من الرصيد المدفوع. عرض الإطلاق: كل مفتاح
جديد حتى 31 ديسمبر 2026 يحصل على 200 فحص مجاني (10$) بدل 20؛
بعدها يعود الجديد إلى 20. دورات الإصلاح (25 سنت/ملف) مدفوعة دائماً
ولا تستهلك المجاني.

التخزين: Postgres عندما يتوفر DATABASE_URL (مثل Neon — مجاني ودائم)،
وإلا SQLite محلي (billing.db) للتطوير والاختبار. كل SQL مكتوب بصيغة
واحدة (`?` للمعاملات) ويُترجم إلى `%s` لـ Postgres في `_execute`.

التدفق:
  1. المالك ينشئ مفتاح API للعميل (CLI أو POST /billing/key بمفتاح الأدمن).
     أو يشتري العميل مفتاحه ذاتياً: يرسل USDC ثم يستدعي POST /billing/buy
     مع {tx_hash} — نتحقق من التحويل وننشئ له مفتاحاً مشحوناً فوراً
     (نفس المعاملة لا تُحتسب مرتين — لا لشحنة ولا لشراء).
     أو يستخدم أحد المفاتيح المجانية المشتركة الخمسة (GET
     /billing/shared-keys): ظاهرة للجميع على الصفحة الرئيسية، كل واحد
     200 فحص تتجدد كل 24 ساعة بلا تراكم — بلا إيميل وبلا تسجيل.
     المفاتيح المجانية بالبريد (POST /billing/key/free) أُلغيت: أي
     بريد وهمي كان يأخذ مفتاحاً، فاستُبدلت بالمشتركة.
  2. العميل يرسل USDC على شبكة Base إلى محفظة المالك (RECEIVING_WALLET).
  3. العميل يستدعي POST /billing/topup مع {api_key, tx_hash} — نتحقق من
     التحويل على السلسلة عبر RPC عام، ونضيف الرصيد.
  4. كل فحص (REST أو MCP) يخصم 5 سنت من الرصيد بعد استنفاد المجاني؛
     عند نفاد الرصيد يرجع 402 مع تعليمات الدفع.

المفاتيح تُخزَّن مجزّأة (SHA-256) فقط.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

PRICE_PER_SCAN_CENTS = int(os.environ.get("PRICE_PER_SCAN_CENTS", "5"))
FREE_SCANS_PER_KEY = int(os.environ.get("FREE_SCANS_PER_KEY", "20"))
MIN_TOPUP_CENTS = int(os.environ.get("MIN_TOPUP_CENTS", "100"))  # $1

# عرض الإطلاق: كل مفتاح جديد حتى نهاية 2026-12-31 (ضمناً، بتوقيت UTC)
# يحصل على PROMO_FREE_SCANS بدل FREE_SCANS_PER_KEY. المفاتيح الموجودة
# تحتفظ بقيمتها المسجلة وقت إنشائها؛ الإنهاء/التمديد بتغيير واحد هنا
# (أو عبر PROMO_FREE_SCANS / PROMO_END_DATE في البيئة).
PROMO_FREE_SCANS = int(os.environ.get("PROMO_FREE_SCANS", "200"))


def _parse_promo_end(raw: str):
    from datetime import date
    try:
        return date.fromisoformat(raw.strip())
    except (ValueError, AttributeError):
        return date(2026, 12, 31)


PROMO_END = _parse_promo_end(os.environ.get("PROMO_END_DATE", "2026-12-31"))


def _promo_active() -> bool:
    """هل ما زال عرض الإطلاق سارياً (اليوم بتوقيت UTC <= نهاية العرض)؟"""
    return datetime.now(timezone.utc).date() <= PROMO_END


def new_key_free_scans() -> int:
    """عدد الفحوصات المجانية لمفتاح جديد يُنشأ الآن."""
    return PROMO_FREE_SCANS if _promo_active() else FREE_SCANS_PER_KEY


# المفتاح المجاني الذاتي: مفتاح واحد لكل بريد إلكتروني، وبحد أقصى
# FREE_KEYS_PER_IP_PER_DAY مفاتيح مجانية يومياً من الشبكة الواحدة.
FREE_KEYS_PER_IP_PER_DAY = int(os.environ.get("FREE_KEYS_PER_IP_PER_DAY", "5"))

# المفاتيح المجانية المشتركة: 5 مفاتيح ثابتة ظاهرة للجميع على الصفحة
# الرئيسية — عامة بالتصميم (PUBLIC BY DESIGN). قيمها نصاً صريحاً هنا
# لأن الصفحة تعرضها لأي زائر لينسخها؛ لا تُعامل كأسرار ولا تُدوَّر
# إلا بقرار صريح من المالك. كل مفتاح 200 فحص تتجدد كل 24 ساعة
# (بلا تراكم: ما لا يُصرف يضيع عند التجديد).
SHARED_FREE_SCANS = 200
SHARED_FREE_WINDOW_HOURS = 24
SHARED_FREE_NAMES = ("shared-01", "shared-02", "shared-03",
                     "shared-04", "shared-05")
SHARED_FREE_KEYS = (
    "sk-gate-shared-BiRKYt9B3fuKar6RzLkFXoZhsUmhErSp",
    "sk-gate-shared-hrmNlVVqQcWsfw77A5IlJy9QdkhBoQ5s",
    "sk-gate-shared-IAK71zyWZJTOvM0emrqz3aaTPey5RrWg",
    "sk-gate-shared-6lBsLyXIn77KTLagMcpd14T11r6ZSAKo",
    "sk-gate-shared-ViB5Hw3aW3_73uY8M1sE1OzbW1Kytzpf",
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


class InvalidEmail(Exception):
    """بريد إلكتروني غير صالح لنموذج المفتاح المجاني."""


class FreeKeyLimit(Exception):
    """تجاوز حد المفاتيح المجانية (بريد مستخدَم أو سقف الشبكة اليومي)."""

BASE_RPC_URL = os.environ.get("BASE_RPC_URL", "https://mainnet.base.org")
BASE_CHAIN_ID = 8453
USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bd029029"  # USDC on Base (6 decimals)
# keccak("Transfer(address,address,uint256)")
TRANSFER_SIG = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


class InsufficientBalance(Exception):
    def __init__(self, balance_cents: int, free_scans_left: int):
        super().__init__("insufficient balance")
        self.balance_cents = balance_cents
        self.free_scans_left = free_scans_left


class InvalidKey(Exception):
    pass


def _backend() -> str:
    """'pg' عندما يتوفر DATABASE_URL (Neon)، وإلا 'sqlite' محلي."""
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "BILLING_DB", Path(__file__).resolve().parent.parent / "billing.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY,
    key_hash TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    balance_cents INTEGER NOT NULL DEFAULT 0,
    free_scans_used INTEGER NOT NULL DEFAULT 0,
    free_scans_total INTEGER NOT NULL DEFAULT 20,
    free_cents_used INTEGER NOT NULL DEFAULT 0,
    is_shared INTEGER NOT NULL DEFAULT 0,
    free_period_start TEXT
);
CREATE TABLE IF NOT EXISTS usage_log (
    id INTEGER PRIMARY KEY,
    key_id INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    charged_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS topups (
    tx_hash TEXT PRIMARY KEY,
    key_id INTEGER NOT NULL,
    amount_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS free_key_claims (
    email_hash TEXT PRIMARY KEY,
    ip_hash TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    claim_day TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory_ward_pool (
    day TEXT PRIMARY KEY,
    used INTEGER NOT NULL DEFAULT 0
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
        _migrate_pg(conn)
        return conn
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.executescript(_SQLITE_DDL)
    _migrate_sqlite(conn)
    return conn


def _migrate_sqlite(conn):
    """أضف عمودي العرض لقاعدة موجودة (CREATE TABLE IF NOT EXISTS لا
    يضيف أعمدة لجدول قائم). القيم الافتراضية تحفظ سلوك المفاتيح
    القديمة: مجموع مجاني 20، ولا سنتات مجانية مستهلكة بعد."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(api_keys)")}
    if "free_scans_total" not in cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN "
                     "free_scans_total INTEGER NOT NULL DEFAULT 20")
    if "free_cents_used" not in cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN "
                     "free_cents_used INTEGER NOT NULL DEFAULT 0")
    if "is_shared" not in cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN "
                     "is_shared INTEGER NOT NULL DEFAULT 0")
    if "free_period_start" not in cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN "
                     "free_period_start TEXT")
    conn.commit()


def _migrate_pg(conn):
    """نفس ترحيل SQLite لقاعدة Postgres (Neon)."""
    with conn.cursor() as cur:
        cur.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS "
                    "free_scans_total INTEGER NOT NULL DEFAULT 20")
        cur.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS "
                    "free_cents_used INTEGER NOT NULL DEFAULT 0")
        cur.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS "
                    "is_shared INTEGER NOT NULL DEFAULT 0")
        cur.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS "
                    "free_period_start TEXT")
    conn.commit()


def _execute(conn, sql, params=()):
    """نفّذ SQL على أي قاعدة — يترجم `?` إلى `%s` لـ Postgres."""
    if _backend() == "pg":
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(name: str) -> tuple[str, int]:
    """أنشئ مفتاحاً جديداً — يرجع (المفتاح الكامل، المعرّف). المفتاح الكامل
    يظهر مرة واحدة فقط هنا؛ في القاعدة يُحفظ مجزّأً. مجموع الفحوصات
    المجانية يُسجَّل وقت الإنشاء (200 أثناء عرض الإطلاق، 20 بعده) فلا
    يتغير لاحقاً بتغيير العرض."""
    key = "sk-gate-" + secrets.token_urlsafe(24)
    total = new_key_free_scans()
    with _connect() as conn:
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO api_keys (key_hash, name, created_at, free_scans_total) "
                "VALUES (?, ?, ?, ?) RETURNING id",
                (_hash_key(key), name, _now(), total))
            key_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO api_keys (key_hash, name, created_at, free_scans_total) "
                "VALUES (?, ?, ?, ?)",
                (_hash_key(key), name, _now(), total))
            key_id = cur.lastrowid
        return key, key_id


def create_free_key(email: str, name: str | None,
                    ip_hash: str = "") -> dict:
    """(إرث — مسار POST /billing/key/free أُلغي ويرجع 410.) أنشئ مفتاحاً
    مجانياً بالبريد — تُبقي الدالة للاختبارات كمساعد تأسيسي فقط.
    الحماية الأصلية: مفتاح واحد لكل بريد إلكتروني، وبحد أقصى
    FREE_KEYS_PER_IP_PER_DAY مفاتيح مجانية يومياً من الشبكة الواحدة."""
    email_norm = (email or "").strip().lower()
    if not email_norm or len(email_norm) > 254 or not _EMAIL_RE.match(email_norm):
        raise InvalidEmail()
    email_hash = hashlib.sha256(email_norm.encode()).hexdigest()
    day = datetime.now(timezone.utc).date().isoformat()
    display_name = (name or "").strip() or email_norm.split("@")[0]
    key = "sk-gate-" + secrets.token_urlsafe(24)
    total = new_key_free_scans()
    with _connect() as conn:
        if _execute(conn, "SELECT 1 FROM free_key_claims WHERE email_hash = ?",
                    (email_hash,)).fetchone():
            raise FreeKeyLimit()
        row = _execute(
            conn,
            "SELECT COUNT(*) AS n FROM free_key_claims "
            "WHERE ip_hash = ? AND claim_day = ?",
            (ip_hash, day)).fetchone()
        if (dict(row)["n"] if row else 0) >= FREE_KEYS_PER_IP_PER_DAY:
            raise FreeKeyLimit()
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO api_keys (key_hash, name, created_at, free_scans_total) "
                "VALUES (?, ?, ?, ?) RETURNING id",
                (_hash_key(key), display_name, _now(), total))
            key_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO api_keys (key_hash, name, created_at, free_scans_total) "
                "VALUES (?, ?, ?, ?)",
                (_hash_key(key), display_name, _now(), total))
            key_id = cur.lastrowid
        try:
            _execute(
                conn,
                "INSERT INTO free_key_claims (email_hash, ip_hash, key_id, "
                "claim_day, created_at) VALUES (?, ?, ?, ?, ?)",
                (email_hash, ip_hash, key_id, day, _now()))
        except Exception:
            # سباق متزامن على البريد نفسه: القيد الفريد يمنع المفتاح الثاني.
            raise FreeKeyLimit()
        new_row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                           (key_id,)).fetchone()
        info = balance_info(dict(new_row))
    return {"api_key": key, "key_id": key_id, "name": display_name, **info}


def verify_key(key: str) -> dict | None:
    """تحقق من مفتاح — يرجع صف المفتاح أو None."""
    if not key:
        return None
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE key_hash = ?",
                       (_hash_key(key.strip()),)).fetchone()
        if row is None:
            return None
        return _maybe_reset_shared(conn, dict(row))


def _maybe_reset_shared(conn, row: dict) -> dict:
    """إن كان المفتاح مشتركاً وانقضت نافذة الـ 24 ساعة (أو لم تُسجَّل
    بداية نافذة بعد): صفّر العدّادات وابدأ نافذة جديدة، وأعد الصف
    الطازج. بلا تراكم بالبناء: الصفّرة تعيد المجموع إلى 200 دائماً.
    مفتاح غير مشترك أو نافذة سارية: يرجع الصف كما هو بلا كتابة."""
    if not row.get("is_shared"):
        return row
    start_raw = row.get("free_period_start")
    now = datetime.now(timezone.utc)
    reset = True
    if start_raw:
        try:
            start = datetime.fromisoformat(start_raw)
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            reset = ((now - start).total_seconds()
                     >= SHARED_FREE_WINDOW_HOURS * 3600)
        except ValueError:
            reset = True
    if not reset:
        return row
    _execute(conn, "UPDATE api_keys SET free_scans_used = 0, "
                   "free_cents_used = 0, free_period_start = ? WHERE id = ?",
             (_now(), row["id"]))
    fresh = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                     (row["id"],)).fetchone()
    return dict(fresh) if fresh else row


def shared_resets_at(row: dict) -> str | None:
    """متى تنتهي النافذة الحالية لمفتاح مشترك (بدايتها + 24 ساعة)."""
    start_raw = row.get("free_period_start")
    if not start_raw:
        return None
    try:
        start = datetime.fromisoformat(start_raw)
    except ValueError:
        return None
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    return (start + timedelta(hours=SHARED_FREE_WINDOW_HOURS)).isoformat()


def ensure_shared_keys() -> list[dict]:
    """أنشئ المفاتيح المشتركة الخمسة إن غاب أحدها — آمنة للتكرار
    (idempotent): تُدخل فقط الأسماء الغائبة، ولا تلمس الموجود. تُستدعى
    عند بدء التطبيق وعند طلب GET /billing/shared-keys."""
    created = []
    with _connect() as conn:
        for name, key in zip(SHARED_FREE_NAMES, SHARED_FREE_KEYS):
            row = _execute(conn, "SELECT id FROM api_keys WHERE name = ?",
                           (name,)).fetchone()
            if row:
                continue
            params = (_hash_key(key), name, _now(), SHARED_FREE_SCANS, _now())
            if _backend() == "pg":
                cur = _execute(
                    conn,
                    "INSERT INTO api_keys (key_hash, name, created_at, "
                    "free_scans_total, is_shared, free_period_start) "
                    "VALUES (?, ?, ?, ?, 1, ?) RETURNING id", params)
                key_id = cur.fetchone()["id"]
            else:
                cur = _execute(
                    conn,
                    "INSERT INTO api_keys (key_hash, name, created_at, "
                    "free_scans_total, is_shared, free_period_start) "
                    "VALUES (?, ?, ?, ?, 1, ?)", params)
                key_id = cur.lastrowid
            created.append({"id": key_id, "name": name})
    return created


def list_shared_keys() -> list[dict]:
    """المفاتيح المشتركة الخمسة بصفوفها الكاملة، بعد أي تجديد مستحق
    لنافذتها — بالترتيب الثابت shared-01..shared-05."""
    ensure_shared_keys()
    by_name = dict(zip(SHARED_FREE_NAMES, SHARED_FREE_KEYS))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM api_keys WHERE is_shared = 1 ORDER BY id").fetchall()
        out = []
        for r in rows:
            row = _maybe_reset_shared(conn, dict(r))
            if row["name"] in by_name:
                out.append(row)
        out.sort(key=lambda r: SHARED_FREE_NAMES.index(r["name"]))
        return out


# ---- رصيد MemoryWard التجريبي المشترك ----
# تجربة مستضافة مجانية: فحصان/يوم لكل مستخدم (حد IP في api.py)
# ضمن سقف رصيد مشترك لكل المستخدمين معاً (500 فحص يومياً
# افتراضياً)، يتجدد عند منتصف الليل UTC، بلا تراكم. يُحفظ
# العدّاد فقط (يوم + عدد) — حمولات الفحص ونتائجها لا تُحفظ أبداً.

MEMORY_WARD_POOL_DAILY = int(os.environ.get("MEMORY_WARD_POOL_DAILY", "500"))
MEMORY_WARD_PRICE_CENTS = int(os.environ.get("MEMORY_WARD_PRICE_CENTS", "200"))


def _pool_day(now: datetime | None = None) -> tuple[str, str]:
    """(يوم UTC الحالي ISO، لحظة التجديد التالية ISO)."""
    now = now or datetime.now(timezone.utc)
    day = now.date()
    resets = datetime(day.year, day.month, day.day,
                      tzinfo=timezone.utc) + timedelta(days=1)
    return day.isoformat(), resets.isoformat()


def memory_ward_pool_status(now: datetime | None = None) -> dict:
    """حالة رصيد اليوم المشترك — قراءة فقط، بلا أي كتابة."""
    day, resets_at = _pool_day(now)
    with _connect() as conn:
        row = _execute(conn, "SELECT used FROM memory_ward_pool "
                             "WHERE day = ?", (day,)).fetchone()
    used = int(row["used"]) if row else 0
    return {"pool_size": MEMORY_WARD_POOL_DAILY, "used_today": used,
            "remaining": max(0, MEMORY_WARD_POOL_DAILY - used),
            "resets_at": resets_at, "day_utc": day}


def claim_memory_ward_scan(now: datetime | None = None) -> dict | None:
    """احجز فحصاً واحداً من رصيد اليوم المشترك ذرّياً. يرجع حالة
    الرصيد بعد الحجز، أو None عند نفاد رصيد اليوم. الزيادة مشروطة
    بالسقف داخل SQL نفسه فلا يتجاوز الرصيد حدّه تحت التزامن."""
    day, resets_at = _pool_day(now)
    with _connect() as conn:
        _execute(conn, "INSERT INTO memory_ward_pool (day, used) "
                       "VALUES (?, 0) ON CONFLICT(day) DO NOTHING", (day,))
        row = _execute(
            conn,
            "UPDATE memory_ward_pool SET used = used + 1 "
            "WHERE day = ? AND used < ? RETURNING used",
            (day, MEMORY_WARD_POOL_DAILY)).fetchone()
    if row is None:
        return None
    used = int(row["used"])
    return {"pool_size": MEMORY_WARD_POOL_DAILY, "used_today": used,
            "remaining": max(0, MEMORY_WARD_POOL_DAILY - used),
            "resets_at": resets_at, "day_utc": day}


def list_keys() -> list[dict]:
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT id, name, created_at, balance_cents, free_scans_used, "
            "free_scans_total, free_cents_used "
            "FROM api_keys ORDER BY id").fetchall()
        return [dict(r) for r in rows]


def get_key_by_id(key_id: int) -> dict | None:
    """صف مفتاح بمعرّفه الرقمي — يستخدمه خادم OAuth لربط رمز وصول
    بمفتاح (الرمز نفسه لا يحمل المفتاح الخام أبداً)."""
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        return dict(row) if row else None


def free_pool_cents(key_row: dict) -> int:
    """قيمة الرصيد المجاني الكلية بالسنت: كل فحص مجاني يساوي سعر فحص."""
    total = key_row.get("free_scans_total") or FREE_SCANS_PER_KEY
    return total * PRICE_PER_SCAN_CENTS


def free_used_cents(key_row: dict) -> int:
    """ما استُهلك من الرصيد المجاني بالسنت: فحوصات (كل واحد بسعر فحص)
    + سنتات أدوات/خطوط أنابيب."""
    return (key_row.get("free_scans_used", 0) * PRICE_PER_SCAN_CENTS
            + key_row.get("free_cents_used", 0))


def free_left_cents(key_row: dict) -> int:
    """ما بقي من الرصيد المجاني بالسنت."""
    return max(0, free_pool_cents(key_row) - free_used_cents(key_row))


def free_scans_left(key_row: dict) -> int:
    """الفحوصات المجانية المتبقية (بالتقريب لأسفل — سنتات الأدوات
    المتبقية دون سعر فحص كامل لا تصنع فحصاً)."""
    return free_left_cents(key_row) // PRICE_PER_SCAN_CENTS


def balance_info(key_row: dict) -> dict:
    return {
        "balance_cents": key_row["balance_cents"],
        "balance_usd": key_row["balance_cents"] / 100,
        "free_scans_left": free_scans_left(key_row),
        "free_scans_total": key_row.get("free_scans_total") or FREE_SCANS_PER_KEY,
        "free_cents_left": free_left_cents(key_row),
        "price_cents": PRICE_PER_SCAN_CENTS,
    }


def credit(key_id: int, cents: int) -> dict:
    """أضف رصيداً لمفتاح — يرجع معلومات الرصيد الجديدة."""
    with _connect() as conn:
        _execute(conn, "UPDATE api_keys SET balance_cents = balance_cents + ? "
                       "WHERE id = ?", (cents, key_id))
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        return balance_info(dict(row))


def charge(key_id: int, endpoint: str = "scan") -> dict:
    """اخصم فحصاً واحداً (5 سنت): من الرصيد المجاني أولاً، ثم من الرصيد
    المدفوع. يرفع InsufficientBalance عند نفاد المجاني والرصيد."""
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        row = _maybe_reset_shared(conn, dict(row))
        if free_left_cents(row) >= PRICE_PER_SCAN_CENTS:
            _execute(conn, "UPDATE api_keys SET free_scans_used = free_scans_used + 1 "
                           "WHERE id = ?", (key_id,))
            charged = 0
        elif row["balance_cents"] >= PRICE_PER_SCAN_CENTS:
            _execute(conn, "UPDATE api_keys SET balance_cents = balance_cents - ? "
                           "WHERE id = ?", (PRICE_PER_SCAN_CENTS, key_id))
            charged = PRICE_PER_SCAN_CENTS
        else:
            raise InsufficientBalance(
                row["balance_cents"], free_scans_left(row))
        _execute(conn, "INSERT INTO usage_log (key_id, endpoint, charged_cents, created_at) "
                       "VALUES (?, ?, ?, ?)", (key_id, endpoint, charged, _now()))
        new_row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                           (key_id,)).fetchone()
        info = balance_info(dict(new_row))
        info["charged_cents"] = charged
        return info


def charge_tool(key_id: int, cents: int, endpoint: str = "tool") -> dict:
    """اخصم استدعاء أداة أو خط أنابيب بسعره بالسنت: من الرصيد المجاني
    أولاً (كل فحص مجاني يساوي 5 سنت)، ثم من الرصيد المدفوع. الشرط
    كلٌّ أو لا شيء: إن لم يكفِ المجاني وحده لتغطية السعر كاملاً،
    يُخصم من الرصيد المدفوع (لا يُقسَّم الاستدعاء بينهما). يرفع
    InsufficientBalance عند عدم كفاية الاثنين معاً. دورات الإصلاح
    لا تمر من هنا أبداً — هي مدفوعة دائماً عبر charge_cents."""
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        row = _maybe_reset_shared(conn, dict(row))
        if free_left_cents(row) >= cents:
            _execute(conn, "UPDATE api_keys SET free_cents_used = free_cents_used + ? "
                           "WHERE id = ?", (cents, key_id))
            charged = 0
        elif row["balance_cents"] >= cents:
            _execute(conn, "UPDATE api_keys SET balance_cents = balance_cents - ? "
                           "WHERE id = ?", (cents, key_id))
            charged = cents
        else:
            raise InsufficientBalance(
                row["balance_cents"], free_scans_left(row))
        _execute(conn, "INSERT INTO usage_log (key_id, endpoint, charged_cents, created_at) "
                       "VALUES (?, ?, ?, ?)", (key_id, endpoint, charged, _now()))
        new_row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                           (key_id,)).fetchone()
        info = balance_info(dict(new_row))
        info["charged_cents"] = charged
        return info


def charge_cents(key_id: int, cents: int, endpoint: str = "fix") -> dict:
    """اخصم مبلغاً محدداً بالسنت من الرصيد المدفوع فقط (لدورة أمان
    مكتملة مثلاً: 25 سنت لكل ملف أكمل الدورة فعلاً). لا يستهلك الرصيد
    المجاني أبداً — الدورة مدفوعة دائماً، حتى أثناء عرض الإطلاق (العرض
    يغطي الفحص والأدوات وخطوط الأنابيب فقط). يرفع InsufficientBalance
    عند عدم كفاية الرصيد."""
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        row = dict(row)
        if row["balance_cents"] < cents:
            raise InsufficientBalance(
                row["balance_cents"], free_scans_left(row))
        _execute(conn, "UPDATE api_keys SET balance_cents = balance_cents - ? "
                       "WHERE id = ?", (cents, key_id))
        _execute(conn, "INSERT INTO usage_log (key_id, endpoint, charged_cents, created_at) "
                       "VALUES (?, ?, ?, ?)", (key_id, endpoint, cents, _now()))
        new_row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                           (key_id,)).fetchone()
        info = balance_info(dict(new_row))
        info["charged_cents"] = cents
        return info


def receiving_wallet() -> str:
    return os.environ.get("RECEIVING_WALLET", "").strip()


def _pay_block() -> dict:
    """كتلة تعليمات الدفع بـ USDC على Base — مشتركة بين رسائل 402."""
    wallet = receiving_wallet()
    return {
        "network": "Base",
        "chain_id": BASE_CHAIN_ID,
        "token": "USDC",
        "token_contract": USDC_BASE,
        "pay_to": wallet or None,
        "wallet_configured": bool(wallet),
        "min_topup_cents": MIN_TOPUP_CENTS,
        "how_to_topup": ("Send USDC on Base to the pay_to address, then call "
                         "POST /billing/topup with {api_key, tx_hash}. "
                         "No key yet? Pay first, then POST /billing/buy with "
                         "{tx_hash} to get a key automatically."),
        "topup_endpoint": "/billing/topup",
    }


# خطط الاشتراك المعلنة (كتالوج Paddle جاهز؛ الدفع بالبطاقة لم يُفعَّل بعد
# بانتظار إكمال التحقق — لا ندّعي أنه يعمل). الشحن المتاح اليوم هو USDC.
SUBSCRIPTION_PLANS = (
    {"name": "Starter", "price_usd_month": 10, "price_usd_year": 100,
     "trial_days": 7},
    {"name": "Pro", "price_usd_month": 40, "price_usd_year": 400,
     "trial_days": 7},
    {"name": "Advanced", "price_usd_month": 120, "price_usd_year": 1200,
     "trial_days": 7},
)
RECOMMENDED_TOPUP_USD = 10
PRICING_URL = "https://ai-code-security-gate.onrender.com/#pricing"


def upgrade_block() -> dict:
    """كتلة التحويل في رسائل 402: الشحن الموصى به + خطط الاشتراك.

    صادقة عن الحالة: شحن USDC يعمل اليوم ($10 = 200 فحص بسعر 5 سنت)،
    وخطط الاشتراك بالبطاقة معلنة بأسعارها وتجربتها لكن دفعها لم يُفعَّل بعد.
    """
    scans = (RECOMMENDED_TOPUP_USD * 100) // PRICE_PER_SCAN_CENTS
    return {
        "recommended_topup": {
            "usd": RECOMMENDED_TOPUP_USD,
            "scans": scans,
            "how": ("Top up $10 in USDC on Base (see pay block) for "
                    f"{scans} scans at ${PRICE_PER_SCAN_CENTS / 100:.2f} "
                    "per scan. Minimum top-up is $1."),
        },
        "subscription_plans": [dict(plan) for plan in SUBSCRIPTION_PLANS],
        "subscription_note": ("Card subscription checkout is opening soon; "
                              "USDC top-up above works today."),
        "pricing_url": PRICING_URL,
    }


def payment_instructions(balance_cents: int = 0, free_scans_left: int = 0) -> dict:
    return {
        "error": "insufficient_balance",
        "message": ("No free scans left and balance is too low — top up "
                    "$10 in USDC for 200 scans to continue, or see the "
                    "subscription plans (Starter $10/mo, Pro $40/mo, "
                    "Advanced $120/mo, 7-day trial) at " + PRICING_URL),
        "price_cents": PRICE_PER_SCAN_CENTS,
        "price_usd": PRICE_PER_SCAN_CENTS / 100,
        "balance_cents": balance_cents,
        "free_scans_left": free_scans_left,
        "pay": _pay_block(),
        "upgrade": upgrade_block(),
    }


def tool_payment_instructions(tool_name: str, price_cents: int,
                              balance_cents: int = 0,
                              free_cents_left: int = 0) -> dict:
    """رسالة 402 الخاصة بالأدوات: تسمّي الأداة وسعرها بالسنت ورصيد
    المفتاح المدفوع وما بقي من رصيده المجاني (الفحوصات المجانية
    تُصرف أولاً على الأدوات أيضاً — كل فحص مجاني يساوي 5 سنت)."""
    return {
        "error": "insufficient_balance",
        "tool": tool_name,
        "message": (f"This tool ({tool_name}) costs {price_cents}¢ — your "
                    f"balance is {balance_cents}¢ and your free credit left "
                    f"is {free_cents_left}¢. Top up $10 in USDC for 200 "
                    "scans to continue, or see the subscription plans "
                    "(Starter $10/mo, Pro $40/mo, Advanced $120/mo, "
                    "7-day trial) at " + PRICING_URL),
        "price_cents": price_cents,
        "price_usd": price_cents / 100,
        "balance_cents": balance_cents,
        "free_cents_left": free_cents_left,
        "pay": _pay_block(),
        "upgrade": upgrade_block(),
    }


def _rpc(method: str, params: list) -> dict | None:
    body = json.dumps(
        {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).encode()
    req = urllib.request.Request(
        BASE_RPC_URL, data=body, headers={"Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read())
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None


def verify_usdc_topup(tx_hash: str) -> dict:
    """تحقق من تحويل USDC على Base: يرجع {ok, amount_cents} أو {ok: False, error}."""
    wallet = receiving_wallet()
    if not wallet:
        return {"ok": False, "error": "receiving wallet is not configured (RECEIVING_WALLET)"}
    tx_hash = (tx_hash or "").strip().lower()
    if not (tx_hash.startswith("0x") and len(tx_hash) == 66):
        return {"ok": False, "error": "invalid tx_hash format"}
    data = _rpc("eth_getTransactionReceipt", [tx_hash])
    receipt = (data or {}).get("result")
    if receipt is None:
        return {"ok": False, "error": "transaction not found or RPC unreachable — try again shortly"}
    if receipt.get("status") != "0x1":
        return {"ok": False, "error": "transaction failed on-chain"}
    padded_wallet = "0x000000000000000000000000" + wallet.lower()[2:]
    total_usdc = 0
    for log in receipt.get("logs", []) or []:
        topics = [t.lower() for t in (log.get("topics") or [])]
        if (log.get("address", "").lower() == USDC_BASE
                and len(topics) >= 3
                and topics[0] == TRANSFER_SIG
                and topics[2] == padded_wallet):
            try:
                total_usdc += int(log.get("data", "0x0"), 16)
            except ValueError:
                pass
    if total_usdc <= 0:
        return {"ok": False,
                "error": "no USDC transfer to the receiving wallet found in this transaction"}
    amount_cents = total_usdc * 100 // 10**6  # USDC has 6 decimals
    return {"ok": True, "amount_cents": amount_cents}


def apply_topup(key_id: int, tx_hash: str) -> dict:
    """تحقق من التحويل وأضف الرصيد — يرفض التكرار والمبالغ دون الحد الأدنى."""
    tx_hash = (tx_hash or "").strip().lower()
    with _connect() as conn:
        used = _execute(conn, "SELECT 1 FROM topups WHERE tx_hash = ?",
                        (tx_hash,)).fetchone()
        if used:
            return {"ok": False, "error": "this transaction was already credited"}
    result = verify_usdc_topup(tx_hash)
    if not result.get("ok"):
        return result
    amount = result["amount_cents"]
    if amount < MIN_TOPUP_CENTS:
        return {"ok": False,
                "error": f"top-up below minimum ({MIN_TOPUP_CENTS} cents = "
                         f"${MIN_TOPUP_CENTS / 100:.2f})"}
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                       (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        _execute(conn, "INSERT INTO topups (tx_hash, key_id, amount_cents, created_at) "
                       "VALUES (?, ?, ?, ?)", (tx_hash, key_id, amount, _now()))
        _execute(conn, "UPDATE api_keys SET balance_cents = balance_cents + ? "
                       "WHERE id = ?", (amount, key_id))
        new_row = _execute(conn, "SELECT * FROM api_keys WHERE id = ?",
                           (key_id,)).fetchone()
    info = balance_info(dict(new_row))
    info["ok"] = True
    info["credited_cents"] = amount
    return info


def apply_purchase(tx_hash: str, name: str | None = None) -> dict:
    """اشترِ مفتاحاً جديداً بالدفع: تحقق من التحويل على السلسلة، أنشئ
    مفتاحاً، واشحنه بالمبلغ — ويرجع المفتاح الكامل مرة واحدة.
    نفس المعاملة لا تُحتسب مرتين أبداً: جدول topups مشترك مع
    apply_topup، فمعاملة واحدة لا يمكن أن تموّل شحنة وشراءً معاً."""
    tx_hash = (tx_hash or "").strip().lower()
    with _connect() as conn:
        used = _execute(conn, "SELECT 1 FROM topups WHERE tx_hash = ?",
                        (tx_hash,)).fetchone()
        if used:
            return {"ok": False, "error": "this transaction was already credited"}
    result = verify_usdc_topup(tx_hash)
    if not result.get("ok"):
        return result
    amount = result["amount_cents"]
    if amount < MIN_TOPUP_CENTS:
        return {"ok": False,
                "error": f"top-up below minimum ({MIN_TOPUP_CENTS} cents = "
                         f"${MIN_TOPUP_CENTS / 100:.2f})"}
    buyer = (name or "").strip() or "buyer"
    key, key_id = create_key(buyer)
    with _connect() as conn:
        _execute(conn, "INSERT INTO topups (tx_hash, key_id, amount_cents, created_at) "
                       "VALUES (?, ?, ?, ?)", (tx_hash, key_id, amount, _now()))
    info = credit(key_id, amount)
    return {"ok": True, "api_key": key, "key_id": key_id, "name": buyer,
            "amount_cents": amount, "credited_cents": amount, **info}
