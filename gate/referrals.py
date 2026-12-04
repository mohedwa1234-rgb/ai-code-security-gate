"""Referrals — برنامج الإحالة: عمولة 30% لمدة 12 شهراً.

كل شريك (influencer) له رمز (code) ورابط إحالة خاص:
  https://ai-code-security-gate.onrender.com/?ref=CODE
ويمكنه استخراج روابط موسومة (tagged links) — رابط جديد فريد لكل قناة:
  https://ai-code-security-gate.onrender.com/?ref=CODE&l=TOKEN
كل استخراج يعطي رمزاً (token) جديداً مختلفاً، حتى لنفس الوسم. صفحة
الهبوط تقرأ ?ref= و ?l= من الرابط وتحفظهما في localStorage، ونموذج
الشراء يرسلهما مع طلب POST /billing/buy؛ وPOST /billing/topup يقبل
`ref` و `link_token` أيضاً. كل إحالة تُسجَّل في referral_attributions
(إنشاء مفتاح / دفعة) مع الرمز والوسم والحالة، فتظهر في الإحصاءات
مفصّلة لكل رابط: مَن جاء، ومَن دفع، ومَن بانتظار الدفع.

قاعدة العمولة: 30% من كل مبلغ يدفعه عميل مُحال (شراء أو شحنة)، تُحتسب
بالسنت الصحيح (تقريب للأسفل) — فقط على المدفوعات خلال أول 12 شهراً من
إنشاء مفتاح العميل المُحال. بعد 12 شهراً يُسجَّل الحدث بعمولة 0 (سجل
تدقيق، بلا عمولة). الدفع للشريك شهرياً بـ USDC ويُسجَّل برقم العملية.

التخزين: نفس قاعدة الفوترة (Postgres عند DATABASE_URL، وإلا SQLite
محلي billing.db) — نفس نمط billing.py: SQL واحد (`?`) يُترجم إلى
`%s` لـ Postgres، وDDL مختلف حسب القاعدة (SERIAL مقابل INTEGER).
رمز غير معروف أو غائب لا يفشل الشراء أبداً — يُتجاهل بصمت.
"""
from __future__ import annotations

import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

COMMISSION_RATE_PERCENT = 30
COMMISSION_WINDOW_MONTHS = 12
REFERRAL_BASE_URL = os.environ.get(
    "REFERRAL_BASE_URL", "https://ai-code-security-gate.onrender.com")

# حالات الإحالة (مع التسمية العربية الظاهرة في الإحصاءات)
STATUS_AR = {"pending": "بانتظار الدفع", "converted": "تم الدفع"}
COMMISSION_STATUS_AR = {"due": "مستحق", "paid": "مدفوع"}
BASE_TAG = "base"
BASE_TAG_AR = "الرابط الأساسي"

_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class InvalidCodeError(ValueError):
    pass


class DuplicateCodeError(ValueError):
    pass


def referral_link(code: str) -> str:
    """رابط الإحالة الخاص برمز شريك."""
    return f"{REFERRAL_BASE_URL}/?ref={code}"


def tagged_referral_link(code: str, token: str) -> str:
    """رابط إحالة موسوم: نفس الرمز مع رمز رابط فريد (?l=TOKEN)."""
    return f"{REFERRAL_BASE_URL}/?ref={code}&l={token}"


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _db_path() -> Path:
    return Path(os.environ.get(
        "BILLING_DB", Path(__file__).resolve().parent.parent / "billing.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS affiliates (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    wallet TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS referral_events (
    id INTEGER PRIMARY KEY,
    tx_hash TEXT UNIQUE NOT NULL,
    affiliate_code TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    kind TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    commission_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS affiliate_payouts (
    id INTEGER PRIMARY KEY,
    affiliate_code TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    tx_hash TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS referral_links (
    id INTEGER PRIMARY KEY,
    affiliate_code TEXT NOT NULL,
    tag TEXT NOT NULL,
    token TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS referral_attributions (
    id INTEGER PRIMARY KEY,
    affiliate_code TEXT NOT NULL,
    link_token TEXT,
    tag TEXT,
    key_id INTEGER NOT NULL,
    event TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    commission_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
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


def _normalize_code(code: str | None) -> str:
    return (code or "").strip().lower()


def _validate_code(code: str) -> str:
    """طبّع رمز الشريك وتحقق منه — يرفع InvalidCodeError عند عدم الصلاحية."""
    code = _normalize_code(code)
    if not _CODE_RE.match(code):
        raise InvalidCodeError(
            "code must be lowercase letters, digits, hyphen or underscore "
            "(start with a letter or digit)")
    return code


def _parse_ts(value: str | None):
    """حلّل طابعاً زمنياً ISO — يرجع datetime أو None عند الفشل."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _add_months(dt: datetime, months: int) -> datetime:
    """أضف أشهراً تقويمية لتاريخ — بلا اعتماديات خارجية."""
    month = dt.month - 1 + months
    year = dt.year + month // 12
    month = month % 12 + 1
    days_in_month = [31, 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28,
                     31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
    return dt.replace(year=year, month=month, day=min(dt.day, days_in_month))


def create_affiliate(code: str, name: str, wallet: str | None = None) -> dict:
    """أنشئ شريكاً — يرفع InvalidCodeError أو DuplicateCodeError."""
    code = _validate_code(code)
    name = (name or "").strip()
    if not name:
        raise InvalidCodeError("name is required")
    wallet = (wallet or "").strip() or None
    with _connect() as conn:
        exists = _execute(conn, "SELECT 1 FROM affiliates WHERE code = ?",
                          (code,)).fetchone()
        if exists:
            raise DuplicateCodeError(f"affiliate code already exists: {code}")
        _execute(conn, "INSERT INTO affiliates (code, name, wallet, created_at) "
                       "VALUES (?, ?, ?, ?)", (code, name, wallet, _now()))
    return {"code": code, "name": name, "wallet": wallet}


def list_affiliates() -> list[dict]:
    """كل الشركاء مرتبين بالرمز — للوحة إدارة المفاتيح."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT code, name, wallet, created_at FROM affiliates "
            "ORDER BY code").fetchall()
        return [dict(r) for r in rows]


def bulk_create(items: list[dict] | None) -> dict:
    """أنشئ عدة شركاء — ذرّي لكل عنصر لا للكل: عنصر سيئ (مكرر أو رمز
    غير صالح) لا يمنع بقية العناصر. يرجع {results, created,
    skipped_duplicate, invalid, total}؛ كل نتيجة: created /
    skipped-duplicate / invalid مع السبب."""
    results = []
    created = skipped = invalid = 0
    for item in items or []:
        item = item or {}
        raw_code = (item.get("code") or "").strip()
        try:
            aff = create_affiliate(item.get("code"), item.get("name"),
                                   item.get("wallet"))
            results.append({"code": aff["code"], "name": aff["name"],
                            "status": "created", "reason": None,
                            "referral_link": referral_link(aff["code"])})
            created += 1
        except DuplicateCodeError as e:
            results.append({"code": raw_code.lower() or None,
                            "name": item.get("name"),
                            "status": "skipped-duplicate", "reason": str(e)})
            skipped += 1
        except InvalidCodeError as e:
            results.append({"code": raw_code or None,
                            "name": item.get("name"),
                            "status": "invalid", "reason": str(e)})
            invalid += 1
    return {"results": results, "created": created,
            "skipped_duplicate": skipped, "invalid": invalid,
            "total": len(results)}


def get_affiliate(code: str) -> dict | None:
    """صف شريك برمزه أو None."""
    code = _normalize_code(code)
    if not code:
        return None
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM affiliates WHERE code = ?",
                       (code,)).fetchone()
        return dict(row) if row else None


def _validate_tag(tag: str | None) -> str:
    """طبّع وسم رابط — وسم فارغ أو أطول من 64 حرفاً مرفوض."""
    tag = (tag or "").strip()
    if not tag:
        raise ValueError("tag is required")
    if len(tag) > 64:
        raise ValueError("tag must be at most 64 characters")
    return tag


def mint_link(code: str, tag: str) -> dict:
    """استخرج رابط إحالة موسوماً جديداً — كل استدعاء يولّد رمزاً (token)
    فريداً مختلفاً، حتى لنفس الرمز والوسم. يرفع LookupError إن لم يكن
    الرمز معروفاً، وValueError لوسم غير صالح. المتصل لا يزوّد الرمز أبداً."""
    code = _validate_code(code)
    tag = _validate_tag(tag)
    with _connect() as conn:
        aff = _execute(conn, "SELECT 1 FROM affiliates WHERE code = ?",
                       (code,)).fetchone()
        if aff is None:
            raise LookupError(f"unknown affiliate code: {code}")
        token = None
        for _ in range(5):
            candidate = secrets.token_urlsafe(12)
            clash = _execute(conn, "SELECT 1 FROM referral_links "
                             "WHERE token = ?", (candidate,)).fetchone()
            if clash is None:
                token = candidate
                break
        if token is None:
            raise RuntimeError("could not mint a unique link token")
        _execute(conn, "INSERT INTO referral_links (affiliate_code, tag, "
                       "token, created_at) VALUES (?, ?, ?, ?)",
                 (code, tag, token, _now()))
    return {"code": code, "tag": tag, "token": token,
            "link": tagged_referral_link(code, token)}


def get_link(token: str | None) -> dict | None:
    """صف رابط موسوم برمزه (case-sensitive — لا يُطبَّع لصغير) أو None."""
    token = (token or "").strip()
    if not token:
        return None
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM referral_links WHERE token = ?",
                       (token,)).fetchone()
        return dict(row) if row else None


def record_attribution(affiliate_code: str, link_token: str | None,
                       tag: str | None, key_id: int, event: str,
                       amount_cents: int, commission_cents: int,
                       status: str) -> dict:
    """سجّل حدث إحالة: key_created (مفتاح جديد — بانتظار الدفع) أو
    paid (دفعة — تم الدفع). يرجع الصف المُدخَل."""
    code = _normalize_code(affiliate_code)
    if event not in ("key_created", "paid"):
        raise ValueError("event must be key_created or paid")
    if status not in ("pending", "converted"):
        raise ValueError("status must be pending or converted")
    with _connect() as conn:
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO referral_attributions (affiliate_code, "
                "link_token, tag, key_id, event, amount_cents, "
                "commission_cents, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                (code, link_token, tag, int(key_id), event,
                 int(amount_cents), int(commission_cents), status, _now()))
            row_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO referral_attributions (affiliate_code, "
                "link_token, tag, key_id, event, amount_cents, "
                "commission_cents, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (code, link_token, tag, int(key_id), event,
                 int(amount_cents), int(commission_cents), status, _now()))
            row_id = cur.lastrowid
    return {"id": row_id, "affiliate_code": code, "link_token": link_token,
            "tag": tag, "key_id": int(key_id), "event": event,
            "amount_cents": int(amount_cents),
            "commission_cents": int(commission_cents), "status": status}


def _commission_for(key_created_at: str | None, amount_cents: int,
                    at: datetime | None = None) -> int:
    """عمولة دفعة: 30% (تقريب للأسفل) إن كان الدفع خلال أول 12 شهراً من
    إنشاء المفتاح، وإلا 0 — الحدث يُسجَّل في الحالتين."""
    created = _parse_ts(key_created_at)
    if created is None:
        return 0
    when = at or _now_dt()
    if when <= _add_months(created, COMMISSION_WINDOW_MONTHS):
        return int(amount_cents) * COMMISSION_RATE_PERCENT // 100
    return 0


def record_payment(tx_hash: str, affiliate_code: str, key_hash: str,
                   kind: str, amount_cents: int) -> dict | None:
    """سجّل دفعة محالة (شراء أو شحنة) مع عمولتها — يرجع الحدث أو None
    إن لم يكن الرمز معروفاً. نفس المعاملة لا تُسجَّل مرتين أبداً
    (tx_hash فريد) — التكرار يُتجاهل بصمت."""
    code = _normalize_code(affiliate_code)
    if not code:
        return None
    tx_hash = (tx_hash or "").strip().lower()
    amount_cents = int(amount_cents)
    with _connect() as conn:
        aff = _execute(conn, "SELECT 1 FROM affiliates WHERE code = ?",
                       (code,)).fetchone()
        if aff is None:
            return None
        row = _execute(conn, "SELECT created_at FROM api_keys WHERE key_hash = ?",
                       (key_hash,)).fetchone()
        key_created_at = dict(row)["created_at"] if row else None
        commission = _commission_for(key_created_at, amount_cents)
        try:
            if _backend() == "pg":
                cur = _execute(
                    conn,
                    "INSERT INTO referral_events (tx_hash, affiliate_code, "
                    "key_hash, kind, amount_cents, commission_cents, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    (tx_hash, code, key_hash, kind, amount_cents,
                     commission, _now()))
                event_id = cur.fetchone()["id"]
            else:
                cur = _execute(
                    conn,
                    "INSERT INTO referral_events (tx_hash, affiliate_code, "
                    "key_hash, kind, amount_cents, commission_cents, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (tx_hash, code, key_hash, kind, amount_cents,
                     commission, _now()))
                event_id = cur.lastrowid
        except Exception as e:
            # معاملة مكررة (قيد UNIQUE) — سُجّلت من قبل، لا تُحتسب مرتين
            if "unique" in str(e).lower() or "duplicate" in str(e).lower():
                return None
            raise
        return {"id": event_id, "tx_hash": tx_hash, "affiliate_code": code,
                "key_hash": key_hash, "kind": kind,
                "amount_cents": amount_cents, "commission_cents": commission}


def _key_payments(conn, code):
    """إجمالي المدفوعات والعمولة لكل مفتاح من referral_events (مصدر
    الحقيقة للمال). يرجع {key_id: {paid_total_cents, commission_cents,
    first_seen_at}}؛ وkey_id ‏None‏ إن اختفى صف المفتاح — أو إن لم
    يُنشأ جدول api_keys بعد (قاعدة فيها شركاء فقط ولم تُستخدم
    الفوترة فيها أبداً)."""
    if _backend() == "pg":
        has_keys = _execute(
            conn, "SELECT COUNT(*) AS n FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name = 'api_keys'"
        ).fetchone()
    else:
        has_keys = _execute(
            conn, "SELECT COUNT(*) AS n FROM sqlite_master "
            "WHERE type = 'table' AND name = 'api_keys'").fetchone()
    if int(dict(has_keys)["n"]) == 0:
        rows = _execute(conn,
            "SELECT NULL AS key_id, amount_cents, commission_cents, "
            "created_at FROM referral_events WHERE affiliate_code = ? "
            "ORDER BY created_at, id", (code,)).fetchall()
    else:
        rows = _execute(conn,
            "SELECT ak.id AS key_id, re.amount_cents, re.commission_cents, "
            "re.created_at FROM referral_events re "
            "LEFT JOIN api_keys ak ON ak.key_hash = re.key_hash "
            "WHERE re.affiliate_code = ? ORDER BY re.created_at, re.id",
            (code,)).fetchall()
    out = {}
    for r in rows:
        r = dict(r)
        kid = r["key_id"]
        entry = out.setdefault(kid, {"paid_total_cents": 0,
                                     "commission_cents": 0,
                                     "first_seen_at": r["created_at"]})
        entry["paid_total_cents"] += int(r["amount_cents"])
        entry["commission_cents"] += int(r["commission_cents"])
    return out


def _key_link_map(conn, code):
    """key_id -> (link_token, tag, first_seen_at, has_paid) من
    attributions. أول سجل زمنياً يفوز بالرابط، فيحتفظ المفتاح برابط
    أصله حتى لو وصل شحن لاحق عبر رابط آخر."""
    rows = _execute(conn,
        "SELECT key_id, link_token, tag, event, created_at "
        "FROM referral_attributions WHERE affiliate_code = ? "
        "ORDER BY created_at, id", (code,)).fetchall()
    out = {}
    for r in rows:
        r = dict(r)
        kid = r["key_id"]
        if kid not in out:
            out[kid] = {"link_token": r["link_token"], "tag": r["tag"],
                        "first_seen_at": r["created_at"], "has_paid": False}
        if r["event"] == "paid":
            out[kid]["has_paid"] = True
    return out


def _allocate_paid(items, total_paid_cents):
    """FIFO: وزّع إجمالي عمولات مدفوعة على عناصر مرتبة زمنياً.
    يرجع قائمة مبالغ مدفوعة بنفس ترتيب العناصر."""
    remaining = max(int(total_paid_cents), 0)
    out = []
    for it in items:
        paid = min(remaining, max(int(it["commission_cents"]), 0))
        out.append(paid)
        remaining -= paid
    return out


def _build_link_summaries(conn, code, aff, payments, key_links,
                          total_paid_cents):
    """ملخص لكل رابط (الموسومة + الرابط الأساسي): مفاتيح، مدفوعات،
    عمولة مكتسبة/مدفوعة/مستحقة. المال مصدره referral_events؛ والروابط
    تُسند المفاتيح إلى روابطها عبر attributions (المفاتيح بلا سجل
    إحالة — روابط قديمة قبل الميزة — تذهب إلى الرابط الأساسي)."""
    minted = _execute(conn,
        "SELECT * FROM referral_links WHERE affiliate_code = ? "
        "ORDER BY created_at, id", (code,)).fetchall()
    buckets = {None: {"tag": BASE_TAG, "tag_ar": BASE_TAG_AR, "token": None,
                      "link": referral_link(code),
                      "created_at": aff["created_at"], "keys": set()}}
    for row in minted:
        row = dict(row)
        buckets[row["token"]] = {"tag": row["tag"], "tag_ar": row["tag"],
                                 "token": row["token"],
                                 "link": tagged_referral_link(code,
                                                              row["token"]),
                                 "created_at": row["created_at"],
                                 "keys": set()}
    for kid, info in key_links.items():
        if kid is None:
            continue
        bucket = buckets.get(info["link_token"]) or buckets[None]
        bucket["keys"].add(kid)
    for kid in payments:
        if kid not in key_links and kid is not None:
            buckets[None]["keys"].add(kid)
    ordered = [buckets[None]] + [buckets[dict(r)["token"]] for r in minted]
    summaries = []
    for b in ordered:
        paid = sum(payments[k]["paid_total_cents"] for k in b["keys"]
                   if k in payments)
        comm = sum(payments[k]["commission_cents"] for k in b["keys"]
                   if k in payments)
        summaries.append({k: v for k, v in b.items() if k != "keys"})
        summaries[-1].update({"keys_count": len(b["keys"]),
                              "paid_total_cents": paid,
                              "commission_cents": comm})
    orphan = payments.get(None)
    if orphan:
        summaries[0]["paid_total_cents"] += orphan["paid_total_cents"]
        summaries[0]["commission_cents"] += orphan["commission_cents"]
    paid_alloc = _allocate_paid(summaries, total_paid_cents)
    for s, paid in zip(summaries, paid_alloc):
        s["commission_paid_cents"] = paid
        s["commission_due_cents"] = s["commission_cents"] - paid
    return summaries


def _build_referrals(conn, code, payments, key_links, total_paid_cents):
    """قائمة الإحالات لكل مفتاح: الحالة (pending/converted) والتسمية
    العربية، وحالة العمولة (due/paid) بتوزيع المدفوعات FIFO من الأقدم."""
    key_ids = [k for k in set(payments) | set(key_links) if k is not None]
    entries = []
    for kid in key_ids:
        p = payments.get(kid, {"paid_total_cents": 0, "commission_cents": 0,
                               "first_seen_at": None})
        info = key_links.get(kid, {"link_token": None, "tag": None,
                                   "first_seen_at": None, "has_paid": False})
        first_seen = info["first_seen_at"] or p["first_seen_at"]
        converted = p["paid_total_cents"] > 0 or info["has_paid"]
        status = "converted" if converted else "pending"
        entries.append({"key_id": kid, "link_token": info["link_token"],
                        "tag": info["tag"], "status": status,
                        "status_ar": STATUS_AR[status],
                        "paid_total_cents": int(p["paid_total_cents"]),
                        "commission_cents": int(p["commission_cents"]),
                        "first_seen_at": first_seen})
    entries.sort(key=lambda e: (e["first_seen_at"] or "", e["key_id"]))
    paid_alloc = _allocate_paid(entries, total_paid_cents)
    for e, paid in zip(entries, paid_alloc):
        e["commission_paid_cents"] = paid
        e["commission_due_cents"] = e["commission_cents"] - paid
        cstatus = ("paid" if e["commission_cents"] > 0
                   and paid >= e["commission_cents"] else "due")
        e["commission_status"] = cstatus
        e["commission_status_ar"] = COMMISSION_STATUS_AR[cstatus]
    return entries


def list_links(code: str) -> dict | None:
    """روابط شريك: الرابط الأساسي أولاً ثم الموسومة، كل منها بملخص
    (مفاتيح، مدفوعات، عمولة). يرجع None إن لم يكن الرمز معروفاً."""
    code = _normalize_code(code)
    if not code:
        return None
    with _connect() as conn:
        aff = _execute(conn, "SELECT * FROM affiliates WHERE code = ?",
                       (code,)).fetchone()
        if aff is None:
            return None
        aff = dict(aff)
        payments = _key_payments(conn, code)
        key_links = _key_link_map(conn, code)
        paid_row = _execute(conn,
            "SELECT COALESCE(SUM(amount_cents), 0) AS paid "
            "FROM affiliate_payouts WHERE affiliate_code = ?",
            (code,)).fetchone()
        total_paid = int(dict(paid_row)["paid"])
        links = _build_link_summaries(conn, code, aff, payments, key_links,
                                      total_paid)
        return {"code": code, "name": aff["name"],
                "referral_link": referral_link(code), "links": links}


def affiliate_stats(code: str) -> dict | None:
    """إحصاءات شريك: عملاء محالون، مدفوعات، عمولة مكتسبة/مدفوعة/مستحقة.
    يرجع None إن لم يكن الرمز معروفاً."""
    code = _normalize_code(code)
    if not code:
        return None
    with _connect() as conn:
        aff = _execute(conn, "SELECT * FROM affiliates WHERE code = ?",
                       (code,)).fetchone()
        if aff is None:
            return None
        aff = dict(aff)
        row = _execute(
            conn,
            "SELECT COUNT(DISTINCT key_hash) AS customers, "
            "COALESCE(SUM(amount_cents), 0) AS total_paid, "
            "COALESCE(SUM(commission_cents), 0) AS earned "
            "FROM referral_events WHERE affiliate_code = ?",
            (code,)).fetchone()
        row = dict(row)
        paid = _execute(
            conn,
            "SELECT COALESCE(SUM(amount_cents), 0) AS paid "
            "FROM affiliate_payouts WHERE affiliate_code = ?",
            (code,)).fetchone()
        paid_cents = int(dict(paid)["paid"])
        earned = int(row["earned"])
        payments = _key_payments(conn, code)
        key_links = _key_link_map(conn, code)
        links = _build_link_summaries(conn, code, aff, payments, key_links,
                                      paid_cents)
        referrals_list = _build_referrals(conn, code, payments, key_links,
                                          paid_cents)
        return {
            "code": code,
            "name": aff["name"],
            "wallet": aff["wallet"],
            "referral_link": referral_link(code),
            "referred_customers": int(row["customers"]),
            "total_paid_cents": int(row["total_paid"]),
            "commission_earned_cents": earned,
            "commission_paid_cents": paid_cents,
            "commission_due_cents": earned - paid_cents,
            "commission_rate_percent": COMMISSION_RATE_PERCENT,
            "commission_window_months": COMMISSION_WINDOW_MONTHS,
            "links": links,
            "referrals": referrals_list,
        }


def record_payout(code: str, amount_cents: int, tx_hash: str) -> dict:
    """سجّل دفعة عمولة لشريك — يرفع LookupError إن لم يكن الرمز معروفاً،
    وValueError إن كان المبلغ غير موجب أو يتجاوز المستحق أو كان رقم
    العملية مسجلاً من قبل."""
    code = _normalize_code(code)
    tx_hash = (tx_hash or "").strip()
    amount_cents = int(amount_cents)
    if amount_cents <= 0:
        raise ValueError("amount_cents must be positive")
    if not tx_hash:
        raise ValueError("tx_hash is required")
    stats = affiliate_stats(code)
    if stats is None:
        raise LookupError(f"unknown affiliate code: {code}")
    if amount_cents > stats["commission_due_cents"]:
        raise ValueError(
            f"amount exceeds commission due ({stats['commission_due_cents']} cents)")
    with _connect() as conn:
        used = _execute(conn, "SELECT 1 FROM affiliate_payouts WHERE tx_hash = ?",
                        (tx_hash,)).fetchone()
        if used:
            raise ValueError("this payout transaction was already recorded")
        if _backend() == "pg":
            cur = _execute(
                conn,
                "INSERT INTO affiliate_payouts (affiliate_code, amount_cents, "
                "tx_hash, created_at) VALUES (?, ?, ?, ?) RETURNING id",
                (code, amount_cents, tx_hash, _now()))
            payout_id = cur.fetchone()["id"]
        else:
            cur = _execute(
                conn,
                "INSERT INTO affiliate_payouts (affiliate_code, amount_cents, "
                "tx_hash, created_at) VALUES (?, ?, ?, ?)",
                (code, amount_cents, tx_hash, _now()))
            payout_id = cur.lastrowid
    return {"id": payout_id, "affiliate_code": code,
            "amount_cents": amount_cents, "tx_hash": tx_hash,
            "commission_due_after_cents": stats["commission_due_cents"] - amount_cents}
