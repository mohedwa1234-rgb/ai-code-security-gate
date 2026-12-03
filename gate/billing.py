"""Billing — الدفع لكل استدعاء بالـ USDC (شبكة Base).
السعر: 5 سنت للفحص الواحد، وأول 20 فحصاً مجاناً لكل مفتاح.

التدفق:
  1. المالك ينشئ مفتاح API للعميل (CLI أو POST /billing/key بمفتاح الأدمن).
  2. العميل يرسل USDC على شبكة Base إلى محفظة المالك (RECEIVING_WALLET).
  3. العميل يستدعي POST /billing/topup مع {api_key, tx_hash} — نتحقق من
     التحويل على السلسلة عبر RPC عام، ونضيف الرصيد.
  4. كل فحص (REST أو MCP) يخصم 5 سنت من الرصيد بعد استنفاد المجاني؛
     عند نفاد الرصيد يرجع 402 مع تعليمات الدفع.

ملاحظة: قاعدة SQLite محلية (billing.db). على استضافة مجانية بلا قرص
دائم (مثل Render Free) تُفقد المفاتيح والأرصدة عند إعادة النشر — للتشغيل
الجاد تُنقل إلى Postgres. المفاتيح تُخزَّن مجزّأة (SHA-256) فقط.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path

PRICE_PER_SCAN_CENTS = int(os.environ.get("PRICE_PER_SCAN_CENTS", "5"))
FREE_SCANS_PER_KEY = int(os.environ.get("FREE_SCANS_PER_KEY", "20"))
MIN_TOPUP_CENTS = int(os.environ.get("MIN_TOPUP_CENTS", "100"))  # $1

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


def _db_path() -> Path:
    return Path(os.environ.get(
        "BILLING_DB", Path(__file__).resolve().parent.parent / "billing.db"))


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY,
            key_hash TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            balance_cents INTEGER NOT NULL DEFAULT 0,
            free_scans_used INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS usage_log (
            id INTEGER PRIMARY KEY,
            key_id INTEGER NOT NULL,
            endpoint TEXT NOT NULL,
            charged_cents INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS topups (
            tx_hash TEXT PRIMARY KEY,
            key_id INTEGER NOT NULL,
            amount_cents INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
    """)
    return conn


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(name: str) -> tuple[str, int]:
    """أنشئ مفتاحاً جديداً — يرجع (المفتاح الكامل، المعرّف). المفتاح الكامل
    يظهر مرة واحدة فقط هنا؛ في القاعدة يُحفظ مجزّأً."""
    key = "sk-gate-" + secrets.token_urlsafe(24)
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO api_keys (key_hash, name) VALUES (?, ?)",
            (_hash_key(key), name))
        return key, cur.lastrowid


def verify_key(key: str) -> dict | None:
    """تحقق من مفتاح — يرجع صف المفتاح أو None."""
    if not key:
        return None
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ?",
            (_hash_key(key.strip()),)).fetchone()
        return dict(row) if row else None


def list_keys() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT id, name, created_at, balance_cents, free_scans_used "
            "FROM api_keys ORDER BY id").fetchall()
        return [dict(r) for r in rows]


def balance_info(key_row: dict) -> dict:
    return {
        "balance_cents": key_row["balance_cents"],
        "balance_usd": key_row["balance_cents"] / 100,
        "free_scans_left": max(0, FREE_SCANS_PER_KEY - key_row["free_scans_used"]),
        "price_cents": PRICE_PER_SCAN_CENTS,
    }


def charge(key_id: int, endpoint: str = "scan") -> dict:
    """اخصم فحصاً واحداً: مجاني أولاً، ثم من الرصيد. يرفع
    InsufficientBalance عند نفاد المجاني والرصيد."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        row = dict(row)
        if row["free_scans_used"] < FREE_SCANS_PER_KEY:
            conn.execute("UPDATE api_keys SET free_scans_used = free_scans_used + 1 "
                         "WHERE id = ?", (key_id,))
            charged = 0
        elif row["balance_cents"] >= PRICE_PER_SCAN_CENTS:
            conn.execute("UPDATE api_keys SET balance_cents = balance_cents - ? "
                         "WHERE id = ?", (PRICE_PER_SCAN_CENTS, key_id))
            charged = PRICE_PER_SCAN_CENTS
        else:
            raise InsufficientBalance(
                row["balance_cents"],
                max(0, FREE_SCANS_PER_KEY - row["free_scans_used"]))
        conn.execute("INSERT INTO usage_log (key_id, endpoint, charged_cents) "
                     "VALUES (?, ?, ?)", (key_id, endpoint, charged))
        new_row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        info = balance_info(dict(new_row))
        info["charged_cents"] = charged
        return info


def receiving_wallet() -> str:
    return os.environ.get("RECEIVING_WALLET", "").strip()


def payment_instructions(balance_cents: int = 0, free_scans_left: int = 0) -> dict:
    wallet = receiving_wallet()
    return {
        "error": "insufficient_balance",
        "message": "No free scans left and balance is too low — top up USDC to continue.",
        "price_cents": PRICE_PER_SCAN_CENTS,
        "price_usd": PRICE_PER_SCAN_CENTS / 100,
        "balance_cents": balance_cents,
        "free_scans_left": free_scans_left,
        "pay": {
            "network": "Base",
            "chain_id": BASE_CHAIN_ID,
            "token": "USDC",
            "token_contract": USDC_BASE,
            "pay_to": wallet or None,
            "wallet_configured": bool(wallet),
            "min_topup_cents": MIN_TOPUP_CENTS,
            "how_to_topup": ("Send USDC on Base to the pay_to address, then call "
                             "POST /billing/topup with {api_key, tx_hash}."),
            "topup_endpoint": "/billing/topup",
        },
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
        used = conn.execute(
            "SELECT 1 FROM topups WHERE tx_hash = ?", (tx_hash,)).fetchone()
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
        row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if row is None:
            raise InvalidKey()
        conn.execute("UPDATE api_keys SET balance_cents = balance_cents + ? "
                     "WHERE id = ?", (amount, key_id))
        conn.execute("INSERT INTO topups (tx_hash, key_id, amount_cents) "
                     "VALUES (?, ?, ?)", (tx_hash, key_id, amount))
        new_row = conn.execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    info = balance_info(dict(new_row))
    info["ok"] = True
    info["credited_cents"] = amount
    return info
