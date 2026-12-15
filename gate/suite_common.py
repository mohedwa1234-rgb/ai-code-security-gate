"""Agent-Tools-Suite expansion — shared foundation (suite_common).

Common building blocks for the 40 new tools + 5 pipelines (Group A is the
existing 10 in gate/tools.py; Groups B–F import this module — never the
other way round, so this file must NOT import any tool group module).

Provides, following the exact dual-DB pattern of gate/tools.py,
gate/provenance.py and gate/billing.py (Postgres when DATABASE_URL is set,
else local SQLite):

  * audit_logs   — hash-chained, append-only audit trail (like provenance)
  * taint_labels — marks data sources as tainted per session
  * trial_ips    — capped free-trial counter per IP
  * std_output / std_fail — the standardized output every new tool returns
  * TOOL_SPECS / register_tool — the registry group modules append to

Storage: Postgres when DATABASE_URL is set (Neon), else SQLite local
(suite2.db) — one SQL dialect written with `?` placeholders, translated
to `%s` for Postgres, and one DDL per backend.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

GENESIS_PREV_HASH = "0" * 64

# ---------------------------------------------------------------------------
# Storage (same pattern as tools.py / provenance.py / billing.py)
# ---------------------------------------------------------------------------


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "SUITE2_DB", Path(__file__).resolve().parent.parent / "suite2.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS taint_labels (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    data_source TEXT NOT NULL,
    is_tainted INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS trial_ips (
    ip_address TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    tries INTEGER NOT NULL DEFAULT 1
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
    """INSERT returning the id — RETURNING on Postgres, lastrowid on SQLite."""
    if _backend() == "pg":
        cur = _execute(conn, sql + " RETURNING id", params)
        return cur.fetchone()["id"]
    cur = _execute(conn, sql, params)
    return cur.lastrowid


# ---------------------------------------------------------------------------
# Hash-chained audit log
# ---------------------------------------------------------------------------


def _canonical(payload: dict) -> str:
    """Canonical JSON — sorted keys, compact separators."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _audit_hash(agent_id: str, action: str, timestamp: str,
                prev_hash: str) -> str:
    payload = {"agent_id": agent_id, "action": action,
               "timestamp": timestamp, "prev_hash": prev_hash}
    return hashlib.sha256(_canonical(payload).encode()).hexdigest()


def append_audit(agent_id: str, action: str) -> dict:
    """Append one hash-chained audit entry.

    prev_hash is the curr_hash of the latest audit_logs row, or 64 zeros
    (genesis) for the first entry. Returns {id, agent_id, action,
    prev_hash, curr_hash, timestamp}."""
    timestamp = _now()
    with _connect() as conn:
        last = _execute(
            conn,
            "SELECT curr_hash FROM audit_logs ORDER BY id DESC LIMIT 1",
            ()).fetchone()
        prev_hash = dict(last)["curr_hash"] if last else GENESIS_PREV_HASH
        curr_hash = _audit_hash(agent_id, action, timestamp, prev_hash)
        record_id = _insert_id(
            conn,
            "INSERT INTO audit_logs (agent_id, action, prev_hash, curr_hash, "
            "timestamp) VALUES (?, ?, ?, ?, ?)",
            (agent_id, action, prev_hash, curr_hash, timestamp))
        return {"id": record_id, "agent_id": agent_id, "action": action,
                "prev_hash": prev_hash, "curr_hash": curr_hash,
                "timestamp": timestamp}


def verify_audit_chain(limit: int = 100) -> dict:
    """Re-read the latest rows and recompute each curr_hash from the stored
    fields; also checks each prev_hash links to the previous row's curr_hash
    within the checked window. Returns {valid, checked, broken_at}."""
    limit = max(1, int(limit))
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    rows = [dict(r) for r in rows]
    rows.reverse()  # oldest first, so the chain can be walked forward
    expected_prev = None  # unknown for the first row in the window
    for row in rows:
        if expected_prev is not None and row["prev_hash"] != expected_prev:
            return {"valid": False, "checked": len(rows),
                    "broken_at": row["id"]}
        recomputed = _audit_hash(row["agent_id"], row["action"],
                                 row["timestamp"], row["prev_hash"])
        if recomputed != row["curr_hash"]:
            return {"valid": False, "checked": len(rows),
                    "broken_at": row["id"]}
        expected_prev = row["curr_hash"]
    return {"valid": True, "checked": len(rows), "broken_at": None}


# ---------------------------------------------------------------------------
# Taint labels
# ---------------------------------------------------------------------------


def set_taint(session_id: str, data_source: str,
              is_tainted: bool) -> dict:
    """Record (or re-record) a taint label for one data source in a session."""
    created_at = _now()
    with _connect() as conn:
        record_id = _insert_id(
            conn,
            "INSERT INTO taint_labels (session_id, data_source, is_tainted, "
            "created_at) VALUES (?, ?, ?, ?)",
            (session_id, data_source, 1 if is_tainted else 0, created_at))
        return {"id": record_id, "session_id": session_id,
                "data_source": data_source, "is_tainted": bool(is_tainted),
                "created_at": created_at}


def get_taint(session_id: str) -> list[dict]:
    """All taint labels recorded for one session, oldest first."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM taint_labels WHERE session_id = ? ORDER BY id ASC",
            (session_id,)).fetchall()
    out = []
    for row in rows:
        d = dict(row)
        d["is_tainted"] = bool(d["is_tainted"])
        out.append(d)
    return out


# ---------------------------------------------------------------------------
# Capped free-trial counter per IP
# ---------------------------------------------------------------------------


def record_trial_ip(ip_address: str) -> dict:
    """Record one trial use from an IP. First use inserts the row
    ({tries: 1, is_new: True}); later uses increment tries
    ({is_new: False})."""
    first_seen = _now()
    with _connect() as conn:
        existing = _execute(
            conn,
            "SELECT ip_address, first_seen, tries FROM trial_ips "
            "WHERE ip_address = ?",
            (ip_address,)).fetchone()
        if existing is None:
            _execute(
                conn,
                "INSERT INTO trial_ips (ip_address, first_seen, tries) "
                "VALUES (?, ?, 1)",
                (ip_address, first_seen))
            return {"ip_address": ip_address, "first_seen": first_seen,
                    "tries": 1, "is_new": True}
        _execute(
            conn,
            "UPDATE trial_ips SET tries = tries + 1 WHERE ip_address = ?",
            (ip_address,))
        row = _execute(
            conn,
            "SELECT ip_address, first_seen, tries FROM trial_ips "
            "WHERE ip_address = ?",
            (ip_address,)).fetchone()
        d = dict(row)
        d["is_new"] = False
        return d


def trial_ip_tries(ip_address: str) -> int:
    """How many trial uses this IP has made (0 if never seen)."""
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT tries FROM trial_ips WHERE ip_address = ?",
            (ip_address,)).fetchone()
    return int(dict(row)["tries"]) if row else 0


# ---------------------------------------------------------------------------
# Standardized tool output
# ---------------------------------------------------------------------------

_VALID_STATUSES = ("PASS", "WARN", "FAIL")


def std_output(status: str, risk_score: int, findings: list,
               proof=None,
               started_monotonic: float | None = None) -> dict:
    """The standardized output every new tool returns.

    status must be PASS | WARN | FAIL (ValueError otherwise); risk_score
    is clamped to 0–100; proof is echoed under both "proof" and "artifact";
    execution_time_ms measures wall time since started_monotonic (0 when
    not given)."""
    if status not in _VALID_STATUSES:
        raise ValueError(
            f"invalid status {status!r}; expected one of {_VALID_STATUSES}")
    risk_score = max(0, min(100, int(risk_score)))
    execution_time_ms = 0
    if started_monotonic is not None:
        execution_time_ms = max(
            0, int((time.monotonic() - float(started_monotonic)) * 1000))
    return {
        "status": status,
        "risk_score": risk_score,
        "findings": [str(f) for f in (findings or [])],
        "proof": proof,
        "artifact": proof,
        "execution_time_ms": execution_time_ms,
    }


def std_fail(reason: str, risk_score: int = 100) -> dict:
    """Convenience wrapper for a FAIL result."""
    return std_output("FAIL", risk_score, [reason])


# ---------------------------------------------------------------------------
# Tool registry — group modules append their specs here
# ---------------------------------------------------------------------------

TOOL_SPECS: list = []

_REQUIRED_SPEC_KEYS = ("id", "mcp_name", "title", "price_cents",
                       "description", "params", "func")
_REQUIRED_PARAM_KEYS = ("name", "type", "description", "required")


def register_tool(spec: dict) -> dict:
    """Validate a tool spec and append it to TOOL_SPECS.

    Required spec keys: id, mcp_name, title, price_cents, description,
    params, func. params must be a list of entries each with name, type,
    description, required. Returns the spec. Raises ValueError on any
    missing/invalid field. Tool group modules call this at import time —
    this module never imports them (no circular imports)."""
    if not isinstance(spec, dict):
        raise ValueError("tool spec must be a dict")
    missing = [k for k in _REQUIRED_SPEC_KEYS if k not in spec]
    if missing:
        raise ValueError(f"tool spec missing required keys: {missing}")
    if not callable(spec["func"]):
        raise ValueError("tool spec 'func' must be callable")
    if not isinstance(spec["params"], list):
        raise ValueError("tool spec 'params' must be a list")
    for param in spec["params"]:
        if not isinstance(param, dict):
            raise ValueError("tool spec params entries must be dicts")
        missing_param = [k for k in _REQUIRED_PARAM_KEYS if k not in param]
        if missing_param:
            raise ValueError(
                f"tool spec param missing required keys: {missing_param}")
    TOOL_SPECS.append(spec)
    return spec


# ---------------------------------------------------------------------------
# Premium (closed-source) tools — optional open-core loader
# ---------------------------------------------------------------------------
# New premium tools live in a PRIVATE repository (ai-code-security-gate-
# premium) and are installed only on the hosted service. The public gate
# tries to import that package at startup: if it is absent (ImportError)
# the gate runs exactly as today with the 41 public tools — never crash,
# never change behavior. If it is present, its hook registers its tools
# through the same register_tool() above, so premium tools get the same
# billing, the same standardized output and the same /api/v1 + MCP
# exposure as public ones. No existing public tool is ever moved to the
# private repo (already MIT, already published — moving it changes
# nothing and would break listings).

_PREMIUM_STATE: dict = {"loaded": False, "module": None}

# Owner pricing decision 2026-12-15: the 41 public tools + 5 pipelines
# are FREE when called directly on the site/API with a gate key;
# premium (private package) tools stay paid; core scan and fix cycles
# stay paid; marketplace (RapidAPI/Zyla) calls are unchanged (billed by
# the marketplace, never charged here). Spec price_cents values stay as
# the marketplace/reference price — on-site charging goes through
# onsite_charge_cents() below, never through the raw spec price.
PREMIUM_TOOL_IDS: set = set()
# Ids that always charge on-site even though they are not premium:
# scan/fix are the paid core; mcp-firewall is a paid inspection
# service; "merge" carries a precomputed price (scan/fix members
# only — see gate/merges.py merge_price).
PAID_ALWAYS_IDS = frozenset({"scan", "fix", "mcp-firewall", "merge"})


def is_premium_tool(tool_id: str) -> bool:
    return tool_id in PREMIUM_TOOL_IDS


def onsite_charge_cents(tool_id: str, spec_price_cents: int) -> int:
    """Cents to charge a direct (gate-key) caller on-site: the spec
    price for premium and paid-always ids, 0 for public tools and
    pipelines (owner decision 2026-12-15)."""
    if tool_id in PAID_ALWAYS_IDS or tool_id in PREMIUM_TOOL_IDS:
        return int(spec_price_cents)
    return 0


def load_premium_tools():
    """Import the optional premium package and register its tools.

    Returns the premium module, or None when it is not installed (the
    normal open-source state). The result is cached: the hook runs at
    most once per process, so api.py / store.py / mcp_server.py can all
    call this safely. A present-but-broken package is reported on
    stderr and ignored — premium must never take the gate down."""
    if _PREMIUM_STATE["loaded"]:
        return _PREMIUM_STATE["module"]
    _PREMIUM_STATE["loaded"] = True
    try:
        import premium
    except ImportError:
        _PREMIUM_STATE["module"] = None
        return None
    try:
        premium.register_premium_tools(register_tool)
    except Exception as exc:  # noqa: BLE001 - premium must never break boot
        print(f"[premium] premium package present but failed to load: {exc}",
              file=sys.stderr)
        _PREMIUM_STATE["module"] = None
        return None
    PREMIUM_TOOL_IDS.update(
        spec["id"] for spec in getattr(premium, "TOOL_SPECS", []))
    _PREMIUM_STATE["module"] = premium
    return premium
