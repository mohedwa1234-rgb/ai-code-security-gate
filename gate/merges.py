"""Per-customer tool merges (دمج الأدوات).

A merge is a customer-defined group of tools that runs as one call.
Merges are PER-CUSTOMER ONLY: each merge belongs to one API key
(key_id), every query is scoped by key_id, and a merge never affects
any other customer — a key can only list, get, run or delete its own
merges. A merge only affects the code/behavior of its grouped tools
for that customer: running a merge executes the member tools in order
on that customer's key, charged once as the sum of the member prices.

Merges are REST-only (not MCP tools): they are per-customer state,
not catalog tools.

Storage follows the dual-DB pattern of gate/suite_common.py and
gate/billing.py: Postgres when DATABASE_URL is set, else local SQLite
(merges.db, MERGES_DB env override). The merges endpoints require a
direct gate API key (X-API-Key) — marketplace-proxied callers have no
gate key id, so they get 401, exactly like GET /tools/usage.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from gate import assurance, mcp_shield, suite_b, suite_c, suite_d, suite_e
from gate import suite_f, tools
from gate.policy import decide, load_policy
from gate.suite_common import std_output

# ---------------------------------------------------------------------------
# Catalog of mergeable tools — all 41 catalog tools, prices from the same
# sources the API reads (never hard-coded per tool here except scan/fix,
# whose catalog entries live in gate/store.py).
# ---------------------------------------------------------------------------

PRICE_BY_ID: dict[str, int] = {}
for _entry in tools.CATALOG:
    PRICE_BY_ID[_entry["id"]] = int(_entry["price_cents"])
for _specs in (suite_b.TOOL_SPECS, suite_c.TOOL_SPECS, suite_d.TOOL_SPECS,
               suite_e.TOOL_SPECS, suite_f.TOOL_SPECS):
    for _spec in _specs:
        PRICE_BY_ID[_spec["id"]] = int(_spec["price_cents"])
PRICE_BY_ID["scan"] = 5
PRICE_BY_ID["fix"] = 25

VALID_TOOL_IDS = frozenset(PRICE_BY_ID)

MAX_NAME_LEN = 100
# بلا حد ثابت لعدد أدوات الدمج: السقف هو كل الأدوات القابلة للدمج في
# الكتالوج (اليوم 41) — أداة جديدة في الكتالوج لا تُحجب عن الدمج أبداً.
MAX_TOOLS_PER_MERGE = len(PRICE_BY_ID)

_ORIGINAL_NINE = {t["id"] for t in tools.CATALOG}

_V1_RUNNERS: dict[str, object] = {}
for _mod in (suite_b, suite_c, suite_d, suite_e, suite_f):
    for _spec in _mod.TOOL_SPECS:
        _V1_RUNNERS[_spec["id"]] = _mod.run_tool


def merge_price(tool_ids: list[str]) -> int:
    """On-site merge price (cents). Owner decision 2026-12-15: public
    tools are free for direct calls, so only the paid core members
    (scan 5¢, fix 25¢) contribute; PRICE_BY_ID keeps reference prices."""
    return sum(PRICE_BY_ID[t] for t in tool_ids if t in ("scan", "fix"))


# ---------------------------------------------------------------------------
# Storage (same pattern as suite_common / billing)
# ---------------------------------------------------------------------------


def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path() -> Path:
    return Path(os.environ.get(
        "MERGES_DB", Path(__file__).resolve().parent.parent / "merges.db"))


_SQLITE_DDL = """
CREATE TABLE IF NOT EXISTS merges (
    id INTEGER PRIMARY KEY,
    key_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    tool_ids TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

_PG_DDL = _SQLITE_DDL.replace("id INTEGER PRIMARY KEY",
                              "id SERIAL PRIMARY KEY")


def _connect():
    if _backend() == "pg":
        import psycopg
        from psycopg.rows import dict_row
        conn = psycopg.connect(os.environ["DATABASE_URL"],
                               row_factory=dict_row)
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
    if _backend() == "pg":
        cur = _execute(conn, sql + " RETURNING id", params)
        return cur.fetchone()["id"]
    cur = _execute(conn, sql, params)
    return cur.lastrowid


def _row_to_merge(row: dict) -> dict:
    return {"id": int(row["id"]), "key_id": int(row["key_id"]),
            "name": row["name"],
            "tool_ids": json.loads(row["tool_ids"]),
            "price_cents": merge_price(json.loads(row["tool_ids"])),
            "created_at": row["created_at"]}


# ---------------------------------------------------------------------------
# CRUD — every query scoped by key_id, so a key only ever sees its own
# merges. A merge id that belongs to another key looks exactly like a
# merge id that does not exist (404 at the API layer).
# ---------------------------------------------------------------------------


def create_merge(key_id: int, name, tool_ids) -> dict:
    """Validate and store a new merge for one key. Raises ValueError
    on any invalid input; returns the stored merge dict."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")
    name = name.strip()
    if len(name) > MAX_NAME_LEN:
        raise ValueError(f"name must be at most {MAX_NAME_LEN} characters")
    if not isinstance(tool_ids, list) or not tool_ids:
        raise ValueError("tool_ids must be a non-empty list of tool ids")
    if len(tool_ids) > MAX_TOOLS_PER_MERGE:
        raise ValueError(
            f"a merge holds at most {MAX_TOOLS_PER_MERGE} tools")
    if not all(isinstance(t, str) for t in tool_ids):
        raise ValueError("tool_ids must be a list of tool id strings")
    if len(set(tool_ids)) != len(tool_ids):
        raise ValueError("tool_ids must not contain duplicates")
    unknown = [t for t in tool_ids if t not in VALID_TOOL_IDS]
    if unknown:
        raise ValueError(f"unknown tool ids: {unknown}")
    created_at = _now()
    with _connect() as conn:
        record_id = _insert_id(
            conn,
            "INSERT INTO merges (key_id, name, tool_ids, created_at) "
            "VALUES (?, ?, ?, ?)",
            (int(key_id), name, json.dumps(list(tool_ids)), created_at))
    return {"id": record_id, "key_id": int(key_id), "name": name,
            "tool_ids": list(tool_ids),
            "price_cents": merge_price(list(tool_ids)),
            "created_at": created_at}


def list_merges(key_id: int) -> list[dict]:
    """All merges owned by one key, newest first."""
    with _connect() as conn:
        rows = _execute(
            conn,
            "SELECT * FROM merges WHERE key_id = ? ORDER BY id DESC",
            (int(key_id),)).fetchall()
    return [_row_to_merge(dict(r)) for r in rows]


def get_merge(key_id: int, merge_id: int) -> dict | None:
    """One merge owned by one key, or None (including when the merge
    exists but belongs to another key)."""
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM merges WHERE id = ? AND key_id = ?",
            (int(merge_id), int(key_id))).fetchone()
    return _row_to_merge(dict(row)) if row else None


def delete_merge(key_id: int, merge_id: int) -> bool:
    """Delete one merge owned by one key (manual unlink). Returns True
    when a row was deleted, False when the merge did not exist or
    belonged to another key."""
    with _connect() as conn:
        cur = _execute(
            conn,
            "DELETE FROM merges WHERE id = ? AND key_id = ?",
            (int(merge_id), int(key_id)))
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# Member-tool runners — every tool returns the standardized output.
# The 30 v1 tools run through their suite runners; the original 9 run
# through small wrappers over gate/tools.py; scan runs the engine
# directly; fix runs the assurance cycle with key_id=None so the merge's
# single flat charge covers it (no per-file charge inside a merge).
# ---------------------------------------------------------------------------


def _req_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected a non-empty string)")
    return value


def _req_int(payload: dict, name: str) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected an integer)")
    return value


def _req_list_str(payload: dict, name: str) -> list:
    value = payload.get(name)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected a list of strings)")
    return value


def _wrap_prompt_gate(key_hash: str, payload: dict) -> dict:
    text = _req_str(payload, "text")
    res = tools.sanitize_prompt(text)
    if res["blocked"]:
        return std_output(
            "FAIL", 100,
            [f"prompt injection blocked: {res['matched_phrase']}"])
    findings = ([f"{res['redactions']} secret(s) redacted"]
                if res["redactions"]
                else ["no secrets or injection found"])
    return std_output("PASS", 0, findings,
                      proof=res["sanitized_text"][:500])


def _wrap_memory(key_hash: str, payload: dict) -> dict:
    project_id = _req_str(payload, "project_id")
    action = payload.get("action", "retrieve")
    if action == "store":
        content = _req_str(payload, "memory_content")
        saved = tools.memory_store(key_hash, project_id, content)
        return std_output("PASS", 0,
                          [f"memory saved (id {saved['id']})"], proof=saved)
    if action != "retrieve":
        raise ValueError("action must be 'store' or 'retrieve'")
    query = payload.get("query")
    mems = tools.memory_retrieve(key_hash, project_id, query=query)
    return std_output("PASS", 0, [f"{len(mems)} memories retrieved"],
                      proof={"count": len(mems)})


def _wrap_escrow(key_hash: str, payload: dict) -> dict:
    agent_id = _req_str(payload, "agent_id")
    action = payload.get("action")
    if action == "create":
        amount = _req_int(payload, "amount_cents")
        if amount <= 0:
            raise ValueError("amount_cents must be a positive integer")
        rec = tools.escrow_create(key_hash, agent_id, amount)
        return std_output(
            "PASS", 0,
            [f"escrow {rec['escrow_id']} created (simulated)"], proof=rec)
    if action == "release":
        escrow_id = _req_int(payload, "escrow_id")
        rec = tools.escrow_release(key_hash, escrow_id)
        return std_output(
            "PASS", 0,
            [f"escrow {escrow_id} released (simulated, 1% commission "
             f"recorded)"], proof=rec)
    raise ValueError("action must be 'create' or 'release'")


def _wrap_media_check(key_hash: str, payload: dict) -> dict:
    url = _req_str(payload, "file_url")
    data, error = tools.fetch_url_bytes(url)
    if error:
        raise ValueError(f"could not fetch file_url: {error}")
    res = tools.check_media_bytes(data)
    if res["status"] == "authentic":
        return std_output("PASS", 0,
                          ["C2PA/JUMBF signature found — authentic"],
                          proof=res)
    return std_output(
        "WARN", 60,
        ["No C2PA/JUMBF signature found — provenance cannot be verified"],
        proof=res)


def _wrap_locks(key_hash: str, payload: dict) -> dict:
    file_path = _req_str(payload, "file_path")
    agent_id = _req_str(payload, "agent_id")
    action = payload.get("action")
    if action == "acquire":
        ttl = payload.get("ttl_seconds", tools.LOCK_DEFAULT_TTL_S)
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            raise ValueError("ttl_seconds must be an integer")
        res = tools.acquire_lock(key_hash, file_path, agent_id, ttl)
        if not res.get("lock_granted"):
            return std_output(
                "FAIL", 70,
                [f"file is locked by another agent: "
                 f"{res.get('locked_by')}"], proof=res)
        return std_output("PASS", 0,
                          [f"lock acquired on {file_path}"], proof=res)
    if action == "release":
        res = tools.release_lock(key_hash, file_path, agent_id)
        if not res.get("released"):
            return std_output(
                "FAIL", 70,
                [res.get("note", "lock could not be released")], proof=res)
        return std_output("PASS", 0,
                          [f"lock released on {file_path}"], proof=res)
    raise ValueError("action must be 'acquire' or 'release'")


def _wrap_proof(key_hash: str, payload: dict) -> dict:
    details = _req_str(payload, "action_details")
    rec = tools.append_proof(key_hash, details)
    return std_output("PASS", 5,
                      [f"behavior proof {rec['proof_hash']}"],
                      proof=rec["proof_hash"])


def _wrap_spend(key_hash: str, payload: dict) -> dict:
    agent_id = _req_str(payload, "agent_id")
    amount = _req_int(payload, "amount_cents")
    if amount <= 0:
        raise ValueError("amount_cents must be a positive integer")
    action = payload.get("action", "check")
    if action not in ("check", "spend"):
        raise ValueError("action must be 'check' or 'spend'")
    res = tools.authorize_spend(key_hash, agent_id, amount,
                                record=(action == "spend"))
    if res["authorized"]:
        return std_output(
            "PASS", 0,
            [f"spend of {amount}¢ authorized for {agent_id}"], proof=res)
    return std_output(
        "FAIL", 80, [res.get("reason", "spend not authorized")], proof=res)


def _wrap_shadow(key_hash: str, payload: dict) -> dict:
    log_text = payload.get("log_text")
    file_url = payload.get("file_url")
    if log_text:
        if not isinstance(log_text, str):
            raise ValueError("log_text must be a string")
        findings = tools.scan_log_text(log_text)
    elif file_url:
        if not isinstance(file_url, str):
            raise ValueError("file_url must be a string")
        data, error = tools.fetch_url_bytes(file_url)
        if error:
            raise ValueError(f"could not fetch file_url: {error}")
        findings = tools.scan_log_text(
            data.decode("utf-8", errors="ignore"))
    else:
        raise ValueError("log_text or file_url is required")
    if not findings:
        return std_output(
            "PASS", 0, ["no unregistered keys or suspicious hosts found"])
    high = [f for f in findings if f.get("severity") == "high"]
    status = "FAIL" if high else "WARN"
    risk = 90 if high else 50
    return std_output(
        status, risk,
        [f"{f['type']}: {f['evidence']}" for f in findings])


def _wrap_brand(key_hash: str, payload: dict) -> dict:
    colors = payload.get("extracted_colors")
    if (not isinstance(colors, list) or not colors
            or not all(isinstance(c, str) for c in colors)):
        raise ValueError(
            "extracted_colors must be a non-empty list of hex colors")
    palette = tools.get_palette(key_hash)
    if palette is None:
        raise ValueError(
            "no brand palette registered for this key — call "
            "POST /tools/brand-palette first")
    res = tools.brand_check(colors, palette)
    score = int(res["compliance_score"])
    status = "PASS" if score >= 80 else ("WARN" if score >= 50 else "FAIL")
    return std_output(
        status, 100 - score,
        [f"brand compliance {score}% ({res['matched_count']}/"
         f"{res['checked_colors']} colors match)"], proof=res)


def _files_from_payload(payload: dict) -> list[dict]:
    """Accept {files: [{path, content}]} or the single-file shorthand
    {path, content}."""
    files = payload.get("files")
    if files is None:
        content = payload.get("content")
        if not isinstance(content, str):
            raise ValueError(
                "files (list of {path, content}) or content is required")
        files = [{"path": payload.get("path", "app.py"),
                  "content": content}]
    if not isinstance(files, list) or not files:
        raise ValueError("files must be a non-empty list of "
                         "{path, content} objects")
    for f in files:
        if not isinstance(f, dict) or not isinstance(f.get("content"), str):
            raise ValueError(
                "each file needs {path, content} with string content")
    return files


def _wrap_scan(key_hash: str, payload: dict) -> dict:
    files = _files_from_payload(payload)
    findings = []
    for f in files:
        findings.extend(mcp_shield.scan_text_full(
            f.get("path", "app.py"), f["content"]))
    decision = decide(findings, load_policy())
    verdict = decision["verdict"]
    counts = decision.get("counts", {})
    risk = (100 if counts.get("critical")
            else 70 if counts.get("high")
            else 40 if decision.get("secrets")
            else 0)
    status = {"PASS": "PASS", "WARN": "WARN", "FAIL": "FAIL"}[verdict]
    reasons = decision.get("reasons") or ["clean"]
    return std_output(status, risk, reasons,
                      proof={"verdict": verdict, "counts": counts,
                             "secrets": decision.get("secrets")})


def _wrap_fix(key_hash: str, payload: dict) -> dict:
    files = _files_from_payload(payload)
    confirm = payload.get("confirm", False)
    if not isinstance(confirm, bool):
        raise ValueError("confirm must be a boolean")
    if not confirm:
        return std_output(
            "WARN", 30,
            [f"awaiting_confirmation: {len(files)} file(s) — set "
             f"confirm=true to run the fix cycle (covered by this merge's "
             f"flat 25¢ fix price)"],
            proof={"status": "awaiting_confirmation",
                   "file_count": len(files)})
    policy = load_policy()
    done, failed = 0, 0
    notes = []
    for f in files:
        path = f.get("path", "app.py")
        # key_id=None: no per-file charge inside a merge (the merge's
        # flat charge already covers the fix member) and the provenance
        # record goes under key id 0, like marketplace calls.
        res = assurance.run_assurance_cycle(
            path, f["content"], None, policy, key_id=None)
        if res["status"] in ("fixed", "clean"):
            done += 1
            notes.append(f"{path}: {res['status']}")
        else:
            failed += 1
            notes.append(f"{path}: still in quarantine — "
                         f"{res.get('note', '')}")
    if failed:
        return std_output(
            "FAIL", 80, notes,
            proof={"status": "partial", "fixed": done, "failed": failed})
    return std_output("PASS", 0, notes,
                      proof={"status": "fixed", "fixed": done})


_ORIGINAL_RUNNERS = {
    "prompt-gate": _wrap_prompt_gate,
    "memory": _wrap_memory,
    "escrow": _wrap_escrow,
    "media-check": _wrap_media_check,
    "locks": _wrap_locks,
    "proof": _wrap_proof,
    "spend": _wrap_spend,
    "shadow": _wrap_shadow,
    "brand": _wrap_brand,
}


def _run_member_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Run one member tool on one key. Raises ValueError on bad input
    (the caller turns it into a FAIL step)."""
    if tool_id in _V1_RUNNERS:
        return _V1_RUNNERS[tool_id](tool_id, key_hash, payload)
    if tool_id in _ORIGINAL_RUNNERS:
        return _ORIGINAL_RUNNERS[tool_id](key_hash, payload)
    if tool_id == "scan":
        return _wrap_scan(key_hash, payload)
    if tool_id == "fix":
        return _wrap_fix(key_hash, payload)
    raise ValueError(f"unknown tool: {tool_id}")


# ---------------------------------------------------------------------------
# Merge runner — same aggregation rules as gate/pipelines._run_steps.
# ---------------------------------------------------------------------------


def run_merge(merge: dict, key_hash: str, payload: dict,
              fail_fast: bool = True) -> dict:
    """Run a merge's tools in order on one key_hash.

    payload: {"inputs": {tool_id: {...params...}}, "fail_fast": bool}.
    Each tool runs with its own inputs ({} when absent). A step that
    raises becomes a FAIL step with the error as its finding, and
    respects fail_fast like pipelines. Returns the standardized output.
    """
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    inputs = payload.get("inputs", {})
    if not isinstance(inputs, dict):
        raise ValueError("inputs must be an object keyed by tool id")
    if not isinstance(fail_fast, bool):
        raise ValueError("fail_fast must be a boolean")
    started = time.monotonic()
    findings: list[str] = []
    step_results: list[dict] = []
    steps_run: list[str] = []
    stopped_at: str | None = None
    max_risk = 0
    overall = "PASS"
    tool_ids = merge["tool_ids"]
    for index, tool_id in enumerate(tool_ids):
        sub = inputs.get(tool_id, {})
        if not isinstance(sub, dict):
            raise ValueError(
                f"inputs[{tool_id!r}] must be an object")
        try:
            result = _run_member_tool(tool_id, key_hash, sub)
        except Exception as exc:  # a broken step must not kill the merge
            result = std_output("FAIL", 100, [f"{tool_id}: {exc}"])
        steps_run.append(tool_id)
        status = result["status"]
        risk = int(result["risk_score"])
        step_results.append({"step": tool_id, "status": status,
                             "risk_score": risk})
        max_risk = max(max_risk, risk)
        for finding in result.get("findings", []):
            findings.append(f"[{tool_id}] {finding}")
        if status == "FAIL":
            overall = "FAIL"
            if fail_fast:
                stopped_at = tool_id
                for skipped_id in tool_ids[index + 1:]:
                    findings.append(
                        f"[{skipped_id}] skipped: merge stopped at "
                        f"{stopped_at} (fail_fast)")
                break
        elif status == "WARN" and overall != "FAIL":
            overall = "WARN"
    proof = {"merge": merge["id"], "name": merge["name"],
             "fail_fast": bool(fail_fast), "steps_run": steps_run,
             "stopped_at": stopped_at, "step_results": step_results}
    return std_output(overall, max_risk, findings, proof=proof,
                      started_monotonic=started)
