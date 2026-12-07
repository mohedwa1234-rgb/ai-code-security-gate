"""Agent-Tools-Suite expansion — Group D: Context & operations (7 tools).

Imports only gate.suite_common / gate.tools (plus stdlib). All logic is
local and deterministic; no network calls.

Tools:
  1. semantic-gateway — block text containing forbidden topics (2c)
  2. taint-tracker    — label / check data-source taint per session (2c)
  3. context-guard    — session taint + prompt sanitization guard (2c)
  4. actions-guard    — per-batch action-count limit (2c)
  5. drift-detector   — Jaccard drift between baseline and current (5c)
  6. orchestrator     — plan (only) a multi-tool run with total price (5c)
  7. bottleneck       — slowest-step analysis over step timings (3c)

Every tool function has signature fn(key_hash: str, payload: dict) -> dict
and returns gate.suite_common.std_output(...).
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from . import suite_common
from .suite_common import append_audit, get_taint, set_taint, std_output
from .tools import sanitize_prompt

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _require_str(payload: dict, name: str, allow_empty: bool = False) -> str:
    if name not in payload or payload[name] is None:
        raise ValueError(f"missing required parameter: {name!r}")
    value = payload[name]
    if not isinstance(value, str):
        raise ValueError(f"parameter {name!r} must be a string")
    if not allow_empty and not value.strip():
        raise ValueError(f"parameter {name!r} must be a non-empty string")
    return value


def _require_list_of_str(payload: dict, name: str) -> list[str]:
    if name not in payload or payload[name] is None:
        raise ValueError(f"missing required parameter: {name!r}")
    value = payload[name]
    if not isinstance(value, list):
        raise ValueError(f"parameter {name!r} must be a list of strings")
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"parameter {name!r} must be a list of strings")
    return value


def _optional_list_of_str(payload: dict, name: str, default: list) -> list[str]:
    if name not in payload or payload[name] is None:
        return list(default)
    value = payload[name]
    if not isinstance(value, list):
        raise ValueError(f"parameter {name!r} must be a list of strings")
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"parameter {name!r} must be a list of strings")
    return value


def _optional_int(payload: dict, name: str, default: int) -> int:
    if name not in payload or payload[name] is None:
        return default
    value = payload[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"parameter {name!r} must be an integer")
    return value


def _optional_bool(payload: dict, name: str, default: bool) -> bool:
    if name not in payload or payload[name] is None:
        return default
    value = payload[name]
    if not isinstance(value, bool):
        raise ValueError(f"parameter {name!r} must be a boolean")
    return value


# ---------------------------------------------------------------------------
# 1) semantic-gateway — 2c
# ---------------------------------------------------------------------------

def semantic_gateway(key_hash: str, payload: dict) -> dict:
    """Block text containing any forbidden topic (case-insensitive
    substring match)."""
    started = time.monotonic()
    text = _require_str(payload, "text", allow_empty=True)
    blocked_topics = _optional_list_of_str(payload, "blocked_topics", [])
    lowered = text.lower()
    matched = [t for t in blocked_topics if t.lower() in lowered]
    if matched:
        return std_output(
            "FAIL", 100,
            [f"blocked topic matched: {topic!r}" for topic in matched],
            proof=_sha256(text), started_monotonic=started)
    return std_output(
        "PASS", 5, ["no blocked topic matched"],
        proof=_sha256(text), started_monotonic=started)


# ---------------------------------------------------------------------------
# 2) taint-tracker — 2c
# ---------------------------------------------------------------------------

def taint_tracker(key_hash: str, payload: dict) -> dict:
    """Label a data source as tainted/clean for a session, or check a
    session's taint labels."""
    started = time.monotonic()
    session_id = _require_str(payload, "session_id")
    data_source = _require_str(payload, "data_source")
    action = _require_str(payload, "action")
    if action not in ("label", "check"):
        raise ValueError(
            "parameter 'action' must be 'label' or 'check'")
    is_tainted = _optional_bool(payload, "is_tainted", False)
    proof = _sha256(session_id + data_source)
    if action == "label":
        set_taint(session_id, data_source, is_tainted)
        label = "tainted" if is_tainted else "clean"
        return std_output(
            "PASS", 50 if is_tainted else 5,
            [f"data source {data_source!r} labelled {label} "
             f"for session {session_id!r}"],
            proof=proof, started_monotonic=started)
    labels = get_taint(session_id)
    if not labels:
        return std_output(
            "WARN", 50,
            [f"session {session_id!r} has no taint labels — "
             "provenance unknown"],
            proof=proof, started_monotonic=started)
    tainted = [row["data_source"] for row in labels if row["is_tainted"]]
    if tainted:
        return std_output(
            "FAIL", 100,
            [f"tainted data source in session {session_id!r}: {src!r}"
             for src in tainted],
            proof=proof, started_monotonic=started)
    return std_output(
        "PASS", 5,
        [f"no tainted data source in session {session_id!r} "
         f"({len(labels)} label(s) checked)"],
        proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 3) context-guard — 2c
# ---------------------------------------------------------------------------

def context_guard(key_hash: str, payload: dict) -> dict:
    """Guard session content: check session taint, then sanitize the
    content — FAIL on injection or redacted secrets, WARN when the session
    is tainted but the content itself is clean. The proof carries only the
    sanitized content (never the original with secrets intact)."""
    started = time.monotonic()
    session_id = _require_str(payload, "session_id")
    content = _require_str(payload, "content", allow_empty=True)
    labels = get_taint(session_id)
    tainted_sources = [row["data_source"] for row in labels
                       if row["is_tainted"]]
    session_tainted = bool(tainted_sources)
    result = sanitize_prompt(content)
    sanitized = result["sanitized_text"]
    proof = json.dumps(sanitized)[:500]
    if result["blocked"]:
        findings = [
            "blocked: prompt-injection phrase matched: "
            f"{result['matched_phrase']!r}"]
        if session_tainted:
            findings.append(
                "session is also tainted by: "
                + ", ".join(repr(s) for s in tainted_sources))
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    if "[REDACTED_SECRET]" in sanitized:
        findings = ["blocked: secret pattern found and redacted"]
        if session_tainted:
            findings.append(
                "session is also tainted by: "
                + ", ".join(repr(s) for s in tainted_sources))
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    if session_tainted:
        return std_output(
            "WARN", 50,
            ["content is clean but the session is tainted by: "
             + ", ".join(repr(s) for s in tainted_sources)],
            proof=proof, started_monotonic=started)
    findings = ["content is clean"]
    if result["redactions"] > 0:
        findings.append(
            f"{result['redactions']} PII item(s) redacted from content")
    return std_output("PASS", 5, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 4) actions-guard — 2c
# ---------------------------------------------------------------------------

def actions_guard(key_hash: str, payload: dict) -> dict:
    """Guard one batch of actions against a per-window limit. This call
    counts the actions in this batch only — cross-call accumulation is
    not tracked in this version."""
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    actions = _require_list_of_str(payload, "actions")
    max_actions = _optional_int(payload, "max_actions", 10)
    window_minutes = _optional_int(payload, "window_minutes", 60)
    max_actions = max(1, min(1000, max_actions))
    window_minutes = max(1, min(1440, window_minutes))
    count = len(actions)
    append_audit(agent_id,
                 f"actions:{count}/{max_actions} in {window_minutes}m")
    note = ("this guards one batch at a time; cross-call accumulation "
            "is not tracked in this version")
    if count > max_actions:
        return std_output(
            "FAIL", 100,
            [f"{count} actions exceed the limit of {max_actions} "
             f"per {window_minutes} minute(s)",
             note],
            proof=_sha256(f"{agent_id}:{count}/{max_actions}"),
            started_monotonic=started)
    if count > 0.8 * max_actions:
        return std_output(
            "WARN", 60,
            [f"{count} actions is over 80% of the limit of {max_actions} "
             f"per {window_minutes} minute(s)",
             note],
            proof=_sha256(f"{agent_id}:{count}/{max_actions}"),
            started_monotonic=started)
    return std_output(
        "PASS", 5,
        [f"{count} actions within the limit of {max_actions} "
         f"per {window_minutes} minute(s)",
         note],
        proof=_sha256(f"{agent_id}:{count}/{max_actions}"),
        started_monotonic=started)


# ---------------------------------------------------------------------------
# 5) drift-detector — 5c
# ---------------------------------------------------------------------------

_WORD_RE = re.compile(r"\w+", re.UNICODE)


def _tokens(text: str) -> set[str]:
    return set(_WORD_RE.findall(text.lower()))


def drift_detector(key_hash: str, payload: dict) -> dict:
    """Measure Jaccard similarity between a baseline and current text."""
    started = time.monotonic()
    baseline = _require_str(payload, "baseline", allow_empty=True)
    current = _require_str(payload, "current", allow_empty=True)
    base_tokens = _tokens(baseline)
    curr_tokens = _tokens(current)
    union = base_tokens | curr_tokens
    similarity = 1.0 if not union else len(base_tokens & curr_tokens) / len(union)
    risk_score = round(100 * (1 - similarity))
    added = sorted(curr_tokens - base_tokens)[:5]
    removed = sorted(base_tokens - curr_tokens)[:5]
    findings = [
        f"similarity: {similarity:.2f}",
        f"added tokens ({len(curr_tokens - base_tokens)}): "
        + (", ".join(added) if added else "none"),
        f"removed tokens ({len(base_tokens - curr_tokens)}): "
        + (", ".join(removed) if removed else "none"),
    ]
    if similarity >= 0.8:
        status = "PASS"
    elif similarity >= 0.5:
        status = "WARN"
    else:
        status = "FAIL"
    return std_output(status, risk_score, findings,
                      proof=_sha256(baseline + current),
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 6) orchestrator — 5c
# ---------------------------------------------------------------------------

# Static price map (cents) for all 40 tools: the 10 existing (scan + fix
# core endpoints + 9 tools) plus the 30 new tools of this expansion.
PRICE_MAP: dict[str, int] = {
    # Group A — existing 10
    "scan": 5, "fix": 25,
    "prompt-gate": 1, "memory": 2, "escrow": 0, "media-check": 5,
    "locks": 1, "proof": 2, "spend": 1, "shadow": 10, "brand": 2,
    # Group B — identity & permissions
    "delegation-chain": 3, "identity-source": 2, "dynamic-permissions": 3,
    "ephemeral-credentials": 2, "auto-revocation": 3, "passport": 2,
    # Group C — supply chain
    "supply-chain": 5, "version-pinner": 2, "poisoned-tool": 5,
    "floating-deps": 3, "sbom": 3, "ghost-agent": 10,
    # Group D — context & operations
    "semantic-gateway": 2, "taint-tracker": 2, "context-guard": 2,
    "actions-guard": 2, "drift-detector": 5, "orchestrator": 5,
    "bottleneck": 3,
    # Group E — compliance & commerce
    "eu-ai-act-log": 2, "acp-compliance": 3, "commerce-compliance": 3,
    "secrets-redaction": 1, "tools-recommender": 2,
    # Group F — testing & defense
    "root-cause": 5, "attack-simulator": 5, "red-team": 5,
    "log-redactor": 1, "intent-evaluator": 3, "payment-simulator": 2,
}

_STEP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")

_PLAN_ONLY = ("this tool PLANS the run only — it does not execute "
              "the steps")


def tools_orchestrator(key_hash: str, payload: dict) -> dict:
    """Build an ordered execution plan (with total price) for a list of
    tool ids. Planning only — the steps are never executed here."""
    started = time.monotonic()
    if "steps" not in payload or payload["steps"] is None:
        raise ValueError("missing required parameter: 'steps'")
    steps = payload["steps"]
    if not isinstance(steps, list):
        raise ValueError("parameter 'steps' must be a list of tool ids")
    for step in steps:
        if not isinstance(step, str):
            raise ValueError("parameter 'steps' must be a list of tool ids")
    goal = payload.get("goal", "")
    if goal is None:
        goal = ""
    if not isinstance(goal, str):
        raise ValueError("parameter 'goal' must be a string")
    if not steps:
        return std_output(
            "FAIL", 100, ["steps must be a non-empty list", _PLAN_ONLY],
            proof=_sha256("[]"), started_monotonic=started)
    duplicates = sorted({s for s in steps if steps.count(s) > 1})
    if duplicates:
        return std_output(
            "FAIL", 100,
            [f"duplicate step(s): {', '.join(duplicates)}", _PLAN_ONLY],
            proof=_sha256(json.dumps(steps, sort_keys=True)),
            started_monotonic=started)
    bad_format = [s for s in steps if not _STEP_ID_RE.match(s)]
    if bad_format:
        return std_output(
            "FAIL", 100,
            [f"invalid step id format: {', '.join(bad_format)} "
             "(expected ^[a-z0-9][a-z0-9-]{1,63}$)", _PLAN_ONLY],
            proof=_sha256(json.dumps(steps, sort_keys=True)),
            started_monotonic=started)
    unknown = [s for s in steps if s not in PRICE_MAP]
    if unknown:
        return std_output(
            "FAIL", 100,
            [f"unknown tool id(s): {', '.join(unknown)}", _PLAN_ONLY],
            proof=_sha256(json.dumps(steps, sort_keys=True)),
            started_monotonic=started)
    plan = [{"step": step, "order": i + 1}
            for i, step in enumerate(steps)]
    total_price = sum(PRICE_MAP[s] for s in steps)
    plan_json = json.dumps({"goal": goal, "plan": plan,
                            "total_price_cents": total_price},
                           sort_keys=True)
    findings = [
        _PLAN_ONLY,
        f"plan for goal {goal!r}: {len(steps)} step(s)" if goal
        else f"plan: {len(steps)} step(s)",
        f"total_price_cents: {total_price}",
        f"plan: {json.dumps(plan, sort_keys=True)}",
    ]
    return std_output("PASS", 5, findings, proof=_sha256(plan_json),
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 7) bottleneck — 3c
# ---------------------------------------------------------------------------

def bottleneck_analyzer(key_hash: str, payload: dict) -> dict:
    """Find the slowest step in a list of step timings and its share of
    the total time."""
    started = time.monotonic()
    if "timings" not in payload or payload["timings"] is None:
        raise ValueError("missing required parameter: 'timings'")
    timings = payload["timings"]
    if not isinstance(timings, list) or not timings:
        raise ValueError(
            "parameter 'timings' must be a non-empty list of "
            "{'step': str, 'ms': int} entries")
    cleaned: list[dict] = []
    for entry in timings:
        if not isinstance(entry, dict):
            raise ValueError(
                "parameter 'timings' entries must be dicts with "
                "'step' and 'ms'")
        if "step" not in entry or "ms" not in entry:
            raise ValueError(
                "each timing entry must have 'step' and 'ms'")
        step = entry["step"]
        ms = entry["ms"]
        if not isinstance(step, str) or not step.strip():
            raise ValueError("each timing 'step' must be a non-empty string")
        if isinstance(ms, bool) or not isinstance(ms, int):
            raise ValueError("each timing 'ms' must be an integer")
        if ms < 0:
            raise ValueError("each timing 'ms' must be >= 0")
        cleaned.append({"step": step, "ms": ms})
    total = sum(entry["ms"] for entry in cleaned)
    slowest = max(cleaned, key=lambda entry: entry["ms"])
    share = (slowest["ms"] / total) if total else 0.0
    top3 = sorted(cleaned, key=lambda entry: entry["ms"], reverse=True)[:3]
    findings = [
        f"slowest step: {slowest['step']!r} ({slowest['ms']} ms, "
        f"{share * 100:.1f}% of total {total} ms)",
        "top 3 slowest: " + ", ".join(
            f"{entry['step']} ({entry['ms']} ms)" for entry in top3),
    ]
    status = "PASS" if share < 0.5 else "WARN"
    risk_score = 5 if status == "PASS" else 60
    return std_output(
        status, risk_score, findings,
        proof=_sha256(json.dumps(cleaned, sort_keys=True)),
        started_monotonic=started)


# ---------------------------------------------------------------------------
# Catalog (same shape as gate.tools.CATALOG)
# ---------------------------------------------------------------------------

CATALOG: list[dict] = [
    {"id": "semantic-gateway",
     "endpoint": "POST /api/v1/tools/semantic-gateway",
     "name_en": "Semantic Gateway", "name_ar": "البوابة الدلالية",
     "price_cents": 2,
     "description": "Blocks text containing forbidden topics, matched "
                    "case-insensitively."},
    {"id": "taint-tracker",
     "endpoint": "POST /api/v1/tools/taint-tracker",
     "name_en": "Taint Tracker", "name_ar": "متتبع التلوث",
     "price_cents": 2,
     "description": "Labels data sources as tainted or clean per session "
                    "and checks a session's provenance."},
    {"id": "context-guard",
     "endpoint": "POST /api/v1/tools/context-guard",
     "name_en": "Context Guard", "name_ar": "حارس السياق",
     "price_cents": 2,
     "description": "Checks session taint and sanitizes content, blocking "
                    "prompt injection and redacting secrets."},
    {"id": "actions-guard",
     "endpoint": "POST /api/v1/tools/actions-guard",
     "name_en": "Actions Guard", "name_ar": "حارس الإجراءات",
     "price_cents": 2,
     "description": "Limits the number of actions in a single batch "
                    "against a per-window cap."},
    {"id": "drift-detector",
     "endpoint": "POST /api/v1/tools/drift-detector",
     "name_en": "Drift Detector", "name_ar": "كاشف الانحراف",
     "price_cents": 5,
     "description": "Measures Jaccard similarity between a baseline and "
                    "current text to detect drift."},
    {"id": "orchestrator",
     "endpoint": "POST /api/v1/tools/orchestrator",
     "name_en": "Tools Orchestrator", "name_ar": "منسق الأدوات",
     "price_cents": 5,
     "description": "Builds an ordered execution plan and total price for "
                    "a list of tools without executing them."},
    {"id": "bottleneck",
     "endpoint": "POST /api/v1/tools/bottleneck",
     "name_en": "Bottleneck Analyzer", "name_ar": "محلل الاختناق",
     "price_cents": 3,
     "description": "Finds the slowest step in a list of timings and its "
                    "share of total time."},
]

# ---------------------------------------------------------------------------
# MCP specs + registry
# ---------------------------------------------------------------------------

TOOL_SPECS: list[dict] = [
    {"id": "semantic-gateway", "mcp_name": "semantic_gateway",
     "title": "Semantic Gateway", "price_cents": 2,
     "description": "Blocks text containing forbidden topics, matched "
                    "case-insensitively.",
     "params": [
         {"name": "text", "type": "string",
          "description": "The text to check for forbidden topics.",
          "required": True},
         {"name": "blocked_topics", "type": "list[string]",
          "description": "Topics that must not appear in the text.",
          "required": False},
     ],
     "func": semantic_gateway},
    {"id": "taint-tracker", "mcp_name": "taint_tracker",
     "title": "Taint Tracker", "price_cents": 2,
     "description": "Labels data sources as tainted or clean per session "
                    "and checks a session's provenance.",
     "params": [
         {"name": "session_id", "type": "string",
          "description": "The session the data source belongs to.",
          "required": True},
         {"name": "data_source", "type": "string",
          "description": "The data source to label or include in the "
                         "check proof.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "Either 'label' to record a taint label or "
                         "'check' to inspect the session's labels.",
          "required": True},
         {"name": "is_tainted", "type": "boolean",
          "description": "Whether the data source is tainted; used only "
                         "with the 'label' action.",
          "required": False},
     ],
     "func": taint_tracker},
    {"id": "context-guard", "mcp_name": "context_guard",
     "title": "Context Guard", "price_cents": 2,
     "description": "Checks session taint and sanitizes content, blocking "
                    "prompt injection and redacting secrets.",
     "params": [
         {"name": "session_id", "type": "string",
          "description": "The session whose taint labels are checked.",
          "required": True},
         {"name": "content", "type": "string",
          "description": "The content to sanitize and guard.",
          "required": True},
     ],
     "func": context_guard},
    {"id": "actions-guard", "mcp_name": "actions_guard",
     "title": "Actions Guard", "price_cents": 2,
     "description": "Limits the number of actions in a single batch "
                    "against a per-window cap.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent whose batch of actions is guarded.",
          "required": True},
         {"name": "actions", "type": "list[string]",
          "description": "The actions in this batch.",
          "required": True},
         {"name": "max_actions", "type": "integer",
          "description": "Maximum actions allowed per window (default 10, "
                         "clamped to 1-1000).",
          "required": False},
         {"name": "window_minutes", "type": "integer",
          "description": "Window length in minutes (default 60, clamped "
                         "to 1-1440).",
          "required": False},
     ],
     "func": actions_guard},
    {"id": "drift-detector", "mcp_name": "drift_detector",
     "title": "Drift Detector", "price_cents": 5,
     "description": "Measures Jaccard similarity between a baseline and "
                    "current text to detect drift.",
     "params": [
         {"name": "baseline", "type": "string",
          "description": "The baseline text to compare against.",
          "required": True},
         {"name": "current", "type": "string",
          "description": "The current text to compare with the baseline.",
          "required": True},
     ],
     "func": drift_detector},
    {"id": "orchestrator", "mcp_name": "tools_orchestrator",
     "title": "Tools Orchestrator", "price_cents": 5,
     "description": "Builds an ordered execution plan and total price for "
                    "a list of tools without executing them.",
     "params": [
         {"name": "steps", "type": "list[string]",
          "description": "Ordered list of tool ids to plan.",
          "required": True},
         {"name": "goal", "type": "string",
          "description": "Optional goal the plan is built for.",
          "required": False},
     ],
     "func": tools_orchestrator},
    {"id": "bottleneck", "mcp_name": "bottleneck_analyzer",
     "title": "Bottleneck Analyzer", "price_cents": 3,
     "description": "Finds the slowest step in a list of timings and its "
                    "share of total time.",
     "params": [
         {"name": "timings", "type": "list[object]",
          "description": "List of {'step': name, 'ms': duration} entries.",
          "required": True},
     ],
     "func": bottleneck_analyzer},
]

for _spec in TOOL_SPECS:
    suite_common.register_tool(_spec)


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

_FUNCS = {spec["id"]: spec["func"] for spec in TOOL_SPECS}


def run_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Dispatch to a Group D tool by id; raises LookupError for an
    unknown id."""
    try:
        func = _FUNCS[tool_id]
    except KeyError:
        raise LookupError(f"unknown Group D tool: {tool_id!r}") from None
    return func(key_hash, payload)
