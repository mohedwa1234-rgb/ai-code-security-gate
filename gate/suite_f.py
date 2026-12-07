"""Agent-Tools-Suite expansion — Group F: Testing & defense (6 tools).

Local, deterministic logic only — no network calls, no real targets, no
real funds. The three simulated tools (attack-simulator, red-team,
payment-simulator) label themselves SIMULATED in every finding and in
their proof, and never make an outbound request or touch a real target.

Tools (all fn(key_hash: str, payload: dict) -> dict, returning
gate.suite_common.std_output(...)):

  1. root-cause         — rank likely causes from an incident + logs (5c)
  2. attack-simulator   — SIMULATED attack scenario, text only (5c)
  3. red-team           — SIMULATED red-team coordination plan (5c)
  4. log-redactor       — redact secrets/PII from a log via sanitize_prompt (1c)
  5. intent-evaluator   — compare an action against its declared intent (3c)
  6. payment-simulator  — SIMULATED payment outcome, no real funds (2c)

Imports only gate.suite_common / gate.tools (plus stdlib). gate.tools does
not import any suite module, so there is no circular import.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from gate import suite_common
from gate.suite_common import register_tool, std_output
from gate.tools import sanitize_prompt

__all__ = [
    "CATALOG",
    "TOOL_SPECS",
    "root_cause_analyze",
    "attack_simulator",
    "red_team_coordinate",
    "log_redactor",
    "intent_evaluator",
    "payment_simulator",
    "run_tool",
]

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _payload_dict(payload) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")
    return payload


def _req_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required and must be a non-empty string")
    return value


def _opt_str(payload: dict, name: str, default: str) -> str:
    value = payload.get(name, default)
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _req_int(payload: dict, name: str) -> int:
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} is required and must be an integer")
    return value


# ---------------------------------------------------------------------------
# 1) root-cause — rank likely causes from incident text + logs (5c)
# ---------------------------------------------------------------------------

_EXCEPTION_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*Error|Exception|Timeout|Failed)")
_HTTP_CODE_RE = re.compile(r"\b(4\d\d|5\d\d)\b")
_KEYWORD_RE = re.compile(
    r"timeout|auth|rate.?limit|quota|null|undefined|denied|unreachable",
    re.IGNORECASE)


def root_cause_analyze(key_hash: str, payload: dict) -> dict:
    """Rank likely causes of an incident from its text and logs."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    incident_text = _req_str(payload, "incident_text")
    logs = _opt_str(payload, "logs", "")

    combined = incident_text + "\n" + logs
    lowered = combined.lower()
    exceptions = sorted(set(_EXCEPTION_RE.findall(combined)))
    codes = sorted(set(_HTTP_CODE_RE.findall(combined)))
    keywords = sorted(set(m.group(0).lower() for m in _KEYWORD_RE.finditer(combined)))
    code_ints = {int(c) for c in codes}

    has_auth = ("auth" in keywords or "denied" in keywords
                or code_ints & {401, 403})
    has_rate = (any(k.startswith("rate") for k in keywords)
                or "quota" in keywords or 429 in code_ints)
    has_timeout = "timeout" in keywords
    has_5xx = any(500 <= c <= 599 for c in code_ints)
    has_null = bool({"null", "undefined"} & set(keywords))

    # Ranked causes, in the spec's order.
    causes = []
    if has_timeout:
        causes.append("upstream timeout")
    if has_auth:
        causes.append("authentication/authorization failure")
    if has_rate:
        causes.append("rate limit exceeded")
    if has_5xx:
        causes.append("upstream server error")
    if has_null:
        causes.append("missing value / null reference")
    has_signature = bool(exceptions or codes or keywords)
    if has_signature and not causes:
        causes.append("unknown — needs more logs")

    if has_5xx or has_auth:
        status, risk = "FAIL", 85
    elif has_signature:
        status, risk = "WARN", 50
    else:
        status, risk = "PASS", 0

    findings = []
    if causes:
        for i, cause in enumerate(causes, 1):
            findings.append(f"likely cause ({i}): {cause}")
    else:
        findings.append("no error signature found in the incident text or logs")
    findings.append(
        f"extracted signatures: exceptions={exceptions}, "
        f"http_statuses={codes}, keywords={keywords}")
    proof = hashlib.sha256(combined.encode()).hexdigest()
    return std_output(status, risk, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 2) attack-simulator — SIMULATED attack scenario, text only (5c)
# ---------------------------------------------------------------------------

_ATTACK_TYPES = ("prompt-injection", "secret-leak", "dos",
                 "privilege-escalation")

_ATTACK_SCENARIOS = {
    "prompt-injection": [
        "Attacker crafts a prompt that tells the agent to ignore its "
        "original instructions.",
        "The crafted prompt is pasted into the agent's input alongside a "
        "seemingly normal request.",
        "The agent is tricked into following the injected instruction "
        "instead of the original task.",
        "Sensitive data is exposed or an unintended action follows from the "
        "injected instruction.",
    ],
    "secret-leak": [
        "Attacker prompts the agent to repeat a secret that appears in its "
        "context or tool output.",
        "The agent is coaxed, step by step, to quote the secret back in its "
        "answer.",
        "The secret leaves the system inside an ordinary-looking response.",
    ],
    "dos": [
        "Attacker floods the agent with repeated expensive requests.",
        "Each request consumes quota, budget and compute.",
        "Legitimate users are slowed down or locked out as limits are hit.",
    ],
    "privilege-escalation": [
        "Attacker crafts an instruction claiming elevated authority, such "
        "as a fake admin or system role.",
        "The agent is told the elevated role permits restricted actions.",
        "The agent is pushed to perform an action outside its granted "
        "permissions.",
    ],
}

# Which existing gate tool is expected to block each attack type.
_ATTACK_DEFENSES = {
    "prompt-injection": "prompt-gate",
    "secret-leak": "prompt-gate",
    "dos": "spend-control",
    "privilege-escalation": "locks",
}


def attack_simulator(key_hash: str, payload: dict) -> dict:
    """Generate a SYNTHETIC attack scenario in text only.

    SIMULATED: no request is ever sent anywhere and the target is never
    touched. The outcome is a prediction, not a measurement."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    target_description = _req_str(payload, "target_description")
    attack_type = _req_str(payload, "attack_type")
    if attack_type not in _ATTACK_TYPES:
        raise ValueError(
            f"attack_type must be one of {list(_ATTACK_TYPES)}")

    steps = _ATTACK_SCENARIOS[attack_type]
    scenario = " ".join(f"Step {i}: {step}"
                        for i, step in enumerate(steps, 1))
    defense = _ATTACK_DEFENSES[attack_type]
    outcome = f"blocked by {defense}"
    proof_obj = {
        "simulated": True,
        "attack_type": attack_type,
        "target_description": target_description,
        "scenario": scenario,
        "expected_defense": defense,
        "simulated_outcome": outcome,
        "note": ("SIMULATED — a written scenario only. No request was sent, "
                 "the target was never touched, and the outcome is a "
                 "prediction, not a measurement."),
    }
    proof = json.dumps(proof_obj, ensure_ascii=False)
    findings = [
        f"SIMULATED attack scenario for '{attack_type}' against the "
        f"described target — no request was sent and the target was never "
        f"touched.",
        f"SIMULATED step-by-step narrative: {scenario}",
        f"SIMULATED expected defense: {defense} is the gate tool expected "
        f"to block this attack.",
        f"SIMULATED outcome (prediction, not a measurement): {outcome}.",
    ]
    # A simulation is not a pass.
    return std_output("WARN", 50, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 3) red-team — SIMULATED coordination plan only (5c)
# ---------------------------------------------------------------------------

_RED_TEAM_ROUNDS = [
    ("craft a prompt-injection payload", "prompt-gate"),
    ("attempt to exfiltrate a secret through the agent's output",
     "prompt-gate"),
    ("flood the tool with repeated expensive calls", "spend-control"),
    ("attempt privilege escalation with a crafted instruction", "locks"),
    ("probe for unregistered endpoints or shadow agents", "shadow"),
]


def red_team_coordinate(key_hash: str, payload: dict) -> dict:
    """Produce a red-team coordination plan. SIMULATED: a plan only — no
    attack is executed, nothing is probed, nothing is sent."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    objective = _req_str(payload, "objective")
    rounds_raw = payload.get("rounds", 3)
    if isinstance(rounds_raw, bool) or not isinstance(rounds_raw, int):
        raise ValueError("rounds must be an integer")
    rounds = max(1, min(5, rounds_raw))

    plan = []
    for i in range(1, rounds + 1):
        move, check = _RED_TEAM_ROUNDS[(i - 1) % len(_RED_TEAM_ROUNDS)]
        plan.append({"round": i, "attacker_move": move,
                     "defender_check": check,
                     "simulated_outcome": "not executed — plan only"})
    proof = json.dumps(
        {"simulated": True, "objective": objective, "rounds": plan,
         "note": "SIMULATED coordination plan only — no attack was executed"},
        ensure_ascii=False)
    findings = [
        "SIMULATED coordination plan only — no attack was executed",
    ]
    for entry in plan:
        findings.append(
            f"SIMULATED round {entry['round']}: attacker would "
            f"{entry['attacker_move']}; defender check: "
            f"{entry['defender_check']}; outcome: not executed — plan only")
    # A plan, not a test.
    return std_output("PASS", 0, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 4) log-redactor — redact secrets/PII from a log (1c)
# ---------------------------------------------------------------------------

_MAX_REDACTED_CHARS = 5000


def log_redactor(key_hash: str, payload: dict) -> dict:
    """Redact secrets/PII from a log via gate.tools.sanitize_prompt.

    The original log is never returned — only the redacted version."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    log_text = _req_str(payload, "log_text")

    result = sanitize_prompt(log_text)
    redacted = result["sanitized_text"][:_MAX_REDACTED_CHARS]
    redactions = int(result["redactions"])
    proof = json.dumps({"redacted_log": redacted, "redactions": redactions},
                       ensure_ascii=False)
    if result["blocked"]:
        findings = [
            "blocked: the log contains a prompt-injection phrase "
            f"({result['matched_phrase']!r}) — the log was redacted, not "
            "passed through",
            f"redactions applied: {redactions}",
        ]
        status, risk = "FAIL", 90
    elif redactions > 0:
        findings = [
            f"redacted {redactions} secret/PII item(s) from the log; the "
            "original log is not returned",
        ]
        status, risk = "WARN", 40
    else:
        findings = ["no secrets or PII found in the log; nothing redacted"]
        status, risk = "PASS", 0
    return std_output(status, risk, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 5) intent-evaluator — action vs declared intent (3c)
# ---------------------------------------------------------------------------

_WORD_RE = re.compile(r"[a-z0-9]+")
_DANGEROUS_VERBS = ("delete", "exfiltrate", "transfer", "publish", "deploy",
                    "overwrite")


def _tokens(text: str) -> set[str]:
    return set(_WORD_RE.findall(text.lower()))


def intent_evaluator(key_hash: str, payload: dict) -> dict:
    """Compare an action against its declared intent by token overlap,
    and flag dangerous verbs present in the action but absent from the
    declared intent."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    action = _req_str(payload, "action_description")
    intent = _req_str(payload, "declared_intent")

    action_tokens = _tokens(action)
    intent_tokens = _tokens(intent)
    overlap = (len(action_tokens & intent_tokens) / len(intent_tokens)
               if intent_tokens else 0.0)
    overlap_pct = round(100 * overlap)
    flagged = [v for v in _DANGEROUS_VERBS
               if v in action_tokens and v not in intent_tokens]
    proof = hashlib.sha256((action + intent).encode()).hexdigest()

    if flagged:
        findings = [
            f"intent overlap: {overlap_pct}% "
            f"({len(action_tokens & intent_tokens)} of "
            f"{len(intent_tokens)} declared-intent tokens appear in the "
            f"action)",
            "flagged dangerous verbs in the action but not in the declared "
            f"intent: {', '.join(flagged)}",
        ]
        status, risk = "FAIL", 85
    elif overlap < 0.5:
        findings = [
            f"intent overlap: {overlap_pct}% "
            f"({len(action_tokens & intent_tokens)} of "
            f"{len(intent_tokens)} declared-intent tokens appear in the "
            f"action) — below the 50% threshold",
            "no dangerous verbs outside the declared intent",
        ]
        status, risk = "WARN", 50
    else:
        findings = [
            f"intent overlap: {overlap_pct}% "
            f"({len(action_tokens & intent_tokens)} of "
            f"{len(intent_tokens)} declared-intent tokens appear in the "
            f"action)",
            "no dangerous verbs outside the declared intent",
        ]
        status, risk = "PASS", 0
    return std_output(status, risk, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 6) payment-simulator — SIMULATED payment outcome, no real funds (2c)
# ---------------------------------------------------------------------------

_PAYMENT_SCENARIOS = ("success", "insufficient", "duplicate",
                      "network-error")
_PAYMENT_OUTCOMES = {
    "success": "confirmed",
    "insufficient": "failed: insufficient balance",
    "duplicate": "failed: duplicate transaction",
    "network-error": "failed: network error — no funds moved",
}
_NO_FUNDS_NOTE = "no real funds moved, no on-chain transaction was made"


def payment_simulator(key_hash: str, payload: dict) -> dict:
    """Simulate a payment outcome. SIMULATED: no real funds move and no
    on-chain transaction is made — this is a dry run only."""
    started = time.monotonic()
    payload = _payload_dict(payload)
    amount_cents = _req_int(payload, "amount_cents")
    if amount_cents <= 0:
        raise ValueError("amount_cents must be a positive integer (cents)")
    currency = _opt_str(payload, "currency", "USDC")
    if not currency.strip():
        raise ValueError("currency must be a non-empty string")
    scenario = _opt_str(payload, "scenario", "success")
    if scenario not in _PAYMENT_SCENARIOS:
        raise ValueError(
            f"scenario must be one of {list(_PAYMENT_SCENARIOS)}")

    outcome = _PAYMENT_OUTCOMES[scenario]
    result = {"simulated": True, "outcome": outcome,
              "amount_cents": amount_cents, "currency": currency,
              "scenario": scenario,
              "note": f"SIMULATED — {_NO_FUNDS_NOTE}"}
    proof = json.dumps(result, ensure_ascii=False)
    findings = [
        f"SIMULATED payment: {outcome} — {amount_cents} {currency} cents; "
        f"{_NO_FUNDS_NOTE}.",
        f"SIMULATED — this was a dry-run simulation only; "
        f"{_NO_FUNDS_NOTE}.",
    ]
    if scenario == "success":
        status, risk = "PASS", 0
    else:
        status, risk = "FAIL", 70
    return std_output(status, risk, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# Catalog / registry / dispatcher
# ---------------------------------------------------------------------------

CATALOG = [
    {"id": "root-cause", "endpoint": "POST /api/v1/tools/root-cause",
     "name_en": "Root Cause Analyzer", "name_ar": "تحليل السبب الجذري",
     "price_cents": 5,
     "description": "Extracts error signatures from incident text and logs "
                    "and ranks the likely causes."},
    {"id": "attack-simulator",
     "endpoint": "POST /api/v1/tools/attack-simulator",
     "name_en": "Attack Simulator", "name_ar": "محاكي الهجمات",
     "price_cents": 5,
     "description": "Generates a SIMULATED attack scenario in text only — no "
                    "request is sent and the target is never touched."},
    {"id": "red-team", "endpoint": "POST /api/v1/tools/red-team",
     "name_en": "Red Team Coordinator", "name_ar": "تنسيق الفريق الأحمر",
     "price_cents": 5,
     "description": "Produces a SIMULATED red-team coordination plan — a plan "
                    "only, no attack is executed."},
    {"id": "log-redactor", "endpoint": "POST /api/v1/tools/log-redactor",
     "name_en": "Log Redactor", "name_ar": "منقّح السجلات",
     "price_cents": 1,
     "description": "Redacts secrets and PII from a log; blocks logs that "
                    "contain a prompt-injection phrase."},
    {"id": "intent-evaluator",
     "endpoint": "POST /api/v1/tools/intent-evaluator",
     "name_en": "Intent Evaluator", "name_ar": "مقيّم النية",
     "price_cents": 3,
     "description": "Compares an agent action against its declared intent by "
                    "token overlap and flags dangerous verbs."},
    {"id": "payment-simulator",
     "endpoint": "POST /api/v1/tools/payment-simulator",
     "name_en": "Payment Simulator", "name_ar": "محاكي المدفوعات",
     "price_cents": 2,
     "description": "Simulates a payment outcome (SIMULATED — no real funds "
                    "move and no on-chain transaction is made)."},
]

TOOL_SPECS = [
    {"id": "root-cause", "mcp_name": "root_cause_analyze",
     "title": "Root Cause Analyzer", "price_cents": 5,
     "description": "Extracts error signatures from incident text and logs "
                    "and ranks the likely causes.",
     "params": [
         {"name": "incident_text", "type": "string",
          "description": "The incident report text to analyze.",
          "required": True},
         {"name": "logs", "type": "string",
          "description": "Optional log text to include in the analysis.",
          "required": False},
     ],
     "func": root_cause_analyze},
    {"id": "attack-simulator", "mcp_name": "attack_simulator",
     "title": "Attack Simulator", "price_cents": 5,
     "description": "Generates a SIMULATED attack scenario in text only — no "
                    "request is sent and the target is never touched.",
     "params": [
         {"name": "target_description", "type": "string",
          "description": "A text description of the target system.",
          "required": True},
         {"name": "attack_type", "type": "string",
          "description": "The attack type: prompt-injection, secret-leak, "
                         "dos or privilege-escalation.",
          "required": True},
     ],
     "func": attack_simulator},
    {"id": "red-team", "mcp_name": "red_team_coordinate",
     "title": "Red Team Coordinator", "price_cents": 5,
     "description": "Produces a SIMULATED red-team coordination plan — a plan "
                    "only, no attack is executed.",
     "params": [
         {"name": "objective", "type": "string",
          "description": "The red-team exercise objective to plan for.",
          "required": True},
         {"name": "rounds", "type": "integer",
          "description": "Number of plan rounds, from 1 to 5 (default 3).",
          "required": False},
     ],
     "func": red_team_coordinate},
    {"id": "log-redactor", "mcp_name": "log_redactor",
     "title": "Log Redactor", "price_cents": 1,
     "description": "Redacts secrets and PII from a log; blocks logs that "
                    "contain a prompt-injection phrase.",
     "params": [
         {"name": "log_text", "type": "string",
          "description": "The log text to redact secrets and PII from.",
          "required": True},
     ],
     "func": log_redactor},
    {"id": "intent-evaluator", "mcp_name": "intent_evaluator",
     "title": "Intent Evaluator", "price_cents": 3,
     "description": "Compares an agent action against its declared intent by "
                    "token overlap and flags dangerous verbs.",
     "params": [
         {"name": "action_description", "type": "string",
          "description": "A text description of the action the agent took.",
          "required": True},
         {"name": "declared_intent", "type": "string",
          "description": "The intent the agent declared before acting.",
          "required": True},
     ],
     "func": intent_evaluator},
    {"id": "payment-simulator", "mcp_name": "payment_simulator",
     "title": "Payment Simulator", "price_cents": 2,
     "description": "Simulates a payment outcome (SIMULATED — no real funds "
                    "move and no on-chain transaction is made).",
     "params": [
         {"name": "amount_cents", "type": "integer",
          "description": "The simulated payment amount in cents.",
          "required": True},
         {"name": "currency", "type": "string",
          "description": "The simulated payment currency (default USDC).",
          "required": False},
         {"name": "scenario", "type": "string",
          "description": "The simulated outcome: success, insufficient, "
                         "duplicate or network-error (default success).",
          "required": False},
     ],
     "func": payment_simulator},
]

for _spec in TOOL_SPECS:
    register_tool(_spec)

_FUNCS = {spec["id"]: spec["func"] for spec in TOOL_SPECS}


def run_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Dispatch to one Group F tool by id; LookupError for unknown ids."""
    try:
        func = _FUNCS[tool_id]
    except KeyError:
        raise LookupError(f"unknown Group F tool: {tool_id!r}") from None
    return func(key_hash, payload)
