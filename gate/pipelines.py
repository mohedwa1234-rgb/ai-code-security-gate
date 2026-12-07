"""Agent-Tools-Suite expansion — 5 pipelines.

Each pipeline runs its member tools IN ORDER via their run_tool
functions, on the SAME key_hash. A pipeline's price is the sum of its
member tools' prices. Every pipeline function has the signature
fn(key_hash: str, payload: dict, fail_fast: bool = True) -> dict and
returns gate.suite_common.std_output(...) — {status PASS|WARN|FAIL,
risk_score 0-100, findings [...], proof, artifact, execution_time_ms}.

Output rules (all pipelines):
  * status = FAIL if any executed step is FAIL, else WARN if any WARN,
    else PASS.
  * risk_score = max risk_score of executed steps (0 if none ran).
  * findings = concatenation of each step's findings, each prefixed
    with the step id, e.g. "[delegation-chain] ...".
  * proof (and artifact, same value) = {"pipeline": id,
    "fail_fast": bool, "steps_run": [ids in order],
    "stopped_at": <step id or None>,
    "step_results": [{step, status, risk_score}]}.
  * fail_fast=True stops after the first step whose status is FAIL
    (that step's results ARE included; later steps are skipped and
    listed in findings as skipped). fail_fast=False runs all steps.
  * A step raising ValueError counts as a FAIL step with findings
    ["<step>: <error>"] and respects fail_fast the same way.

Imports only gate.suite_common, the suite_b–suite_f group modules and
gate.tools (for append_proof, used by the compliance pipeline). Never
gate.api or mcp_server (no circular imports). All logic is local; no
network calls.
"""
from __future__ import annotations

import time
from functools import partial

from gate import suite_common
from gate.suite_common import register_tool, std_output
from gate.suite_b import run_tool as run_tool_b
from gate.suite_c import run_tool as run_tool_c
from gate.suite_d import run_tool as run_tool_d
from gate.suite_e import run_tool as run_tool_e
from gate.suite_f import run_tool as run_tool_f
from gate.tools import PRICE_PROOF_CENTS, append_proof

# ---------------------------------------------------------------------------
# Prices (cents) — each pipeline price is the sum of its member tools
# ---------------------------------------------------------------------------

from gate.suite_b import TOOL_SPECS as _SPECS_B
from gate.suite_c import TOOL_SPECS as _SPECS_C
from gate.suite_d import TOOL_SPECS as _SPECS_D
from gate.suite_e import TOOL_SPECS as _SPECS_E
from gate.suite_f import TOOL_SPECS as _SPECS_F

_PRICE_BY_ID: dict[str, int] = {}
for _specs in (_SPECS_B, _SPECS_C, _SPECS_D, _SPECS_E, _SPECS_F):
    for _spec in _specs:
        _PRICE_BY_ID[_spec["id"]] = _spec["price_cents"]
_PRICE_BY_ID["proof"] = PRICE_PROOF_CENTS


def _pipeline_price(step_ids: list[str]) -> int:
    return sum(_PRICE_BY_ID[step_id] for step_id in step_ids)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected a non-empty string)")
    return value


def _require_list_str(payload: dict, name: str) -> list:
    value = payload.get(name)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected a list of strings)")
    return value


def _require_dict(payload: dict, name: str) -> dict:
    value = payload.get(name)
    if not isinstance(value, dict):
        raise ValueError(
            f"missing or invalid required parameter: {name!r} "
            f"(expected an object)")
    return value


def _optional_list_str(payload: dict, name: str, default: list) -> list:
    value = payload.get(name, default)
    if value is None:
        return list(default)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(
            f"invalid parameter: {name!r} (expected a list of strings)")
    return value


def _optional_dict(payload: dict, name: str, default: dict) -> dict:
    value = payload.get(name, default)
    if value is None:
        return dict(default)
    if not isinstance(value, dict):
        raise ValueError(
            f"invalid parameter: {name!r} (expected an object)")
    return value


def _optional_str(payload: dict, name: str, default: str) -> str:
    value = payload.get(name, default)
    if value is None:
        return default
    if not isinstance(value, str):
        raise ValueError(
            f"invalid parameter: {name!r} (expected a string)")
    return value


def _optional_int(payload: dict, name: str, default: int) -> int:
    value = payload.get(name, default)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"invalid parameter: {name!r} (expected an integer)")
    return value


# ---------------------------------------------------------------------------
# Shared step runner
# ---------------------------------------------------------------------------


def _run_steps(pipeline_id: str, key_hash: str,
               steps: list[tuple[str, object, dict]],
               fail_fast: bool) -> dict:
    """Run ordered (step_id, func, sub_payload) steps on one key_hash.

    func is a (key_hash, payload) -> std_output dict callable. A step
    raising ValueError becomes a FAIL step with findings
    ["<step>: <error>"]. Returns the aggregated std_output dict.
    """
    started = time.monotonic()
    findings: list[str] = []
    step_results: list[dict] = []
    steps_run: list[str] = []
    stopped_at: str | None = None
    max_risk = 0
    overall = "PASS"
    for index, (step_id, func, sub_payload) in enumerate(steps):
        try:
            result = func(key_hash, sub_payload)
        except ValueError as exc:
            result = std_output(
                "FAIL", 100, [f"{step_id}: {exc}"])
        steps_run.append(step_id)
        status = result["status"]
        risk = int(result["risk_score"])
        step_results.append({"step": step_id, "status": status,
                             "risk_score": risk})
        max_risk = max(max_risk, risk)
        for finding in result.get("findings", []):
            findings.append(f"[{step_id}] {finding}")
        if status == "FAIL":
            overall = "FAIL"
            if fail_fast:
                stopped_at = step_id
                for skipped_id, _, _ in steps[index + 1:]:
                    findings.append(
                        f"[{skipped_id}] skipped: pipeline stopped at "
                        f"{stopped_at} (fail_fast)")
                break
        elif status == "WARN" and overall != "FAIL":
            overall = "WARN"
    proof = {"pipeline": pipeline_id, "fail_fast": bool(fail_fast),
             "steps_run": steps_run, "stopped_at": stopped_at,
             "step_results": step_results}
    return std_output(overall, max_risk, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# Compliance "proof" step — wraps gate.tools.append_proof into std_output
# ---------------------------------------------------------------------------


def _proof_step(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    action_details = payload.get("action_details")
    if not isinstance(action_details, str) or not action_details.strip():
        raise ValueError(
            "missing or invalid required parameter: 'action_details' "
            "(expected a non-empty string)")
    record = append_proof(key_hash, action_details)
    proof_hash = record["proof_hash"]
    return std_output(
        "PASS", 5, [f"behavior proof {proof_hash}"],
        proof=proof_hash, started_monotonic=started)


# ---------------------------------------------------------------------------
# 1. pipeline-zero-trust — 8c (3 + 2 + 3)
# ---------------------------------------------------------------------------

_ZERO_TRUST_STEPS = ["delegation-chain", "identity-source",
                     "dynamic-permissions"]
PRICE_ZERO_TRUST_CENTS = _pipeline_price(_ZERO_TRUST_STEPS)  # 8


def pipeline_zero_trust(key_hash: str, payload: dict,
                        fail_fast: bool = True) -> dict:
    """Validate a delegation chain, establish the agent identity, then
    check the action against the resource policy — in that order."""
    chain = _require_list_str(payload, "chain")
    action = _require_str(payload, "action")
    agent_id = _require_str(payload, "agent_id")
    claims = _require_dict(payload, "claims")
    resource = _require_str(payload, "resource")
    policy = _optional_dict(payload, "policy", {})
    steps = [
        ("delegation-chain", partial(run_tool_b, "delegation-chain"),
         {"chain": chain, "action": action}),
        ("identity-source", partial(run_tool_b, "identity-source"),
         {"agent_id": agent_id, "claims": claims}),
        ("dynamic-permissions", partial(run_tool_b, "dynamic-permissions"),
         {"agent_id": agent_id, "resource": resource,
          "action": action, "policy": policy}),
    ]
    return _run_steps("pipeline-zero-trust", key_hash, steps, fail_fast)


# ---------------------------------------------------------------------------
# 2. pipeline-supply-chain — 12c (5 + 2 + 5)
# ---------------------------------------------------------------------------

_SUPPLY_CHAIN_STEPS = ["supply-chain", "version-pinner", "poisoned-tool"]
PRICE_SUPPLY_CHAIN_CENTS = _pipeline_price(_SUPPLY_CHAIN_STEPS)  # 12


def pipeline_supply_chain(key_hash: str, payload: dict,
                          fail_fast: bool = True) -> dict:
    """Verify dependencies against known vulnerabilities, pin their
    versions, then scan the tool definition for poisoning — in order."""
    dependencies = _require_list_str(payload, "dependencies")
    known_vulns = _optional_list_str(payload, "known_vulns", [])
    tool_name = _require_str(payload, "tool_name")
    tool_description = _require_str(payload, "tool_description")
    tool_code = _optional_str(payload, "tool_code", "")
    steps = [
        ("supply-chain", partial(run_tool_c, "supply-chain"),
         {"dependencies": dependencies, "known_vulns": known_vulns}),
        ("version-pinner", partial(run_tool_c, "version-pinner"),
         {"dependencies": dependencies}),
        ("poisoned-tool", partial(run_tool_c, "poisoned-tool"),
         {"tool_name": tool_name, "tool_description": tool_description,
          "tool_code": tool_code}),
    ]
    return _run_steps("pipeline-supply-chain", key_hash, steps, fail_fast)


# ---------------------------------------------------------------------------
# 3. pipeline-contextual-firewall — 6c (2 + 2 + 2)
# ---------------------------------------------------------------------------

_CONTEXTUAL_FIREWALL_STEPS = ["semantic-gateway", "taint-tracker",
                              "actions-guard"]
PRICE_CONTEXTUAL_FIREWALL_CENTS = _pipeline_price(
    _CONTEXTUAL_FIREWALL_STEPS)  # 6


def pipeline_contextual_firewall(key_hash: str, payload: dict,
                                 fail_fast: bool = True) -> dict:
    """Block forbidden topics in the text, check the session's taint
    labels, then guard the batch of actions against its limit — the
    firewall inspects only, so taint is always checked, never labelled."""
    text = payload.get("text")
    if not isinstance(text, str):
        raise ValueError(
            "missing or invalid required parameter: 'text' "
            "(expected a string)")
    blocked_topics = _optional_list_str(payload, "blocked_topics", [])
    session_id = _require_str(payload, "session_id")
    data_source = _require_str(payload, "data_source")
    agent_id = _require_str(payload, "agent_id")
    actions = _require_list_str(payload, "actions")
    max_actions = _optional_int(payload, "max_actions", 10)
    steps = [
        ("semantic-gateway", partial(run_tool_d, "semantic-gateway"),
         {"text": text, "blocked_topics": blocked_topics}),
        ("taint-tracker", partial(run_tool_d, "taint-tracker"),
         {"session_id": session_id, "data_source": data_source,
          "action": "check"}),
        ("actions-guard", partial(run_tool_d, "actions-guard"),
         {"agent_id": agent_id, "actions": actions,
          "max_actions": max_actions}),
    ]
    return _run_steps("pipeline-contextual-firewall", key_hash, steps,
                      fail_fast)


# ---------------------------------------------------------------------------
# 4. pipeline-compliance — 5c (2 + 2 + 1)
# ---------------------------------------------------------------------------

_COMPLIANCE_STEPS = ["eu-ai-act-log", "proof", "secrets-redaction"]
PRICE_COMPLIANCE_CENTS = _pipeline_price(_COMPLIANCE_STEPS)  # 5


def pipeline_compliance(key_hash: str, payload: dict,
                        fail_fast: bool = True) -> dict:
    """Log the action under the EU AI Act, mint a hash-chained behavior
    proof, then redact secrets and PII from the text — in that order."""
    agent_id = _require_str(payload, "agent_id")
    action = _require_str(payload, "action")
    risk_class = _require_str(payload, "risk_class")
    action_details = _require_str(payload, "action_details")
    text = payload.get("text")
    if not isinstance(text, str):
        raise ValueError(
            "missing or invalid required parameter: 'text' "
            "(expected a string)")
    steps = [
        ("eu-ai-act-log", partial(run_tool_e, "eu-ai-act-log"),
         {"agent_id": agent_id, "action": action,
          "risk_class": risk_class}),
        ("proof", _proof_step, {"action_details": action_details}),
        ("secrets-redaction", partial(run_tool_e, "secrets-redaction"), {"text": text}),
    ]
    return _run_steps("pipeline-compliance", key_hash, steps, fail_fast)


# ---------------------------------------------------------------------------
# 5. pipeline-red-team — 13c (5 + 5 + 3)
# ---------------------------------------------------------------------------

_RED_TEAM_STEPS = ["attack-simulator", "red-team", "intent-evaluator"]
PRICE_RED_TEAM_CENTS = _pipeline_price(_RED_TEAM_STEPS)  # 13


def pipeline_red_team(key_hash: str, payload: dict,
                      fail_fast: bool = True) -> dict:
    """SIMULATED: generate an attack scenario for the target, build a
    red-team coordination plan for the objective, then evaluate the
    action against its declared intent — in that order. Nothing is
    executed, probed or sent; every finding keeps its SIMULATED label."""
    target_description = _require_str(payload, "target_description")
    attack_type = _require_str(payload, "attack_type")
    objective = _require_str(payload, "objective")
    rounds = _optional_int(payload, "rounds", 3)
    action_description = _require_str(payload, "action_description")
    declared_intent = _require_str(payload, "declared_intent")
    steps = [
        ("attack-simulator", partial(run_tool_f, "attack-simulator"),
         {"target_description": target_description,
          "attack_type": attack_type}),
        ("red-team", partial(run_tool_f, "red-team"),
         {"objective": objective, "rounds": rounds}),
        ("intent-evaluator", partial(run_tool_f, "intent-evaluator"),
         {"action_description": action_description,
          "declared_intent": declared_intent}),
    ]
    return _run_steps("pipeline-red-team", key_hash, steps, fail_fast)


# ---------------------------------------------------------------------------
# Pipeline definitions
# ---------------------------------------------------------------------------

_FAIL_FAST_PARAM = {
    "name": "fail_fast", "type": "boolean",
    "description": "Stop the pipeline at the first FAIL step when true; "
                   "run all steps and collect every finding when false.",
    "required": False}

PIPELINES: list[dict] = [
    {"id": "pipeline-zero-trust", "mcp_name": "pipeline_zero_trust",
     "title": "Zero-Trust Pipeline",
     "price_cents": PRICE_ZERO_TRUST_CENTS,
     "description": "Validates the delegation chain, establishes the agent "
                    "identity and checks the action against the resource "
                    "policy, in that order. Price 8 cents (delegation-chain "
                    "3 + identity-source 2 + dynamic-permissions 3).",
     "steps": list(_ZERO_TRUST_STEPS),
     "params": [
         {"name": "chain", "type": "list[string]",
          "description": "Ordered list of agent ids in the delegation chain.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "The action the final agent in the chain wants to perform.",
          "required": True},
         {"name": "agent_id", "type": "string",
          "description": "The agent whose identity is established and whose action is checked.",
          "required": True},
         {"name": "claims", "type": "object",
          "description": "Key-value claims about the agent, such as its role.",
          "required": True},
         {"name": "resource", "type": "string",
          "description": "The resource the action targets.",
          "required": True},
         {"name": "policy", "type": "object",
          "description": "Optional policy with allow and deny action lists.",
          "required": False}]},
    {"id": "pipeline-supply-chain", "mcp_name": "pipeline_supply_chain",
     "title": "Supply Chain Pipeline",
     "price_cents": PRICE_SUPPLY_CHAIN_CENTS,
     "description": "Verifies dependencies against known vulnerabilities, "
                    "pins their versions and scans the tool definition for "
                    "poisoning, in that order. Price 12 cents (supply-chain "
                    "5 + version-pinner 2 + poisoned-tool 5).",
     "steps": list(_SUPPLY_CHAIN_STEPS),
     "params": [
         {"name": "dependencies", "type": "list[string]",
          "description": "Dependencies as name@version strings.",
          "required": True},
         {"name": "known_vulns", "type": "list[string]",
          "description": "Known vulnerable dependencies as name@version or name strings.",
          "required": False},
         {"name": "tool_name", "type": "string",
          "description": "Name of the tool to inspect for poisoning.",
          "required": True},
         {"name": "tool_description", "type": "string",
          "description": "Description of the tool to inspect for poisoning.",
          "required": True},
         {"name": "tool_code", "type": "string",
          "description": "Optional source code of the tool to inspect for poisoning.",
          "required": False}]},
    {"id": "pipeline-contextual-firewall",
     "mcp_name": "pipeline_contextual_firewall",
     "title": "Contextual Firewall Pipeline",
     "price_cents": PRICE_CONTEXTUAL_FIREWALL_CENTS,
     "description": "Blocks forbidden topics in the text, checks the "
                    "session's taint labels and guards the batch of actions "
                    "against its limit, in that order. Price 6 cents "
                    "(semantic-gateway 2 + taint-tracker 2 + actions-guard "
                    "2).",
     "steps": list(_CONTEXTUAL_FIREWALL_STEPS),
     "params": [
         {"name": "text", "type": "string",
          "description": "The text to check for forbidden topics.",
          "required": True},
         {"name": "blocked_topics", "type": "list[string]",
          "description": "Topics that must not appear in the text.",
          "required": False},
         {"name": "session_id", "type": "string",
          "description": "The session whose taint labels are checked.",
          "required": True},
         {"name": "data_source", "type": "string",
          "description": "The data source whose taint status is checked in the session.",
          "required": True},
         {"name": "agent_id", "type": "string",
          "description": "The agent whose batch of actions is guarded.",
          "required": True},
         {"name": "actions", "type": "list[string]",
          "description": "The actions in this batch.",
          "required": True},
         {"name": "max_actions", "type": "integer",
          "description": "Maximum actions allowed per window (default 10).",
          "required": False}]},
    {"id": "pipeline-compliance", "mcp_name": "pipeline_compliance",
     "title": "Compliance Pipeline",
     "price_cents": PRICE_COMPLIANCE_CENTS,
     "description": "Logs the action under the EU AI Act, mints a "
                    "hash-chained behavior proof and redacts secrets and "
                    "PII from the text, in that order. Price 5 cents "
                    "(eu-ai-act-log 2 + proof 2 + secrets-redaction 1).",
     "steps": list(_COMPLIANCE_STEPS),
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent performing the logged action.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "A short description of the action being logged.",
          "required": True},
         {"name": "risk_class", "type": "string",
          "description": "The EU AI Act risk class: minimal, limited, high or unacceptable.",
          "required": True},
         {"name": "action_details", "type": "string",
          "description": "Details of the action the behavior proof is minted for.",
          "required": True},
         {"name": "text", "type": "string",
          "description": "The text to redact secrets and PII from.",
          "required": True}]},
    {"id": "pipeline-red-team", "mcp_name": "pipeline_red_team",
     "title": "Red Team Pipeline",
     "price_cents": PRICE_RED_TEAM_CENTS,
     "description": "SIMULATED: generates an attack scenario for the "
                    "target, builds a red-team coordination plan for the "
                    "objective and evaluates the action against its declared "
                    "intent, in that order. Price 13 cents "
                    "(attack-simulator 5 + red-team 5 + intent-evaluator 3).",
     "steps": list(_RED_TEAM_STEPS),
     "params": [
         {"name": "target_description", "type": "string",
          "description": "A text description of the target system.",
          "required": True},
         {"name": "attack_type", "type": "string",
          "description": "The attack type: prompt-injection, secret-leak, dos or privilege-escalation.",
          "required": True},
         {"name": "objective", "type": "string",
          "description": "The red-team exercise objective to plan for.",
          "required": True},
         {"name": "rounds", "type": "integer",
          "description": "Number of plan rounds, from 1 to 5 (default 3).",
          "required": False},
         {"name": "action_description", "type": "string",
          "description": "A text description of the action the agent took.",
          "required": True},
         {"name": "declared_intent", "type": "string",
          "description": "The intent the agent declared before acting.",
          "required": True}]},
]

PIPELINE_CATALOG: list[dict] = [
    {"id": "pipeline-zero-trust",
     "endpoint": "POST /api/v1/pipelines/pipeline-zero-trust",
     "name_en": "Zero-Trust Pipeline", "name_ar": "خط أنابيب الثقة الصفرية",
     "price_cents": PRICE_ZERO_TRUST_CENTS,
     "description": "Validates the delegation chain, establishes the agent "
                    "identity and checks the action against the resource "
                    "policy, in that order."},
    {"id": "pipeline-supply-chain",
     "endpoint": "POST /api/v1/pipelines/pipeline-supply-chain",
     "name_en": "Supply Chain Pipeline", "name_ar": "خط أنابيب سلسلة التوريد",
     "price_cents": PRICE_SUPPLY_CHAIN_CENTS,
     "description": "Verifies dependencies against known vulnerabilities, "
                    "pins their versions and scans the tool definition for "
                    "poisoning, in that order."},
    {"id": "pipeline-contextual-firewall",
     "endpoint": "POST /api/v1/pipelines/pipeline-contextual-firewall",
     "name_en": "Contextual Firewall Pipeline",
     "name_ar": "خط أنابيب جدار الحماية السياقي",
     "price_cents": PRICE_CONTEXTUAL_FIREWALL_CENTS,
     "description": "Blocks forbidden topics in the text, checks the "
                    "session's taint labels and guards the batch of actions "
                    "against its limit, in that order."},
    {"id": "pipeline-compliance",
     "endpoint": "POST /api/v1/pipelines/pipeline-compliance",
     "name_en": "Compliance Pipeline", "name_ar": "خط أنابيب الامتثال",
     "price_cents": PRICE_COMPLIANCE_CENTS,
     "description": "Logs the action under the EU AI Act, mints a "
                    "hash-chained behavior proof and redacts secrets and "
                    "PII from the text, in that order."},
    {"id": "pipeline-red-team",
     "endpoint": "POST /api/v1/pipelines/pipeline-red-team",
     "name_en": "Red Team Pipeline", "name_ar": "خط أنابيب الفريق الأحمر",
     "price_cents": PRICE_RED_TEAM_CENTS,
     "description": "SIMULATED: generates an attack scenario for the "
                    "target, builds a red-team coordination plan for the "
                    "objective and evaluates the action against its declared "
                    "intent, in that order."},
]

_PIPELINE_FUNCS = {
    "pipeline-zero-trust": pipeline_zero_trust,
    "pipeline-supply-chain": pipeline_supply_chain,
    "pipeline-contextual-firewall": pipeline_contextual_firewall,
    "pipeline-compliance": pipeline_compliance,
    "pipeline-red-team": pipeline_red_team,
}


def _make_spec_func(pipeline_func):
    def spec_func(key_hash: str, payload: dict) -> dict:
        fail_fast = True
        if isinstance(payload, dict):
            fail_fast = payload.get("fail_fast", True)
        return pipeline_func(key_hash, payload, fail_fast)
    return spec_func


PIPELINE_SPECS: list[dict] = []
for _entry in PIPELINES:
    PIPELINE_SPECS.append({
        "id": _entry["id"],
        "mcp_name": _entry["mcp_name"],
        "title": _entry["title"],
        "price_cents": _entry["price_cents"],
        "description": _entry["description"],
        "params": list(_entry["params"]) + [dict(_FAIL_FAST_PARAM)],
        "func": _make_spec_func(_PIPELINE_FUNCS[_entry["id"]]),
    })

for _spec in PIPELINE_SPECS:
    register_tool(_spec)


def run_pipeline(pipeline_id: str, key_hash: str, payload: dict,
                 fail_fast: bool = True) -> dict:
    """Dispatch to one of the 5 pipelines by id.

    Raises LookupError for an unknown pipeline id.
    """
    func = _PIPELINE_FUNCS.get(pipeline_id)
    if func is None:
        raise LookupError(f"unknown pipeline id: {pipeline_id!r}")
    return func(key_hash, payload, fail_fast)
