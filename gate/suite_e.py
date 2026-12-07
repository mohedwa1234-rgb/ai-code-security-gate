"""Agent-Tools-Suite expansion — Group E: Compliance & commerce (5 tools).

  * eu-ai-act-log       — EU AI Act event logging (2¢)
  * acp-compliance      — Agent Communication Protocol manifest check (3¢)
  * commerce-compliance — transaction sanctions / currency / size check (3¢)
  * secrets-redaction   — redact secrets & PII before storage (1¢)
  * tools-recommender   — keyword-based tool recommendations (2¢)

All logic is local and deterministic; no network calls. Imports only
gate.suite_common and gate.tools (plus stdlib) — never other suite_*
modules. Every tool returns gate.suite_common.std_output(...).
"""
from __future__ import annotations

import hashlib
import json
import time

from gate.suite_common import append_audit, register_tool, std_output
from gate.tools import sanitize_prompt

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} is required and must be a non-empty string")
    return value


def _require_dict(payload: dict, name: str) -> dict:
    value = payload.get(name)
    if not isinstance(value, dict):
        raise ValueError(f"{name} is required and must be an object (dict)")
    return value


def _canonical(payload: dict) -> str:
    """Canonical JSON — sorted keys, compact separators."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------------------
# 1) EU AI Act log — 2¢
# ---------------------------------------------------------------------------

_RISK_CLASSES = ("minimal", "limited", "high", "unacceptable")


def eu_ai_act_log(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    action = _require_str(payload, "action")
    risk_class = _require_str(payload, "risk_class")
    if risk_class not in _RISK_CLASSES:
        raise ValueError(
            f"risk_class must be one of {list(_RISK_CLASSES)}; "
            f"got {risk_class!r}")
    record = append_audit(agent_id, f"eu-ai-act:{risk_class}:{action}")
    proof = record["curr_hash"]
    if risk_class == "unacceptable":
        return std_output(
            "FAIL", 100,
            ["use is prohibited under the EU AI Act"],
            proof=proof, started_monotonic=started)
    if risk_class == "high":
        return std_output(
            "WARN", 70,
            ["high-risk obligations apply — human oversight and logging "
             "required"],
            proof=proof, started_monotonic=started)
    if risk_class == "limited":
        return std_output(
            "PASS", 30,
            ["limited-risk action logged; transparency obligations apply"],
            proof=proof, started_monotonic=started)
    return std_output(
        "PASS", 5, ["minimal-risk action logged under the EU AI Act"],
        proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 2) ACP compliance — 3¢
# ---------------------------------------------------------------------------

_ACP_REQUIRED_FIELDS = ("name", "version", "description", "auth",
                        "capabilities")


def acp_compliance(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    manifest = _require_dict(payload, "manifest")
    try:
        proof = _sha256_hex(_canonical(manifest))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"manifest must be JSON-serializable: {exc}") from exc
    missing = []
    for field in _ACP_REQUIRED_FIELDS:
        value = manifest.get(field)
        if field == "capabilities":
            if not isinstance(value, list) or not value:
                missing.append(field)
        elif value is None:
            missing.append(field)
    if "name" in missing or "version" in missing:
        return std_output(
            "FAIL", 100,
            [f"missing required field: {field}" for field in missing],
            proof=proof, started_monotonic=started)
    if missing:
        return std_output(
            "WARN", 50,
            [f"missing required field: {field}" for field in missing],
            proof=proof, started_monotonic=started)
    return std_output(
        "PASS", 5, ["ACP manifest has all required fields"],
        proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 3) Commerce compliance — 3¢
# ---------------------------------------------------------------------------

_ALLOWED_CURRENCIES = {"USD", "USDC", "EUR"}
_BLOCKED_REGIONS = {"KP", "IR", "SY", "RU"}
_LARGE_TRANSACTION_CENTS = 100000  # $1000


def commerce_compliance(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    transaction = _require_dict(payload, "transaction")
    amount = transaction.get("amount_cents")
    currency = transaction.get("currency")
    region = transaction.get("region")
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise ValueError("transaction.amount_cents is required and must be "
                         "an integer (cents)")
    if not isinstance(currency, str) or not currency.strip():
        raise ValueError("transaction.currency is required and must be "
                         "a string")
    if not isinstance(region, str) or not region.strip():
        raise ValueError("transaction.region is required and must be a string")
    try:
        proof = _sha256_hex(_canonical(transaction))
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"transaction must be JSON-serializable: {exc}") from exc
    currency_norm = currency.strip().upper()
    region_norm = region.strip().upper()
    failures = []
    if amount <= 0:
        failures.append("amount_cents must be greater than 0")
    if currency_norm not in _ALLOWED_CURRENCIES:
        failures.append(f"currency {currency!r} is not allowed "
                        f"(allowed: USD, USDC, EUR)")
    if region_norm in _BLOCKED_REGIONS:
        failures.append(f"region {region_norm} is sanctioned")
    if failures:
        return std_output("FAIL", 100, failures, proof=proof,
                          started_monotonic=started)
    if amount > _LARGE_TRANSACTION_CENTS:
        return std_output(
            "WARN", 50,
            [f"amount ${amount / 100:.2f} exceeds $1000 — large-transaction "
             "review required"],
            proof=proof, started_monotonic=started)
    return std_output(
        "PASS", 5, ["transaction passed commerce compliance checks"],
        proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 4) Secrets redaction — 1¢
# ---------------------------------------------------------------------------

_MAX_REDACTED_CHARS = 2000


def secrets_redaction(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    text = payload.get("text")
    if not isinstance(text, str):
        raise ValueError("text is required and must be a string")
    result = sanitize_prompt(text)
    redacted_text = result["sanitized_text"][:_MAX_REDACTED_CHARS]
    proof = _canonical({"redacted_text": redacted_text,
                        "redactions": result["redactions"],
                        "blocked": result["blocked"]})
    if result["blocked"]:
        findings = ["prompt injection blocked: matched phrase "
                    f"{result['matched_phrase']!r}"]
        if result["redactions"]:
            findings.append(
                f"redacted {result['redactions']} secret(s)/PII item(s)")
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    if result["redactions"] > 0:
        return std_output(
            "WARN", 50,
            [f"redacted {result['redactions']} secret(s)/PII item(s) "
             "from text"],
            proof=proof, started_monotonic=started)
    return std_output(
        "PASS", 5, ["no secrets, PII or injection phrases found"],
        proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 5) Tools recommender — 2¢
# ---------------------------------------------------------------------------

# Static keyword map covering all 41 tool ids (11 existing + 30 new).
# NOTE: the brief says "40", but its own enumerated list has 41 ids —
# scan + fix + the 9 tools = 11, not 10 — so all 41 listed ids are covered.
# Each tool gets 2–5 lowercase keywords; scoring is a case-insensitive
# substring match of each keyword against the task description.
KEYWORDS: dict[str, list[str]] = {
    # Group A — the existing 10
    "scan": ["scan code", "vulnerability", "security scan", "code review"],
    "fix": ["fix code", "auto-fix", "patch vulnerability", "repair code"],
    "prompt-gate": ["prompt injection", "prompt security", "pii",
                    "sanitize prompt"],
    "memory": ["agent memory", "remember context", "store memory", "recall"],
    "escrow": ["escrow", "payment hold", "reputation", "trust payment"],
    "media-check": ["media provenance", "c2pa", "deepfake",
                    "image authenticity"],
    "locks": ["lock file", "shared context", "concurrent edit", "file lock"],
    "proof": ["prove behavior", "audit proof", "hash proof", "attestation"],
    "spend": ["spend limit", "budget control", "agent spending", "cost cap"],
    "shadow": ["shadow agent", "unregistered agent", "hidden api",
               "unknown agent"],
    "brand": ["brand color", "brand guard", "logo color", "palette"],
    # Group B — identity & permissions
    "delegation-chain": ["delegation chain", "delegate task",
                         "sub-agent chain", "agent delegation"],
    "identity-source": ["identity source", "agent identity", "verify agent",
                        "agent id"],
    "dynamic-permissions": ["dynamic permission", "permission scope",
                            "least privilege", "grant access"],
    "ephemeral-credentials": ["ephemeral credential", "temporary token",
                              "short-lived key", "temporary credential"],
    "auto-revocation": ["revoke access", "auto revoke", "revoke credential",
                        "expire permission"],
    "passport": ["agent passport", "agent credential",
                 "passport verification", "verify passport"],
    # Group C — supply chain
    "supply-chain": ["supply chain", "dependency risk",
                     "third-party package", "vendor risk"],
    "version-pinner": ["pin version", "version pinning",
                       "lock dependency version", "fixed version"],
    "poisoned-tool": ["poisoned tool", "malicious tool", "compromised tool",
                      "tool poisoning"],
    "floating-deps": ["floating dependency", "unpinned dependency",
                      "latest version risk", "dependency drift"],
    "sbom": ["sbom", "software bill of materials", "bill of materials",
             "component inventory"],
    "ghost-agent": ["ghost agent", "orphaned agent", "abandoned agent",
                    "zombie agent"],
    # Group D — context & ops
    "semantic-gateway": ["semantic gateway", "gateway routing",
                         "request routing", "semantic filter"],
    "taint-tracker": ["taint tracking", "tainted data", "data flow",
                      "taint label"],
    "context-guard": ["context guard", "context injection", "guard context",
                      "context window"],
    "actions-guard": ["action guard", "guard action", "dangerous action",
                      "block action"],
    "drift-detector": ["drift detection", "behavior drift", "model drift",
                       "config drift"],
    "orchestrator": ["orchestrate agents", "multi-agent workflow",
                     "coordinate agents", "agent orchestration"],
    "bottleneck": ["bottleneck", "performance bottleneck", "slow step",
                   "throughput"],
    # Group E — compliance & commerce (this module)
    "eu-ai-act-log": ["eu ai act", "ai act compliance", "eu regulation",
                      "high-risk ai"],
    "acp-compliance": ["acp manifest", "agent communication protocol",
                       "protocol compliance", "agent protocol"],
    "commerce-compliance": ["commerce compliance", "payment compliance",
                            "transaction check", "sanction check"],
    "secrets-redaction": ["redact secret", "remove secret",
                          "secret redaction", "hide api key"],
    "tools-recommender": ["recommend tool", "which tool", "suggest tool",
                          "choose tool"],
    # Group F — testing & defense
    "root-cause": ["root cause", "why failed", "diagnose failure",
                   "failure analysis"],
    "attack-simulator": ["attack simulation", "simulate attack",
                         "penetration test", "adversarial test"],
    "red-team": ["red team", "red-team exercise", "offensive test",
                 "security exercise"],
    "log-redactor": ["redact log", "log redaction", "clean log", "scrub log"],
    "intent-evaluator": ["intent evaluation", "evaluate intent",
                         "user intent", "intent check"],
    "payment-simulator": ["simulate payment", "payment simulation",
                          "test payment", "mock payment"],
}

_FALLBACK_TOOLS = ("prompt-gate", "scan", "proof")


def tools_recommender(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    description = _require_str(payload, "task_description")
    lowered = description.lower()
    scored: list[tuple[int, str, list[str]]] = []
    matched_all: set[str] = set()
    for tool_id, keywords in KEYWORDS.items():
        matched = [kw for kw in keywords if kw in lowered]
        if matched:
            matched_all.update(matched)
            scored.append((len(matched), tool_id, matched))
    if not scored:
        recommendations = [
            {"tool_id": tool_id,
             "reason": "general-purpose fallback: no specific keyword "
                       "match found"}
            for tool_id in _FALLBACK_TOOLS]
        proof = _canonical({"recommendations": recommendations})
        return std_output(
            "PASS", 5,
            ["no specific match was found — returning general-purpose tools"],
            proof=proof, started_monotonic=started)
    scored.sort(key=lambda item: (-item[0], item[1]))
    recommendations = [
        {"tool_id": tool_id,
         "reason": f"matched keywords: {', '.join(matched)} "
                   f"(score {score})"}
        for score, tool_id, matched in scored[:3]]
    proof = _canonical({"recommendations": recommendations})
    findings = [f"matched keyword: {kw}" for kw in sorted(matched_all)]
    return std_output("PASS", 5, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# Catalog, MCP specs, dispatcher
# ---------------------------------------------------------------------------

CATALOG = [
    {"id": "eu-ai-act-log", "endpoint": "POST /api/v1/tools/eu-ai-act-log",
     "name_en": "EU AI Act Logger", "name_ar": "مسجّل قانون الذكاء الاصطناعي الأوروبي",
     "price_cents": 2,
     "description": "Logs an agent action against its EU AI Act risk class "
                    "and flags prohibited or high-risk use."},
    {"id": "acp-compliance", "endpoint": "POST /api/v1/tools/acp-compliance",
     "name_en": "ACP Compliance Checker", "name_ar": "مدقق امتثال بروتوكول التواصل",
     "price_cents": 3,
     "description": "Validates an Agent Communication Protocol manifest "
                    "against its required fields."},
    {"id": "commerce-compliance",
     "endpoint": "POST /api/v1/tools/commerce-compliance",
     "name_en": "Commerce Compliance Checker", "name_ar": "مدقق امتثال التجارة",
     "price_cents": 3,
     "description": "Checks a transaction amount, currency and region "
                    "against sanctions and review thresholds."},
    {"id": "secrets-redaction",
     "endpoint": "POST /api/v1/tools/secrets-redaction",
     "name_en": "Secrets Redaction", "name_ar": "حاجب الأسرار",
     "price_cents": 1,
     "description": "Redacts secrets and PII from text and blocks "
                    "prompt-injection phrases before storage."},
    {"id": "tools-recommender",
     "endpoint": "POST /api/v1/tools/tools-recommender",
     "name_en": "Tools Recommender", "name_ar": "مُرشِّح الأدوات",
     "price_cents": 2,
     "description": "Recommends the best tools for a task from keyword "
                    "matches across all 41 tools."},
]

_TOOL_FUNCS = {
    "eu-ai-act-log": eu_ai_act_log,
    "acp-compliance": acp_compliance,
    "commerce-compliance": commerce_compliance,
    "secrets-redaction": secrets_redaction,
    "tools-recommender": tools_recommender,
}

TOOL_SPECS = [
    {"id": "eu-ai-act-log", "mcp_name": "eu_ai_act_log",
     "title": "EU AI Act Logger", "price_cents": 2,
     "description": "Logs an agent action against its EU AI Act risk class "
                    "and flags prohibited or high-risk use.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The id of the agent performing the action.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "A short description of the action being logged.",
          "required": True},
         {"name": "risk_class", "type": "string",
          "description": "The EU AI Act risk class: minimal, limited, high "
                         "or unacceptable.",
          "required": True},
     ],
     "func": eu_ai_act_log},
    {"id": "acp-compliance", "mcp_name": "acp_compliance",
     "title": "ACP Compliance Checker", "price_cents": 3,
     "description": "Validates an Agent Communication Protocol manifest "
                    "against its required fields.",
     "params": [
         {"name": "manifest", "type": "object",
          "description": "The Agent Communication Protocol manifest to "
                         "validate.",
          "required": True},
     ],
     "func": acp_compliance},
    {"id": "commerce-compliance", "mcp_name": "commerce_compliance",
     "title": "Commerce Compliance Checker", "price_cents": 3,
     "description": "Checks a transaction amount, currency and region "
                    "against sanctions and review thresholds.",
     "params": [
         {"name": "transaction", "type": "object",
          "description": "The transaction to check, with amount_cents, "
                         "currency and region.",
          "required": True},
     ],
     "func": commerce_compliance},
    {"id": "secrets-redaction", "mcp_name": "secrets_redaction",
     "title": "Secrets Redaction", "price_cents": 1,
     "description": "Redacts secrets and PII from text and blocks "
                    "prompt-injection phrases before storage.",
     "params": [
         {"name": "text", "type": "string",
          "description": "The text to redact secrets and PII from.",
          "required": True},
     ],
     "func": secrets_redaction},
    {"id": "tools-recommender", "mcp_name": "tools_recommender",
     "title": "Tools Recommender", "price_cents": 2,
     "description": "Recommends the best tools for a task from keyword "
                    "matches across all 41 tools.",
     "params": [
         {"name": "task_description", "type": "string",
          "description": "A plain-language description of the task to "
                         "recommend tools for.",
          "required": True},
     ],
     "func": tools_recommender},
]

for _spec in TOOL_SPECS:
    register_tool(_spec)


def run_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Dispatch to one of this group's tools by id."""
    func = _TOOL_FUNCS.get(tool_id)
    if func is None:
        raise LookupError(f"unknown tool id: {tool_id!r}")
    return func(key_hash, payload)
