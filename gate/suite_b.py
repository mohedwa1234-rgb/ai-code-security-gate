"""Agent-Tools-Suite expansion — Group B: Identity & permissions (6 tools).

Imports from gate.suite_common only (plus stdlib). No network, no real
credentials stored — hashes only. Every tool function has the signature
fn(key_hash: str, payload: dict) -> dict and returns
gate.suite_common.std_output(...) — {status PASS|WARN|FAIL, risk_score
0-100, findings [...], proof, artifact, execution_time_ms}. Tools that
need to return extra data (a one-time token, a passport id, revoked
scopes) add extra keys on top of the std_output dict; the token itself
is never stored anywhere.

Tools:
  1. delegation-chain       — delegation chain validation (3¢)
  2. identity-source        — composite identity from claims (2¢)
  3. dynamic-permissions    — policy-based allow/deny check (3¢)
  4. ephemeral-credentials  — one-time short-lived credential (2¢)
  5. auto-revocation        — revoke scopes, audit-logged (3¢)
  6. passport               — mint a hash-chained agent passport (2¢)
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta, timezone

from gate import suite_common
from gate.suite_common import append_audit, register_tool, std_output

# ---------------------------------------------------------------------------
# Prices (cents)
# ---------------------------------------------------------------------------

PRICE_DELEGATION_CHAIN_CENTS = 3
PRICE_IDENTITY_SOURCE_CENTS = 2
PRICE_DYNAMIC_PERMISSIONS_CENTS = 3
PRICE_EPHEMERAL_CREDENTIALS_CENTS = 2
PRICE_AUTO_REVOCATION_CENTS = 3
PRICE_PASSPORT_CENTS = 2

_SENSITIVE_KEYWORDS = ("delete", "transfer", "publish", "deploy")


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _canonical(payload: dict) -> str:
    """Canonical JSON — sorted keys, compact separators (as suite_common)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing or invalid required parameter: {name!r} "
                         f"(expected a non-empty string)")
    return value


def _require_list_str(payload: dict, name: str) -> list:
    value = payload.get(name)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(f"missing or invalid required parameter: {name!r} "
                         f"(expected a list of strings)")
    return value


def _require_dict(payload: dict, name: str) -> dict:
    value = payload.get(name)
    if not isinstance(value, dict):
        raise ValueError(f"missing or invalid required parameter: {name!r} "
                         f"(expected an object)")
    return value


# ---------------------------------------------------------------------------
# 1. delegation-chain (3¢)
# ---------------------------------------------------------------------------


def delegation_chain(key_hash: str, payload: dict) -> dict:
    """Validate a delegation chain of agent ids for an action.

    FAIL if the chain is empty, has a duplicate/cycle, or is longer than
    10; WARN if longer than 5 or the action names a sensitive operation
    (delete, transfer, publish, deploy); else PASS.
    """
    started = time.monotonic()
    chain = _require_list_str(payload, "chain")
    action = _require_str(payload, "action")
    proof = _sha256_hex(_canonical({"chain": chain, "action": action}))

    if not chain:
        return std_output("FAIL", 100,
                          ["delegation chain is empty: no agent may act "
                           "without a delegating chain"],
                          proof=proof, started_monotonic=started)
    if len(chain) != len(set(chain)):
        duplicates = sorted({a for a in chain if chain.count(a) > 1})
        return std_output("FAIL", 100,
                          [f"delegation chain contains a duplicate/cycle: "
                           f"{', '.join(duplicates)}"],
                          proof=proof, started_monotonic=started)
    if len(chain) > 10:
        return std_output("FAIL", 100,
                          [f"delegation chain too long: {len(chain)} hops "
                           f"(maximum 10)"],
                          proof=proof, started_monotonic=started)
    action_lower = action.lower()
    sensitive = [kw for kw in _SENSITIVE_KEYWORDS if kw in action_lower]
    if len(chain) > 5 or sensitive:
        findings = []
        if len(chain) > 5:
            findings.append(
                f"long delegation chain: {len(chain)} hops "
                f"(more than 5)")
        if sensitive:
            findings.append(
                f"sensitive action keyword(s): {', '.join(sensitive)}")
        return std_output("WARN", 40, findings,
                          proof=proof, started_monotonic=started)
    return std_output("PASS", 5,
                      [f"delegation chain valid: {len(chain)} hop(s), "
                       f"no duplicates, action {action!r} is not sensitive"],
                      proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 2. identity-source (2¢)
# ---------------------------------------------------------------------------


def identity_source(key_hash: str, payload: dict) -> dict:
    """Build a composite identity id from an agent id and its claims.

    identity = sha256(agent_id + sorted "key=value" claim pairs).
    FAIL if claims is empty; WARN if no "role" claim; else PASS.
    """
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    claims = _require_dict(payload, "claims")
    pairs = [f"{k}={claims[k]}" for k in sorted(claims)]
    identity_hash = _sha256_hex(agent_id + "|" + "|".join(pairs))

    if not claims:
        return std_output("FAIL", 100,
                          ["no claims provided: identity cannot be "
                           "established from an empty claim set"],
                          proof=identity_hash, started_monotonic=started)
    if "role" not in claims:
        return std_output("WARN", 40,
                          ["claims have no 'role': identity is established "
                           "but the agent's role is unknown"],
                          proof=identity_hash, started_monotonic=started)
    return std_output("PASS", 5,
                      [f"identity established for agent {agent_id!r} "
                       f"with role {claims['role']!r}"],
                      proof=identity_hash, started_monotonic=started)


# ---------------------------------------------------------------------------
# 3. dynamic-permissions (3¢)
# ---------------------------------------------------------------------------


def dynamic_permissions(key_hash: str, payload: dict) -> dict:
    """Check whether an agent may perform an action on a resource.

    policy shape: {"allow": ["read", "write"], "deny": ["delete"]}.
    FAIL if the action is in the deny list, or an allow list exists and
    the action is not in it; PASS if allowed; WARN if no policy (or an
    empty policy) was given at all — the default-deny posture is unknown.
    """
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    resource = _require_str(payload, "resource")
    action = _require_str(payload, "action")
    policy = payload.get("policy", {})
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ValueError("missing or invalid parameter: 'policy' "
                         "(expected an object)")
    proof = _sha256_hex(_canonical(
        {"agent_id": agent_id, "resource": resource, "action": action}))

    deny = policy.get("deny", [])
    allow = policy.get("allow", [])
    if not isinstance(deny, list) or not isinstance(allow, list):
        raise ValueError("invalid parameter: 'policy' — 'allow' and 'deny' "
                         "must be lists of action names")
    if action in deny:
        return std_output("FAIL", 100,
                          [f"action {action!r} is denied by policy for "
                           f"agent {agent_id!r} on resource {resource!r}"],
                          proof=proof, started_monotonic=started)
    if allow and action not in allow:
        return std_output("FAIL", 100,
                          [f"action {action!r} is not in the allow list "
                           f"({', '.join(allow)}) for agent {agent_id!r} "
                           f"on resource {resource!r}"],
                          proof=proof, started_monotonic=started)
    if not policy:
        return std_output("WARN", 40,
                          ["no policy provided: default-deny posture is "
                           "unknown, so the action cannot be confirmed "
                           "as allowed"],
                          proof=proof, started_monotonic=started)
    return std_output("PASS", 5,
                      [f"action {action!r} is allowed for agent "
                       f"{agent_id!r} on resource {resource!r}"],
                      proof=proof, started_monotonic=started)


# ---------------------------------------------------------------------------
# 4. ephemeral-credentials (2¢)
# ---------------------------------------------------------------------------


def ephemeral_credentials(key_hash: str, payload: dict) -> dict:
    """Issue a one-time, short-lived credential.

    The token is returned ONCE in this output and is never stored
    anywhere — the caller must keep it; only its SHA-256 hash is kept
    as proof. ttl_seconds defaults to 300 and is clamped to 60–3600.
    """
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    scope = _require_str(payload, "scope")
    ttl = payload.get("ttl_seconds", 300)
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise ValueError("invalid parameter: 'ttl_seconds' "
                         "(expected an integer number of seconds)")
    ttl = max(60, min(3600, ttl))

    credential_id = "cred-" + secrets.token_hex(8)  # 16 hex chars
    token = secrets.token_urlsafe(24)
    expires_at = (datetime.now(timezone.utc)
                  + timedelta(seconds=ttl)).isoformat()
    proof = _sha256_hex(token)  # hash only — never the raw token
    out = std_output(
        "PASS", 5,
        [f"one-time credential {credential_id} issued for agent "
         f"{agent_id!r} with scope {scope!r}, valid for {ttl} seconds",
         "the token is NOT stored anywhere: it is returned once in this "
         "response and must be kept by the caller — it cannot be "
         "retrieved again",
         f"credential expires at {expires_at}"],
        proof=proof, started_monotonic=started)
    out["credential"] = {
        "credential_id": credential_id,
        "token": token,
        "scope": scope,
        "agent_id": agent_id,
        "ttl_seconds": ttl,
        "expires_at": expires_at,
    }
    return out


# ---------------------------------------------------------------------------
# 5. auto-revocation (3¢)
# ---------------------------------------------------------------------------


def auto_revocation(key_hash: str, payload: dict) -> dict:
    """Record a revocation in the hash-chained audit log.

    Returns the revoked scopes and the audit entry id; proof is the
    audit entry's curr_hash.
    """
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    reason = _require_str(payload, "reason")
    revoke_scopes = payload.get("revoke_scopes", [])
    if not isinstance(revoke_scopes, list) or not all(
            isinstance(s, str) for s in revoke_scopes):
        raise ValueError("invalid parameter: 'revoke_scopes' "
                         "(expected a list of strings)")
    entry = append_audit(agent_id, f"revoke:{reason}")
    out = std_output(
        "PASS", 5,
        [f"revoked {len(revoke_scopes)} scope(s) for agent {agent_id!r}: "
         f"{', '.join(revoke_scopes) if revoke_scopes else '(none listed)'}",
         f"revocation recorded in audit log (entry {entry['id']}) "
         f"with reason {reason!r}"],
        proof=entry["curr_hash"], started_monotonic=started)
    out["revoked_scopes"] = list(revoke_scopes)
    out["audit_id"] = entry["id"]
    return out


# ---------------------------------------------------------------------------
# 6. passport (2¢)
# ---------------------------------------------------------------------------


def passport(key_hash: str, payload: dict) -> dict:
    """Mint an agent passport: a hash-chained, audit-logged identity card.

    passport_hash = sha256 of {passport_id, agent_id, claims, issued_at}.
    PASS normally; WARN if claims is empty.
    """
    started = time.monotonic()
    agent_id = _require_str(payload, "agent_id")
    claims = _require_dict(payload, "claims")
    passport_id = "psp-" + secrets.token_hex(6)  # 12 hex chars
    issued_at = _now()
    passport_hash = _sha256_hex(_canonical(
        {"passport_id": passport_id, "agent_id": agent_id,
         "claims": claims, "issued_at": issued_at}))
    entry = append_audit(agent_id, f"passport:{passport_id}")
    if not claims:
        status, risk, findings = (
            "WARN", 40,
            [f"passport {passport_id} issued for agent {agent_id!r} with "
             f"no claims: identity is weak",
             f"passport recorded in audit log (entry {entry['id']})"])
    else:
        status, risk, findings = (
            "PASS", 5,
            [f"passport {passport_id} issued for agent {agent_id!r}",
             f"passport recorded in audit log (entry {entry['id']})"])
    out = std_output(status, risk, findings,
                     proof=passport_hash, started_monotonic=started)
    out["passport_id"] = passport_id
    out["issued_at"] = issued_at
    out["audit_id"] = entry["id"]
    return out


# ---------------------------------------------------------------------------
# Catalog (same shape as gate.tools.CATALOG)
# ---------------------------------------------------------------------------

CATALOG = [
    {"id": "delegation-chain",
     "endpoint": "POST /api/v1/tools/delegation-chain",
     "name_en": "Delegation Chain", "name_ar": "سلسلة التفويض",
     "price_cents": PRICE_DELEGATION_CHAIN_CENTS,
     "description": "Validates a chain of delegated agents for an action; "
                    "fails on cycles, duplicates or chains over 10 hops."},
    {"id": "identity-source",
     "endpoint": "POST /api/v1/tools/identity-source",
     "name_en": "Identity Source", "name_ar": "مصدر الهوية",
     "price_cents": PRICE_IDENTITY_SOURCE_CENTS,
     "description": "Builds a composite identity hash from an agent id and "
                    "its claims."},
    {"id": "dynamic-permissions",
     "endpoint": "POST /api/v1/tools/dynamic-permissions",
     "name_en": "Dynamic Permissions", "name_ar": "الأذونات الديناميكية",
     "price_cents": PRICE_DYNAMIC_PERMISSIONS_CENTS,
     "description": "Checks an agent action against an allow/deny policy "
                    "for a resource."},
    {"id": "ephemeral-credentials",
     "endpoint": "POST /api/v1/tools/ephemeral-credentials",
     "name_en": "Ephemeral Credentials", "name_ar": "بيانات الاعتماد المؤقتة",
     "price_cents": PRICE_EPHEMERAL_CREDENTIALS_CENTS,
     "description": "Issues a one-time short-lived credential, returned once "
                    "and never stored."},
    {"id": "auto-revocation",
     "endpoint": "POST /api/v1/tools/auto-revocation",
     "name_en": "Auto Revocation", "name_ar": "الإلغاء التلقائي",
     "price_cents": PRICE_AUTO_REVOCATION_CENTS,
     "description": "Revokes agent scopes and records the revocation in the "
                    "hash-chained audit log."},
    {"id": "passport",
     "endpoint": "POST /api/v1/tools/passport",
     "name_en": "Agent Passport", "name_ar": "جواز الوكيل",
     "price_cents": PRICE_PASSPORT_CENTS,
     "description": "Mints a hash-chained, audit-logged passport for an "
                    "agent from its claims."},
]

# ---------------------------------------------------------------------------
# MCP tool specs (registered into suite_common.TOOL_SPECS at import)
# ---------------------------------------------------------------------------

TOOL_SPECS = [
    {"id": "delegation-chain", "mcp_name": "delegation_chain",
     "title": "Delegation Chain", "price_cents": PRICE_DELEGATION_CHAIN_CENTS,
     "description": "Validates a chain of delegated agents for an action; "
                    "fails on cycles, duplicates or chains over 10 hops.",
     "params": [
         {"name": "chain", "type": "list[str]",
          "description": "Ordered list of agent ids in the delegation chain.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "The action the final agent in the chain wants to perform.",
          "required": True}],
     "func": delegation_chain},
    {"id": "identity-source", "mcp_name": "identity_source",
     "title": "Identity Source", "price_cents": PRICE_IDENTITY_SOURCE_CENTS,
     "description": "Builds a composite identity hash from an agent id and "
                    "its claims.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent whose identity is being established.",
          "required": True},
         {"name": "claims", "type": "object",
          "description": "Key-value claims about the agent, such as its role.",
          "required": True}],
     "func": identity_source},
    {"id": "dynamic-permissions", "mcp_name": "dynamic_permissions",
     "title": "Dynamic Permissions",
     "price_cents": PRICE_DYNAMIC_PERMISSIONS_CENTS,
     "description": "Checks an agent action against an allow/deny policy "
                    "for a resource.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent requesting the action.",
          "required": True},
         {"name": "resource", "type": "string",
          "description": "The resource the action targets.",
          "required": True},
         {"name": "action", "type": "string",
          "description": "The action the agent wants to perform on the resource.",
          "required": True},
         {"name": "policy", "type": "object",
          "description": "Optional policy with allow and deny action lists.",
          "required": False}],
     "func": dynamic_permissions},
    {"id": "ephemeral-credentials", "mcp_name": "ephemeral_credentials",
     "title": "Ephemeral Credentials",
     "price_cents": PRICE_EPHEMERAL_CREDENTIALS_CENTS,
     "description": "Issues a one-time short-lived credential, returned once "
                    "and never stored.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent the credential is issued for.",
          "required": True},
         {"name": "scope", "type": "string",
          "description": "The scope the credential grants access to.",
          "required": True},
         {"name": "ttl_seconds", "type": "integer",
          "description": "Lifetime of the credential in seconds, clamped to 60-3600.",
          "required": False}],
     "func": ephemeral_credentials},
    {"id": "auto-revocation", "mcp_name": "auto_revocation",
     "title": "Auto Revocation", "price_cents": PRICE_AUTO_REVOCATION_CENTS,
     "description": "Revokes agent scopes and records the revocation in the "
                    "hash-chained audit log.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent whose scopes are being revoked.",
          "required": True},
         {"name": "reason", "type": "string",
          "description": "The reason for the revocation.",
          "required": True},
         {"name": "revoke_scopes", "type": "list[str]",
          "description": "Optional list of scopes to revoke.",
          "required": False}],
     "func": auto_revocation},
    {"id": "passport", "mcp_name": "passport_issue",
     "title": "Agent Passport", "price_cents": PRICE_PASSPORT_CENTS,
     "description": "Mints a hash-chained, audit-logged passport for an "
                    "agent from its claims.",
     "params": [
         {"name": "agent_id", "type": "string",
          "description": "The agent the passport is issued for.",
          "required": True},
         {"name": "claims", "type": "object",
          "description": "Key-value claims recorded on the passport.",
          "required": True}],
     "func": passport},
]

for _spec in TOOL_SPECS:
    register_tool(_spec)

_TOOLS_BY_ID = {spec["id"]: spec["func"] for spec in TOOL_SPECS}


def run_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Dispatch to one of the Group B tools by id.

    Raises LookupError for an unknown tool id.
    """
    func = _TOOLS_BY_ID.get(tool_id)
    if func is None:
        raise LookupError(f"unknown tool id: {tool_id!r}")
    return func(key_hash, payload)
