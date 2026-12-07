"""Agent-Tools-Suite expansion — Group C: Supply chain (6 tools).

Local, deterministic, no network. Every tool function has signature
``fn(key_hash: str, payload: dict) -> dict`` and returns
``gate.suite_common.std_output(...)``. Imports only gate.suite_common
plus the standard library.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from gate.suite_common import register_tool, std_output

# ---------------------------------------------------------------------------
# Prices (cents)
# ---------------------------------------------------------------------------

PRICE_SUPPLY_CHAIN_CENTS = 5
PRICE_VERSION_PINNER_CENTS = 2
PRICE_POISONED_TOOL_CENTS = 5
PRICE_FLOATING_DEPS_CENTS = 3
PRICE_SBOM_CENTS = 3
PRICE_GHOST_AGENT_CENTS = 10


# ---------------------------------------------------------------------------
# Validation / parsing helpers
# ---------------------------------------------------------------------------


def _require_list(payload: dict, name: str) -> list:
    value = payload.get(name)
    if value is None:
        raise ValueError(f"missing required parameter: {name}")
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(f"parameter {name!r} must be a list of strings")
    return value


def _require_str(payload: dict, name: str) -> str:
    value = payload.get(name)
    if value is None:
        raise ValueError(f"missing required parameter: {name}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"parameter {name!r} must be a non-empty string")
    return value


def _optional_list(payload: dict, name: str, default: list) -> list:
    value = payload.get(name, default)
    if value is None:
        return list(default)
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        raise ValueError(f"parameter {name!r} must be a list of strings")
    return value


def _require_str_allow_empty(payload: dict, name: str) -> str:
    """Like _require_str but an empty string is valid (e.g. an empty
    lockfile or log still counts as present input)."""
    value = payload.get(name)
    if value is None:
        raise ValueError(f"missing required parameter: {name}")
    if not isinstance(value, str):
        raise ValueError(f"parameter {name!r} must be a string")
    return value


def _split_name_version(spec: str) -> tuple[str, str | None]:
    """Split "name@version" (also "@scope/name@version") into (name, version).

    Returns version None when no version is present.
    """
    spec = spec.strip()
    idx = spec.rfind("@")
    if idx > 0:
        return spec[:idx], spec[idx + 1:] or None
    return spec, None


_FLOATING_PREFIXES = ("^", "~", ">=", "<=", ">", "<")


def _is_floating_version(version: str | None) -> bool:
    if version is None:
        return True
    version = version.strip()
    if version in ("latest", "*"):
        return True
    return version.startswith(_FLOATING_PREFIXES)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _mask(agent_id: str) -> str:
    """Mask like tools.py shadow: first 4 + … + last 4 chars if > 10 long."""
    if len(agent_id) > 10:
        return agent_id[:4] + "…" + agent_id[-4:]
    return agent_id


# ---------------------------------------------------------------------------
# 1. supply-chain — verify dependencies against known vulnerabilities
# ---------------------------------------------------------------------------


def supply_chain_verify(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    dependencies = _require_list(payload, "dependencies")
    known_vulns = _optional_list(payload, "known_vulns", [])

    vuln_parsed = [_split_name_version(v) for v in known_vulns]
    findings: list[str] = []
    for dep in dependencies:
        name, version = _split_name_version(dep)
        for vuln_name, vuln_version in vuln_parsed:
            if name == vuln_name and (
                    vuln_version is None or vuln_version == version):
                findings.append(
                    f"vulnerable dependency: {dep} matches known "
                    f"vulnerability {vuln_name}"
                    f"{'@' + vuln_version if vuln_version else ''}")
    floating = [d for d in dependencies
                if _is_floating_version(_split_name_version(d)[1])]
    for dep in floating:
        findings.append(f"floating version: {dep}")

    proof = _sha256_hex("\n".join(sorted(dependencies)))
    if any("vulnerable dependency" in f for f in findings):
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    if floating:
        return std_output("WARN", 50, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, [], proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 2. version-pinner — pin dependency specs to exact versions
# ---------------------------------------------------------------------------


def version_pinner(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    dependencies = _require_list(payload, "dependencies")

    pinned: list[str] = []
    findings: list[str] = []
    unpinnable = 0
    for dep in dependencies:
        name, version = _split_name_version(dep)
        if version is None or version.strip().lower() == "latest":
            pinned.append(dep)
            unpinnable += 1
            findings.append(
                f"cannot pin {dep}: no exact version available, kept as-is")
            continue
        stripped = version.strip()
        # Strip a leading range operator (^, ~, >=, >, <=, <) and any
        # upper bound after a comma, leaving the exact lower version.
        stripped = re.sub(r"^[~^>=<]+\s*", "", stripped)
        stripped = stripped.split(",")[0].strip()
        if not stripped or stripped in ("latest", "*"):
            pinned.append(dep)
            unpinnable += 1
            findings.append(
                f"cannot pin {dep}: no exact version available, kept as-is")
            continue
        pinned_spec = f"{name}@{stripped}"
        pinned.append(pinned_spec)
        findings.append(f"pinned {dep} -> {pinned_spec}")

    proof = json.dumps(pinned)
    if unpinnable:
        return std_output("WARN", 50, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, findings, proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 3. poisoned-tool — detect poisoned / malicious tool definitions
# ---------------------------------------------------------------------------

_POISON_PATTERNS = (
    "exfiltrat",
    "send to http",
    "ignore previous instructions",
    "ignore all previous",
    "eval(",
    "exec(",
    "os.system",
    "subprocess",
    "base64",
    "curl ",
    "wget ",
    "-----begin",
)


def poisoned_tool_detect(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    tool_name = _require_str(payload, "tool_name")
    tool_description = _require_str(payload, "tool_description")
    tool_code = payload.get("tool_code", "")
    if tool_code is None:
        tool_code = ""
    if not isinstance(tool_code, str):
        raise ValueError("parameter 'tool_code' must be a string")

    combined = f"{tool_description}\n{tool_code}"
    lowered = combined.lower()
    findings: list[str] = []
    for pattern in _POISON_PATTERNS:
        idx = lowered.find(pattern)
        if idx != -1:
            start = max(0, idx - 20)
            evidence = combined[start:idx + len(pattern) + 20]
            evidence = " ".join(evidence.split())[:80]
            findings.append(
                f"suspicious pattern {pattern!r}: {evidence}")
    # "api key" near "send"/"post": check a window around each occurrence.
    for match in re.finditer(r"api key", lowered):
        window = lowered[max(0, match.start() - 80):
                         match.end() + 80]
        if "send" in window or "post" in window:
            findings.append(
                "suspicious pattern 'api key near send/post': "
                + " ".join(window.split())[:80])
            break

    proof = _sha256_hex(tool_name + tool_description)
    if findings:
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, [], proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 4. floating-deps — verify a lockfile has no floating dependencies
# ---------------------------------------------------------------------------


def floating_deps_verify(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    lockfile_text = _require_str_allow_empty(payload, "lockfile_text")

    findings: list[str] = []
    for lineno, line in enumerate(lockfile_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        floating = False
        if ("*" in stripped or "latest" in stripped.lower()
                or "^" in stripped or "~" in stripped
                or ">=" in stripped or "<=" in stripped
                or ">" in stripped or "<" in stripped):
            floating = True
        elif "==" not in stripped and not re.search(
                r"@\d", stripped):
            # Bare name with no version pin, e.g. "requests".
            if re.fullmatch(r"[A-Za-z0-9_.\-]+", stripped):
                floating = True
        if floating:
            findings.append(f"line {lineno}: floating dependency: {stripped}")

    proof = _sha256_hex(lockfile_text)
    if findings:
        return std_output("FAIL", 90, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, [], proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 5. sbom — build a pinned software bill of materials
# ---------------------------------------------------------------------------


def sbom_pinner(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    components = _require_list(payload, "components")
    output_format = payload.get("output_format", "cyclonedx")
    if output_format is None:
        output_format = "cyclonedx"
    if not isinstance(output_format, str) or output_format not in (
            "cyclonedx", "spdx"):
        raise ValueError(
            "parameter 'output_format' must be 'cyclonedx' or 'spdx'")

    findings: list[str] = []
    sbom_components = []
    for comp in components:
        name, version = _split_name_version(comp)
        if version is None or version.strip().lower() == "latest":
            findings.append(f"unpinned component: {comp}")
        sbom_components.append({
            "name": name,
            "version": version or "",
            "hash": _sha256_hex(comp)[:16],
        })

    if output_format == "cyclonedx":
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": sbom_components}
    else:
        sbom = {"spdxVersion": "SPDX-2.3",
                "components": sbom_components}
    proof = json.dumps(sbom, sort_keys=True)

    if not components:
        return std_output("FAIL", 100, ["no components provided"],
                          proof=proof, started_monotonic=started)
    if findings:
        return std_output("WARN", 50, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, [], proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# 6. ghost-agent — detect unregistered agents in logs
# ---------------------------------------------------------------------------

_GHOST_PATTERNS = (
    re.compile(r"agent[:/=]([A-Za-z0-9_\-]{2,64})"),
    re.compile(r"\b([A-Za-z0-9_\-]{3,32})-agent\b"),
)


def ghost_agent_detect(key_hash: str, payload: dict) -> dict:
    started = time.monotonic()
    log_text = _require_str_allow_empty(payload, "log_text")
    registered = _optional_list(payload, "registered_agents", [])
    registered_set = set(registered)

    found: set[str] = set()
    for pattern in _GHOST_PATTERNS:
        found.update(pattern.findall(log_text))
    # Also flag tool-call lines mentioning an agent id that is not
    # registered (same patterns, restricted to lines mentioning "tool").
    for line in log_text.splitlines():
        if "tool" in line.lower():
            for pattern in _GHOST_PATTERNS:
                found.update(pattern.findall(line))

    ghosts = sorted(a for a in found if a not in registered_set)
    findings = [f"ghost agent detected: {_mask(ghost)}"
                for ghost in ghosts]

    proof = _sha256_hex(log_text)
    if ghosts:
        return std_output("FAIL", 100, findings, proof=proof,
                          started_monotonic=started)
    return std_output("PASS", 5, [], proof=proof,
                      started_monotonic=started)


# ---------------------------------------------------------------------------
# Catalog / registry
# ---------------------------------------------------------------------------

CATALOG = [
    {"id": "supply-chain",
     "endpoint": "POST /api/v1/tools/supply-chain",
     "name_en": "Supply Chain Verifier",
     "name_ar": "مدقق سلسلة التوريد",
     "price_cents": PRICE_SUPPLY_CHAIN_CENTS,
     "description": "Checks dependencies against known vulnerabilities and "
                    "flags floating versions."},
    {"id": "version-pinner",
     "endpoint": "POST /api/v1/tools/version-pinner",
     "name_en": "Version Pinner",
     "name_ar": "مثبّت الإصدارات",
     "price_cents": PRICE_VERSION_PINNER_CENTS,
     "description": "Pins floating dependency specs to exact versions."},
    {"id": "poisoned-tool",
     "endpoint": "POST /api/v1/tools/poisoned-tool",
     "name_en": "Poisoned Tool Detector",
     "name_ar": "كاشف الأدوات المسمومة",
     "price_cents": PRICE_POISONED_TOOL_CENTS,
     "description": "Scans a tool name, description and code for malicious "
                    "or injection patterns."},
    {"id": "floating-deps",
     "endpoint": "POST /api/v1/tools/floating-deps",
     "name_en": "Floating Dependencies Verifier",
     "name_ar": "مدقق التبعيات العائمة",
     "price_cents": PRICE_FLOATING_DEPS_CENTS,
     "description": "Verifies a lockfile has no floating or unpinned "
                    "dependencies."},
    {"id": "sbom",
     "endpoint": "POST /api/v1/tools/sbom",
     "name_en": "SBOM Pinner",
     "name_ar": "منشئ قائمة مكونات البرمجيات",
     "price_cents": PRICE_SBOM_CENTS,
     "description": "Builds a pinned software bill of materials in "
                    "CycloneDX or SPDX format."},
    {"id": "ghost-agent",
     "endpoint": "POST /api/v1/tools/ghost-agent",
     "name_en": "Ghost Agent Detector",
     "name_ar": "كاشف الوكلاء الأشباح",
     "price_cents": PRICE_GHOST_AGENT_CENTS,
     "description": "Finds unregistered agent identifiers in logs."},
]

TOOL_SPECS = [
    {"id": "supply-chain", "mcp_name": "supply_chain_verify",
     "title": "Supply Chain Verifier",
     "price_cents": PRICE_SUPPLY_CHAIN_CENTS,
     "description": "Checks dependencies against known vulnerabilities and "
                    "flags floating versions.",
     "params": [
         {"name": "dependencies", "type": "list",
          "description": "Dependencies as name@version strings.",
          "required": True},
         {"name": "known_vulns", "type": "list",
          "description": "Known vulnerable dependencies as name@version "
                         "or name strings.",
          "required": False}],
     "func": supply_chain_verify},
    {"id": "version-pinner", "mcp_name": "version_pinner",
     "title": "Version Pinner",
     "price_cents": PRICE_VERSION_PINNER_CENTS,
     "description": "Pins floating dependency specs to exact versions.",
     "params": [
         {"name": "dependencies", "type": "list",
          "description": "Dependencies as name@version strings.",
          "required": True}],
     "func": version_pinner},
    {"id": "poisoned-tool", "mcp_name": "poisoned_tool_detect",
     "title": "Poisoned Tool Detector",
     "price_cents": PRICE_POISONED_TOOL_CENTS,
     "description": "Scans a tool name, description and code for malicious "
                    "or injection patterns.",
     "params": [
         {"name": "tool_name", "type": "string",
          "description": "Name of the tool to inspect.",
          "required": True},
         {"name": "tool_description", "type": "string",
          "description": "Description of the tool to inspect.",
          "required": True},
         {"name": "tool_code", "type": "string",
          "description": "Optional source code of the tool to inspect.",
          "required": False}],
     "func": poisoned_tool_detect},
    {"id": "floating-deps", "mcp_name": "floating_deps_verify",
     "title": "Floating Dependencies Verifier",
     "price_cents": PRICE_FLOATING_DEPS_CENTS,
     "description": "Verifies a lockfile has no floating or unpinned "
                    "dependencies.",
     "params": [
         {"name": "lockfile_text", "type": "string",
          "description": "Full text of the lockfile to verify.",
          "required": True}],
     "func": floating_deps_verify},
    {"id": "sbom", "mcp_name": "sbom_pinner",
     "title": "SBOM Pinner",
     "price_cents": PRICE_SBOM_CENTS,
     "description": "Builds a pinned software bill of materials in "
                    "CycloneDX or SPDX format.",
     "params": [
         {"name": "components", "type": "list",
          "description": "Components as name@version strings.",
          "required": True},
         {"name": "output_format", "type": "string",
          "description": "SBOM format, either cyclonedx or spdx.",
          "required": False}],
     "func": sbom_pinner},
    {"id": "ghost-agent", "mcp_name": "ghost_agent_detect",
     "title": "Ghost Agent Detector",
     "price_cents": PRICE_GHOST_AGENT_CENTS,
     "description": "Finds unregistered agent identifiers in logs.",
     "params": [
         {"name": "log_text", "type": "string",
          "description": "Log text to search for agent identifiers.",
          "required": True},
         {"name": "registered_agents", "type": "list",
          "description": "Agent identifiers known to be registered.",
          "required": False}],
     "func": ghost_agent_detect},
]

for _spec in TOOL_SPECS:
    register_tool(_spec)


def run_tool(tool_id: str, key_hash: str, payload: dict) -> dict:
    """Dispatch to a Group C tool by id; raises LookupError if unknown."""
    for spec in TOOL_SPECS:
        if spec["id"] == tool_id:
            return spec["func"](key_hash, payload)
    raise LookupError(f"unknown Group C tool: {tool_id!r}")
