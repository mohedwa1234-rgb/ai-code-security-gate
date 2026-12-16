"""MemoryWard remote MCP server — hosted streamable-HTTP endpoint.

Same deterministic engine as POST /memory-ward/scan, exposed as MCP tools
so agents (and directories that probe remote servers) can connect without
installing the local package. Free trial rules match the REST endpoint:
scans draw from the shared daily pool; payloads are processed in memory
only and never stored.
"""
from __future__ import annotations

from typing import Annotated, Any

from fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from gate import billing, memory_ward

mcp = FastMCP(
    "MemoryWard",
    instructions=(
        "Audit an AI agent's long-term memory store for poisoned, stale, "
        "contradictory and secret-leaking entries. scan_memory returns "
        "findings with evidence, a health score and a quarantine plan; it "
        "never deletes anything. Payloads are processed in memory only "
        "and never stored."
    ),
)

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True,
    openWorldHint=False)


@mcp.tool(title="Scan agent memory", annotations=_READ_ONLY)
def scan_memory(
    entries: Annotated[
        list[Any],
        Field(description=(
            "Memory entries to audit: a list of strings, or objects like "
            "{\"id\": \"m1\", \"memory\": \"User prefers concise answers.\", "
            "\"created_at\": \"2026-01-01\"} (Mem0/Zep export items work). "
            "Max 5000 entries per hosted scan."))],
    stale_days: Annotated[
        int,
        Field(description=(
            "Entries older than this many days are flagged stale "
            "(default 180)."))] = 180,
) -> dict:
    """Audit agent memory entries for poisoning/instruction patterns,
    leaked secrets and PII, contradictions, stale facts, duplicates/junk
    and self-contamination. Returns findings with severity and redacted
    evidence, a health score (0-100) and a quarantine plan. Never
    auto-deletes. Free hosted trial draws from a shared daily pool;
    payloads are processed in memory only and never stored."""
    if not entries:
        return {"error": "no memory entries to scan"}
    if len(entries) > 5000:
        return {"error": "too many entries: max 5000 per hosted scan — "
                         "split the store or run the open local CLI "
                         "(pip install memory-ward)"}
    pool = billing.claim_memory_ward_scan()
    if pool is None:
        status = billing.memory_ward_pool_status()
        return {
            "error": "the shared free daily pool is exhausted",
            "pool_size": status["pool_size"],
            "used_today": status["used_today"],
            "remaining": 0,
            "resets_at": status["resets_at"],
            "note": "Renews at UTC midnight. The open local CLI still "
                    "works free: pip install memory-ward",
        }
    parsed = memory_ward.entries_from_data(entries, source="hosted-mcp")
    result = memory_ward.scan_entries(
        parsed, source="hosted-mcp",
        stale_days=max(1, min(3650, stale_days)))
    out = result.to_dict()
    out["pool"] = pool
    out["privacy"] = ("Processed in memory only — payload and findings "
                      "are never stored; only the daily pool counter is "
                      "kept.")
    return out


@mcp.tool(title="Free hosted scan pool status", annotations=_READ_ONLY)
def pool_status() -> dict:
    """Report the shared free hosted-scan pool for today: pool size,
    used, remaining and when it renews (UTC midnight). The local CLI
    (pip install memory-ward) is free and unlimited regardless."""
    status = billing.memory_ward_pool_status()
    status["price_cents"] = billing.MEMORY_WARD_PRICE_CENTS
    status["note"] = (
        "Free hosted trial within a shared 500/day ceiling for everyone "
        "combined, renews daily at UTC midnight. Local CLI free: "
        "pip install memory-ward")
    return status
