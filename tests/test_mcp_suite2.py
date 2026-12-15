"""Tests for the 35 new MCP tools (30 expansion tools + 5 pipelines).

Via the FastMCP in-process client (same pattern as tests/test_mcp.py):
tools/list must carry all 35 new names, every argument of every new tool
must have an inputSchema description, and the total MCP tool count must be
51 (16 existing + 35 new).
"""
import asyncio
import json

import pytest
from fastmcp import Client

from gate import billing
from conftest import drain_free_pool
from mcp_server import mcp

NEW_TOOL_NAMES = [
    "delegation_chain", "identity_source", "dynamic_permissions",
    "ephemeral_credentials", "auto_revocation", "passport_issue",
    "supply_chain_verify", "version_pinner", "poisoned_tool_detect",
    "floating_deps_verify", "sbom_pinner", "ghost_agent_detect",
    "semantic_gateway", "taint_tracker", "context_guard",
    "actions_guard", "drift_detector", "tools_orchestrator",
    "bottleneck_analyzer",
    "eu_ai_act_log", "acp_compliance", "commerce_compliance",
    "secrets_redaction", "tools_recommender",
    "root_cause_analyze", "attack_simulator", "red_team_coordinate",
    "log_redactor", "intent_evaluator", "payment_simulator",
    "pipeline_zero_trust", "pipeline_supply_chain",
    "pipeline_contextual_firewall", "pipeline_compliance",
    "pipeline_red_team",
]


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    yield


async def _list_tools():
    async with Client(mcp) as c:
        return await c.list_tools()


def _input_schema(tool):
    # FastMCP/MCP SDK v2 renamed inputSchema -> input_schema.
    schema = getattr(tool, "input_schema", None)
    if schema is None:
        schema = tool.inputSchema
    return schema


def test_all_35_new_mcp_tools_present():
    tools = asyncio.run(_list_tools())
    names = {t.name for t in tools}
    assert len(tools) == 51, sorted(names)
    for name in NEW_TOOL_NAMES:
        assert name in names, name


def test_every_new_tool_argument_has_a_description():
    tools = asyncio.run(_list_tools())
    by_name = {t.name: t for t in tools}
    missing = []
    for name in NEW_TOOL_NAMES:
        schema = _input_schema(by_name[name])
        props = schema.get("properties", {})
        assert props, name
        for arg, arg_schema in props.items():
            if not arg_schema.get("description"):
                missing.append((name, arg))
    assert missing == []


def test_new_tool_annotations_are_not_read_only_nor_open_world():
    tools = asyncio.run(_list_tools())
    by_name = {t.name: t for t in tools}
    for name in NEW_TOOL_NAMES:
        ann = by_name[name].annotations
        assert ann is not None, name
        assert ann.read_only_hint is False, name
        assert ann.destructive_hint is False, name
        assert ann.open_world_hint is False, name


def test_mcp_delegation_chain_charges_and_returns_std_output():
    key, key_id = billing.create_key("suite2-mcp")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, 100)

    async def run():
        async with Client(mcp) as c:
            return await c.call_tool(
                "delegation_chain",
                {"chain": ["a", "b"], "action": "read", "api_key": key})

    result = asyncio.run(run())
    text = result.content[0].text
    payload = json.loads(text[:text.rindex("}") + 1])
    assert payload["status"] == "PASS"
    assert payload["risk_score"] == 5
    assert "[paid] charged $0.00" in text
    assert billing.verify_key(key)["balance_cents"] == 100  # free


def test_mcp_pipeline_zero_trust_charges_once():
    key, key_id = billing.create_key("suite2-mcp-pipe")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, 100)

    async def run():
        async with Client(mcp) as c:
            return await c.call_tool(
                "pipeline_zero_trust",
                {"chain": ["a"], "action": "read", "agent_id": "a1",
                 "claims": {"role": "dev"}, "resource": "repo",
                 "policy": {"allow": ["read"]}, "api_key": key})

    result = asyncio.run(run())
    text = result.content[0].text
    payload = json.loads(text[:text.rindex("}") + 1])
    assert payload["status"] == "PASS"
    assert payload["proof"]["pipeline"] == "pipeline-zero-trust"
    assert payload["proof"]["steps_run"] == ["delegation-chain",
                                             "identity-source",
                                             "dynamic-permissions"]
    assert "[paid] charged $0.00" in text
    assert billing.verify_key(key)["balance_cents"] == 100  # free
