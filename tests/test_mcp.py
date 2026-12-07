"""Tests for the MCP bridge (mcp_server.py) — in-memory FastMCP client."""
import asyncio
import json
import os

import pytest
from fastmcp import Client

from gate import billing
from mcp_server import mcp


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    yield


async def _call_tool(name, args):
    async with Client(mcp) as client:
        return await client.call_tool(name, args)


def _verdict(result):
    text = result.content[0].text
    # النتيجة: سطر حكم + سطور أسباب (قد تكون أكثر من سطر) + JSON.
    idx = text.index("{")
    return text[:idx].strip(), json.loads(text[idx:])


def test_scan_code_blocks_vulnerable():
    key, _ = billing.create_key("agent")
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(
                "scan_code",
                {"path": "app.py",
                 "content": 'API_KEY = "sk-live-1234567890abcdef"\nimport os\nos.system(user_input)',
                 "api_key": key},
            )
    headline, payload = _verdict(asyncio.run(run()))
    assert payload["verdict"] == "FAIL", headline
    assert payload["secrets"] >= 1
    assert payload["counts"]["critical"] >= 1
    assert "FAIL" in headline


def test_scan_code_passes_clean():
    key, _ = billing.create_key("agent")
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(
                "scan_code",
                {"path": "app.py",
                 "content": 'import os\nAPI_KEY = os.environ.get("API_KEY")\n\n\ndef greet(name):\n    return f"hello {name}"\n',
                 "api_key": key},
            )
    headline, payload = _verdict(asyncio.run(run()))
    assert payload["verdict"] == "PASS", headline
    assert payload["secrets"] == 0


def test_scan_code_without_key_returns_needs_key_message():
    """لا تجربة مجانية عبر MCP: scan_code بدون مفتاح لا يفحص شيئاً،
    ويرجع رسالة أن المفتاح مطلوب وكيف تحصل عليه."""
    result = asyncio.run(_call_tool(
        "scan_code",
        {"path": "app.py",
         "content": 'API_KEY = "sk-live-1234567890abcdef"\n'}))
    text = result.content[0].text
    assert "API key" in text and "required" in text
    assert "landing page" in text
    assert "{" not in text  # لا نتيجة فحص ولا JSON
    assert "FAIL" not in text and "PASS" not in text


def test_scan_code_with_key_is_metered():
    key, _ = billing.create_key("agent")
    result = asyncio.run(_call_tool(
        "scan_code", {"path": "app.py", "content": "x = 1", "api_key": key}))
    text = result.content[0].text
    assert "[free] free scan" in text
    assert "free scans left: 19" in text


def test_scan_code_invalid_key():
    result = asyncio.run(_call_tool(
        "scan_code", {"path": "app.py", "content": "x = 1",
                      "api_key": "sk-gate-nope"}))
    assert "Invalid API key" in result.content[0].text


def test_scan_code_out_of_credit_returns_payment_instructions():
    key, key_id = billing.create_key("agent")
    for _ in range(billing.FREE_SCANS_PER_KEY):
        billing.charge(key_id, endpoint="mcp")
    result = asyncio.run(_call_tool(
        "scan_code", {"path": "app.py", "content": "x = 1", "api_key": key}))
    text = result.content[0].text
    assert "Payment required" in text
    assert "USDC" in text
    assert "Base" in text
    assert '"price_cents": 5' in text


# ---- عناوين وترويسات الأدوات (مطلوبة لدليل Claude Connectors) ----
# كل أداة يجب أن تحمل title و annotations مع readOnlyHint و
# destructiveHint. لا أداة read-only فعلاً: كل استدعاء يخصم من الرصيد
# أو يكتب حالة — حتى أدوات القراءة/الفحص.

_EXPECTED_TITLES = {
    "scan_code": "Scan Code",
    "prompt_gate": "Prompt Security & PII Gate",
    "memory_store": "Store Agent Memory",
    "memory_retrieve": "Retrieve Agent Memory",
    "escrow_create": "Create Escrow",
    "escrow_release": "Release Escrow",
    "media_check": "Check Media Provenance",
    "acquire_lock": "Acquire Context Lock",
    "release_lock": "Release Context Lock",
    "create_proof": "Create Behavior Proof",
    "set_budget": "Set Agent Budget",
    "spend_check": "Check Agent Spending",
    "spend_record": "Record Agent Spending",
    "shadow_scan": "Scan for Shadow Agents",
    "set_brand_palette": "Set Brand Palette",
    "brand_check": "Check Brand Colors",
    # Agent Tools Suite expansion — 30 new tools + 5 pipelines.
    "delegation_chain": "Delegation Chain",
    "identity_source": "Identity Source",
    "dynamic_permissions": "Dynamic Permissions",
    "ephemeral_credentials": "Ephemeral Credentials",
    "auto_revocation": "Auto Revocation",
    "passport_issue": "Agent Passport",
    "supply_chain_verify": "Supply Chain Verifier",
    "version_pinner": "Version Pinner",
    "poisoned_tool_detect": "Poisoned Tool Detector",
    "floating_deps_verify": "Floating Dependencies Verifier",
    "sbom_pinner": "SBOM Pinner",
    "ghost_agent_detect": "Ghost Agent Detector",
    "semantic_gateway": "Semantic Gateway",
    "taint_tracker": "Taint Tracker",
    "context_guard": "Context Guard",
    "actions_guard": "Actions Guard",
    "drift_detector": "Drift Detector",
    "tools_orchestrator": "Tools Orchestrator",
    "bottleneck_analyzer": "Bottleneck Analyzer",
    "eu_ai_act_log": "EU AI Act Logger",
    "acp_compliance": "ACP Compliance Checker",
    "commerce_compliance": "Commerce Compliance Checker",
    "secrets_redaction": "Secrets Redaction",
    "tools_recommender": "Tools Recommender",
    "root_cause_analyze": "Root Cause Analyzer",
    "attack_simulator": "Attack Simulator",
    "red_team_coordinate": "Red Team Coordinator",
    "log_redactor": "Log Redactor",
    "intent_evaluator": "Intent Evaluator",
    "payment_simulator": "Payment Simulator",
    "pipeline_zero_trust": "Zero-Trust Pipeline",
    "pipeline_supply_chain": "Supply Chain Pipeline",
    "pipeline_contextual_firewall": "Contextual Firewall Pipeline",
    "pipeline_compliance": "Compliance Pipeline",
    "pipeline_red_team": "Red Team Pipeline",
}


def test_all_tools_have_titles_and_annotations():
    async def run():
        async with Client(mcp) as client:
            return await client.list_tools()
    tools = asyncio.run(run())
    by_name = {t.name: t for t in tools}
    assert set(by_name) == set(_EXPECTED_TITLES), (
        f"tools changed: {sorted(set(by_name) ^ set(_EXPECTED_TITLES))}")
    for name, title in _EXPECTED_TITLES.items():
        tool = by_name[name]
        assert tool.title == title, f"{name}: title={tool.title!r}"
        ann = tool.annotations
        assert ann is not None, f"{name}: missing annotations"
        # readOnlyHint/destructiveHint يجب أن يكونا صريحين (لا None).
        assert ann.read_only_hint is False, f"{name}: readOnlyHint must be False"
        assert ann.destructive_hint is False, (
            f"{name}: destructiveHint must be False")


def test_open_world_hint_only_for_url_fetchers():
    async def run():
        async with Client(mcp) as client:
            return await client.list_tools()
    tools = asyncio.run(run())
    by_name = {t.name: t for t in tools}
    for name, tool in by_name.items():
        expect = name in ("media_check", "shadow_scan")
        assert tool.annotations.open_world_hint is expect, name


def test_config_tools_are_idempotent():
    async def run():
        async with Client(mcp) as client:
            return await client.list_tools()
    tools = asyncio.run(run())
    by_name = {t.name: t for t in tools}
    for name in ("set_budget", "set_brand_palette"):
        assert by_name[name].annotations.idempotent_hint is True, name
    for name in ("scan_code", "memory_store", "escrow_create"):
        assert by_name[name].annotations.idempotent_hint is False, name
