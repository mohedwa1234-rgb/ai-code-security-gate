"""Tests for MCP header auth (X-API-Key) and per-tool MCP 402 wording.

The store's "Copy MCP Config" sends the key as an X-API-Key header, so the
MCP server must accept it. Fallback order is (1) X-API-Key header on the
current HTTP request, (2) the api_key tool argument, (3) GATE_API_KEY env.
A 1¢ tool call with no balance must name the tool and 1¢ — never the
scan's 5¢ / "No free scans left" wording. The scan MCP tool keeps its
own (scan) wording.

Header auth can only be exercised over a real HTTP transport (stdio and
the in-memory client have no HTTP request), so the header tests run a
minimal streamable-HTTP MCP session against the mounted /mcp endpoint
via TestClient; the argument/env/neither/402 tests use the in-memory
FastMCP client.
"""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from fastmcp import Client

from gate import billing
from conftest import drain_free_pool
from mcp_server import mcp

WALLET = "0x1111111111111111111111111111111111111111"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    monkeypatch.delenv("GATE_API_KEY", raising=False)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _funded_key(cents=100):
    key, key_id = billing.create_key("mcp-auth-test")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key


def _call_in_memory(name, args):
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(name, args)
    return asyncio.run(run())


def _tool_text(result):
    return result.content[0].text


# ---- minimal streamable-HTTP MCP session over /mcp ----

def _sse_payloads(text):
    out = []
    for line in text.splitlines():
        if line.startswith("data:"):
            out.append(json.loads(line[5:].strip()))
    return out


class _McpHttp:
    """Tiny streamable-HTTP MCP client speaking JSON-RPC over /mcp."""

    def __init__(self, client):
        self.client = client
        self.session_id = None
        self._next_id = 1

    def _post(self, payload, extra_headers=None):
        headers = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        if extra_headers:
            headers.update(extra_headers)
        r = self.client.post("/mcp", json=payload, headers=headers)
        assert r.status_code in (200, 202), (r.status_code, r.text[:500])
        if "mcp-session-id" in r.headers:
            self.session_id = r.headers["mcp-session-id"]
        return _sse_payloads(r.text)

    def initialize(self):
        payloads = self._post({
            "jsonrpc": "2.0", "id": self._next_id, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "mcp-auth-test",
                                      "version": "1.0"}}})
        self._next_id += 1
        assert payloads and "result" in payloads[0], payloads
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def call_tool(self, name, arguments, extra_headers=None):
        payloads = self._post({
            "jsonrpc": "2.0", "id": self._next_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}},
            extra_headers)
        self._next_id += 1
        assert payloads and "result" in payloads[0], payloads
        return payloads[0]["result"]["content"][0]["text"]


# ---- FIX 1: header auth over real HTTP transport ----

def test_header_only_auth_scan_code_http(client):
    key = _funded_key()
    text = _McpHttp(client).initialize().call_tool(
        "scan_code", {"path": "app.py", "content": "x = 1"},
        extra_headers={"X-API-Key": key})
    assert "PASS" in text
    assert "API key is required" not in text


def test_header_only_auth_prompt_gate_http(client):
    key = _funded_key()
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "reach me at a@b.com"},
        extra_headers={"X-API-Key": key})
    assert "[REDACTED]" in text
    assert "blocked" in text
    assert "[paid] charged $0.01" in text


def test_header_beats_wrong_argument_http(client):
    """Fallback order: a valid header wins over a bad api_key argument."""
    key = _funded_key()
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate",
        {"text": "hello", "api_key": "sk-gate-nope"},
        extra_headers={"X-API-Key": key})
    assert "[paid] charged $0.01" in text
    assert "Invalid API key" not in text


def test_wrong_header_key_is_invalid_http(client):
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "hello"},
        extra_headers={"X-API-Key": "sk-gate-nope"})
    assert "Invalid API key" in text


def test_no_header_no_argument_needs_key_http(client):
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "hello"})
    assert "API key" in text and "required" in text
    assert "blocked" not in text


# ---- FIX 1: argument / env / neither still work (in-memory) ----

def test_argument_auth_still_works():
    key = _funded_key()
    text = _tool_text(_call_in_memory(
        "prompt_gate", {"text": "hello", "api_key": key}))
    assert "[paid] charged $0.01" in text


def test_env_fallback_still_works(monkeypatch):
    key = _funded_key()
    monkeypatch.setenv("GATE_API_KEY", key)
    text = _tool_text(_call_in_memory("prompt_gate", {"text": "hello"}))
    assert "[paid] charged $0.01" in text


def test_neither_key_nor_env_returns_key_required():
    text = _tool_text(_call_in_memory("prompt_gate", {"text": "hello"}))
    assert "API key" in text and "required" in text
    assert "blocked" not in text


def test_wrong_argument_key_is_invalid():
    text = _tool_text(_call_in_memory(
        "prompt_gate", {"text": "hello", "api_key": "sk-gate-nope"}))
    assert "Invalid API key" in text


# ---- FIX 2: per-tool MCP 402 wording ----

def test_mcp_402_for_1c_tool_names_tool_and_price():
    key, _ = billing.create_key("mcp-auth-test")  # unfunded: balance 0
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    text = _tool_text(_call_in_memory(
        "prompt_gate", {"text": "hello", "api_key": key}))
    assert "Payment required" in text
    assert "prompt-gate" in text
    assert "1¢" in text
    assert '"price_cents": 1' in text
    assert "free credit" in text.lower()
    assert '"free_cents_left": 0' in text


def test_mcp_402_for_10c_tool_names_tool_and_price():
    key, _ = billing.create_key("mcp-auth-test")  # unfunded: balance 0
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    text = _tool_text(_call_in_memory(
        "shadow_scan", {"log_text": "hello", "api_key": key}))
    assert "Payment required" in text
    assert "shadow" in text
    assert "10¢" in text
    assert '"price_cents": 10' in text
    assert "free credit" in text.lower()
    assert '"free_cents_left": 0' in text


def test_mcp_scan_402_keeps_scan_wording():
    """scan_code (5¢) still uses the scan's own 402, free scans included."""
    key, key_id = billing.create_key("mcp-auth-test")
    for _ in range(billing.FREE_SCANS_PER_KEY):
        billing.charge(key_id, endpoint="mcp")
    text = _tool_text(_call_in_memory(
        "scan_code", {"path": "app.py", "content": "x = 1", "api_key": key}))
    assert "Payment required" in text
    assert '"price_cents": 5' in text
    assert "No free scans left" in text
