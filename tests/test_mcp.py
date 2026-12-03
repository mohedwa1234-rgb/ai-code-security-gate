"""Tests for the MCP bridge (mcp_server.py) — in-memory FastMCP client."""
import asyncio
import json

from fastmcp import Client

from mcp_server import mcp


def _verdict(result):
    text = result.content[0].text
    # النتيجة: سطر حكم + سطور أسباب (قد تكون أكثر من سطر) + JSON.
    idx = text.index("{")
    return text[:idx].strip(), json.loads(text[idx:])


def test_scan_code_blocks_vulnerable():
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(
                "scan_code",
                {"path": "app.py",
                 "content": 'API_KEY = "sk-live-1234567890abcdef"\nimport os\nos.system(user_input)'},
            )
    headline, payload = _verdict(asyncio.run(run()))
    assert payload["verdict"] == "FAIL", headline
    assert payload["secrets"] >= 1
    assert payload["counts"]["critical"] >= 1
    assert "FAIL" in headline


def test_scan_code_passes_clean():
    async def run():
        async with Client(mcp) as client:
            return await client.call_tool(
                "scan_code",
                {"path": "app.py",
                 "content": 'import os\nAPI_KEY = os.environ.get("API_KEY")\n\n\ndef greet(name):\n    return f"hello {name}"\n'},
            )
    headline, payload = _verdict(asyncio.run(run()))
    assert payload["verdict"] == "PASS", headline
    assert payload["secrets"] == 0
