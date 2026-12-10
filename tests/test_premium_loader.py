"""Tests for the open-core premium loader (gate/suite_common.py).

- Premium ABSENT (the normal open-source state): the gate boots with
  exactly the 41 public tools + 5 pipelines; the loader returns None
  and a present-but-broken package is ignored, never crashing boot.
- Premium PRESENT (a fake package in a temp dir): the loader registers
  its tools, they appear in the v1 maps + unified catalog, and they are
  metered like public tools (401 without key, 402 unfunded, 200 charged).
- The MCP builder turns a premium spec into a real tool function with a
  correct signature, annotations and docstring; with premium absent the
  MCP registration is a no-op (51 tools — asserted in test_mcp_suite2).
  Full MCP exposure with premium present is covered by a subprocess
  test, so no fake tool ever leaks into the shared in-process server.
"""
import inspect
import json
import os
import subprocess
import sys
import textwrap

import pytest
from fastapi.testclient import TestClient

import mcp_server as mcp_module
from gate import api as api_module
from gate import billing, store, suite_common
from conftest import drain_free_pool

WALLET = "0x1111111111111111111111111111111111111111"
FAKE_ID = "fake-premium"

_FAKE_PREMIUM_INIT = textwrap.dedent('''\
    """Fake premium package for loader tests — NOT the real one."""
    import json

    TOOL_SPECS = []
    CATALOG = []
    _REGISTERED = False

    def _std_output(status, risk_score, findings, proof=None):
        return {"status": status, "risk_score": risk_score,
                "findings": list(findings), "proof": proof,
                "artifact": proof, "execution_time_ms": 0}

    def fake_premium(key_hash, payload):
        note = payload.get("note", "")
        if not isinstance(note, str) or not note:
            raise ValueError("note must be a non-empty string")
        return _std_output("PASS", 0,
                           ["FAKE premium tool ran.", f"Note: {note}"],
                           proof=json.dumps({"fake": True, "note": note}))

    _SPEC = {"id": "fake-premium", "mcp_name": "fake_premium",
             "title": "Fake Premium", "price_cents": 7,
             "description": "Fake premium tool for loader tests only.",
             "params": [{"name": "note", "type": "string",
                         "description": "A short note to echo back.",
                         "required": True}],
             "func": fake_premium}
    _ENTRY = {"id": "fake-premium",
              "endpoint": "POST /api/v1/tools/fake-premium",
              "name_en": "Fake Premium", "name_ar": "بريميوم وهمي",
              "price_cents": 7,
              "description": "Fake premium tool for loader tests only."}
    _TOOLS_BY_ID = {"fake-premium": fake_premium}

    def register_premium_tools(register):
        global _REGISTERED
        if _REGISTERED:
            return
        register(_SPEC)
        TOOL_SPECS.append(_SPEC)
        CATALOG.append(_ENTRY)
        _REGISTERED = True

    def run_tool(tool_id, key_hash, payload):
        func = _TOOLS_BY_ID.get(tool_id)
        if func is None:
            raise LookupError(f"unknown tool id: {tool_id!r}")
        return func(key_hash, payload)
''')


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("SUITE2_DB", str(tmp_path / "suite2.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    api_module._try_ip_day["day"] = ""
    api_module._try_ip_day["ips"] = {}
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _reset_loader_state():
    suite_common._PREMIUM_STATE["loaded"] = False
    suite_common._PREMIUM_STATE["module"] = None
    sys.modules.pop("premium", None)


def _remove_fake_registrations():
    suite_common.TOOL_SPECS[:] = [s for s in suite_common.TOOL_SPECS
                                  if s["id"] != FAKE_ID]
    api_module._V1_TOOL_RUNNERS.pop(FAKE_ID, None)
    api_module._V1_TOOL_PRICES.pop(FAKE_ID, None)
    api_module._V1_TOOL_SPECS.pop(FAKE_ID, None)
    store.UNIFIED_CATALOG = [e for e in store.UNIFIED_CATALOG
                             if e["id"] != FAKE_ID]


@pytest.fixture()
def fake_premium_pkg(tmp_path):
    pkg_dir = tmp_path / "premium"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text(_FAKE_PREMIUM_INIT)
    sys.path.insert(0, str(tmp_path))
    _reset_loader_state()
    yield tmp_path
    sys.path.remove(str(tmp_path))
    _reset_loader_state()
    _remove_fake_registrations()


def _make_key(name="premium-test"):
    return billing.create_key(name)


def _funded_key(cents=500):
    key, key_id = _make_key()
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key, key_id


def _headers(key):
    return {"X-API-Key": key}


# ---------------------------------------------------------------------------
# Premium absent — the normal open-source state
# ---------------------------------------------------------------------------

def test_loader_returns_none_when_premium_absent():
    _reset_loader_state()
    assert "premium" not in sys.modules
    assert suite_common.load_premium_tools() is None
    assert suite_common.load_premium_tools() is None  # cached, still None


def test_public_catalog_unchanged_without_premium():
    _reset_loader_state()
    assert suite_common.load_premium_tools() is None
    assert len(store.UNIFIED_CATALOG) == 41
    assert len(api_module._V1_TOOL_SPECS) == 30
    assert len(api_module._V1_TOOL_RUNNERS) == 30
    assert len(api_module._V1_PIPELINE_SPECS) == 5
    assert FAKE_ID not in api_module._V1_TOOL_SPECS


def test_broken_premium_package_is_ignored(tmp_path):
    pkg_dir = tmp_path / "premium"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text(
        "def register_premium_tools(register):\n"
        "    raise RuntimeError('boom')\n")
    sys.path.insert(0, str(tmp_path))
    _reset_loader_state()
    try:
        assert suite_common.load_premium_tools() is None
        assert len(store.UNIFIED_CATALOG) == 41
        assert FAKE_ID not in api_module._V1_TOOL_SPECS
    finally:
        sys.path.remove(str(tmp_path))
        _reset_loader_state()


# ---------------------------------------------------------------------------
# Premium present (fake package) — registration + catalog
# ---------------------------------------------------------------------------

def test_loader_registers_fake_premium_tools(fake_premium_pkg):
    premium = suite_common.load_premium_tools()
    assert premium is not None
    assert premium is sys.modules["premium"]
    assert any(s["id"] == FAKE_ID for s in suite_common.TOOL_SPECS)
    assert any(s["id"] == FAKE_ID for s in premium.TOOL_SPECS)
    assert any(e["id"] == FAKE_ID for e in premium.CATALOG)
    # Second call is cached — no duplicate registration.
    assert suite_common.load_premium_tools() is premium
    assert sum(1 for s in suite_common.TOOL_SPECS
               if s["id"] == FAKE_ID) == 1


def test_fake_premium_appears_in_v1_maps_and_catalog(fake_premium_pkg,
                                                     client):
    suite_common.load_premium_tools()
    api_module._register_premium_v1()
    store._register_premium_catalog()
    assert FAKE_ID in api_module._V1_TOOL_SPECS
    assert api_module._V1_TOOL_PRICES[FAKE_ID] == 7
    assert (api_module._V1_TOOL_RUNNERS[FAKE_ID]
            is sys.modules["premium"].run_tool)
    assert any(e["id"] == FAKE_ID for e in store.UNIFIED_CATALOG)
    r = client.get("/api/v1/tools")
    assert r.status_code == 200
    assert any(t["id"] == FAKE_ID for t in r.json()["tools"])
    assert len(r.json()["tools"]) == 42


# ---------------------------------------------------------------------------
# Premium present — metering exactly like a public tool
# ---------------------------------------------------------------------------

def test_fake_premium_metered_like_public_tools(fake_premium_pkg, client):
    suite_common.load_premium_tools()
    api_module._register_premium_v1()
    r = client.post("/api/v1/tools/fake-premium", json={"note": "hi"})
    assert r.status_code == 401
    key, _ = _make_key()  # balance 0
    drain_free_pool(key)  # fresh keys get free scans that now cover tools
    r = client.post("/api/v1/tools/fake-premium", json={"note": "hi"},
                    headers=_headers(key))
    assert r.status_code == 402
    assert r.json()["detail"]["price_cents"] == 7
    key, _key_id = _funded_key()
    r = client.post("/api/v1/tools/fake-premium", json={"note": "hi"},
                    headers=_headers(key))
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "PASS"
    assert body["billing"]["charged_cents"] == 7
    assert billing.verify_key(key)["balance_cents"] == 500 - 7
    # A 400 charges nothing.
    r = client.post("/api/v1/tools/fake-premium", json={},
                    headers=_headers(key))
    assert r.status_code == 400
    assert billing.verify_key(key)["balance_cents"] == 500 - 7


# ---------------------------------------------------------------------------
# MCP: builder helper + full exposure in a subprocess
# ---------------------------------------------------------------------------

def test_premium_mcp_tool_builder(fake_premium_pkg):
    premium = suite_common.load_premium_tools()
    spec = premium.TOOL_SPECS[0]
    fn = mcp_module._make_premium_mcp_tool(spec, premium)
    assert fn.__name__ == "fake_premium"
    sig = inspect.signature(fn)
    assert "note" in sig.parameters
    assert "api_key" in sig.parameters
    assert sig.parameters["note"].default is inspect.Parameter.empty
    assert sig.parameters["api_key"].default is None
    assert "A short note to echo back." in (fn.__doc__ or "")
    assert "Costs 7¢" in (fn.__doc__ or "")


def test_premium_mcp_handler_charges_and_runs(fake_premium_pkg):
    premium = suite_common.load_premium_tools()
    spec = premium.TOOL_SPECS[0]
    fn = mcp_module._make_premium_mcp_tool(spec, premium)
    key, _key_id = _funded_key()
    out = fn(note="hello", api_key=key)
    body = json.loads(out.split("\n[paid]")[0])
    assert body["status"] == "PASS"
    assert "FAKE premium tool ran." in body["findings"]
    assert billing.verify_key(key)["balance_cents"] == 500 - 7


def test_fake_premium_visible_in_mcp_tools_list(fake_premium_pkg, tmp_path):
    runner = tmp_path / "list_premium_tools.py"
    runner.write_text(textwrap.dedent("""\
        import asyncio
        from fastmcp import Client
        from mcp_server import mcp

        async def main():
            async with Client(mcp) as c:
                tools = await c.list_tools()
            names = sorted(t.name for t in tools)
            print("COUNT", len(names))
            assert "fake_premium" in names, names
            by_name = {t.name: t for t in tools}
            schema = getattr(by_name["fake_premium"], "input_schema", None)
            if schema is None:
                schema = by_name["fake_premium"].inputSchema
            props = schema.get("properties", {})
            assert "note" in props, props
            assert props["note"].get("description"), props
            print("OK")

        asyncio.run(main())
    """))
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(tmp_path) + os.pathsep + repo_root
    env["BILLING_DB"] = str(tmp_path / "billing.db")
    env["TOOLS_DB"] = str(tmp_path / "tools.db")
    env["SUITE2_DB"] = str(tmp_path / "suite2.db")
    env["RECEIVING_WALLET"] = WALLET
    proc = subprocess.run([sys.executable, str(runner)], env=env,
                          capture_output=True, text=True, timeout=120,
                          cwd=repo_root)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "COUNT 52" in proc.stdout
    assert "OK" in proc.stdout
