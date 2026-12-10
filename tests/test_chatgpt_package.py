"""Tests for the ChatGPT Plugin Directory submission package
(chatgpt/) and its build script (scripts/build_chatgpt_plugin.py).

The same validation the build script runs is asserted here, so a
bad manifest (over-long display name, wrong test-case count, wrong
server URL, missing OAuth declaration) fails the suite before it
can ever reach the portal.
"""
import importlib.util
import json
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "chatgpt"
SCRIPT = REPO / "scripts" / "build_chatgpt_plugin.py"


def _load_script():
    spec = importlib.util.spec_from_file_location(
        "build_chatgpt_plugin", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_chatgpt_plugin"] = module
    spec.loader.exec_module(module)
    return module


def test_package_validates_and_builds(tmp_path):
    mod = _load_script()
    plugin = json.loads((PKG / "plugin.json").read_text())
    mcp = json.loads((PKG / "mcp.json").read_text())
    # These raise CheckError on any violation — no assert needed.
    mod.validate_plugin(plugin)
    mod.validate_mcp(mcp)
    mod.validate_files()

    out = mod.build(tmp_path / "plugin.zip")
    with zipfile.ZipFile(out) as zf:
        members = zf.namelist()
    assert "plugin.json" in members
    assert "mcp.json" in members
    assert "skills/scan-code/SKILL.md" in members
    assert "assets/logo.svg" in members
    assert not any(m.startswith("chatgpt/") for m in members)
    assert not any(m.startswith("/") or ".." in m for m in members)


def test_test_case_counts_are_exact():
    plugin = json.loads((PKG / "plugin.json").read_text())
    cases = plugin["extensions"]["com.openai"]["review"]["test_cases"]
    assert sum(1 for c in cases if c["type"] == "positive") == 5
    assert sum(1 for c in cases if c["type"] == "negative") == 3
    assert len({c["id"] for c in cases}) == len(cases)


def test_validation_rejects_bad_category():
    mod = _load_script()
    plugin = json.loads((PKG / "plugin.json").read_text())
    plugin["extensions"]["com.openai"]["interface"]["category"] = "Nope"
    try:
        mod.validate_plugin(plugin)
    except mod.CheckError:
        return
    raise AssertionError("bad category was accepted")


def test_validation_rejects_missing_oauth():
    mod = _load_script()
    mcp = json.loads((PKG / "mcp.json").read_text())
    del mcp["mcpServers"]["ai-code-security-gate"]["extensions"]
    try:
        mod.validate_mcp(mcp)
    except mod.CheckError:
        return
    raise AssertionError("mcp.json without OAuth was accepted")
