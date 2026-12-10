#!/usr/bin/env python3
"""Build the ChatGPT Plugin Directory submission ZIP for the AI Code
Security Gate.

Validates every portal limit (developers.openai.com/plugins/deploy —
submission-errors page, verified 2026-12-10) and then zips the
contents of chatgpt/ at the ARCHIVE ROOT (plugin.json, mcp.json,
skills/, assets/). A ZIP nested under a chatgpt/ folder would fail
the portal's "exactly one plugin root" check.

Usage: python3 scripts/build_chatgpt_plugin.py [--out PATH]

Exit code 0 + the ZIP path on success; exit code 1 with the failing
rule on stdout otherwise. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "chatgpt"
BASE = "https://ai-code-security-gate.onrender.com"

# Verified category list (submission-errors page, plugin_category_unknown).
CATEGORIES = {
    "Productivity", "Creativity", "Developer Tools",
    "Business & Operations", "Data & Analytics", "Communication",
    "Education & Research", "Security", "Finance", "Healthcare",
    "Travel", "Entertainment", "Other",
}

SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")


class CheckError(Exception):
    pass


def _fail(msg: str):
    raise CheckError(msg)


def _https(url: str, what: str):
    if not isinstance(url, str) or not url.startswith("https://") \
            or len(url) > 1024:
        _fail(f"{what} must be an HTTPS URL of at most 1024 chars: {url!r}")


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        _fail(f"cannot read {path.relative_to(REPO)}: {e}")


def validate_plugin(plugin: dict) -> None:
    name = plugin.get("name")
    if not isinstance(name, str) or not name \
            or len(name) > 64 or not NAME_RE.match(name):
        _fail("plugin name must start with an ASCII letter/digit, use "
              "only letters/digits/_/-, and be at most 64 chars")
    version = plugin.get("version")
    if not isinstance(version, str) or not SEMVER.match(version) \
            or len(version) > 64:
        _fail("plugin version must be a semantic version of at most "
              "64 chars")
    desc = plugin.get("description")
    if not isinstance(desc, str) or not desc.strip() \
            or len(desc) > 1024:
        _fail("plugin description is required and at most 1024 chars")
    author = plugin.get("author")
    if not isinstance(author, dict) or not author.get("name"):
        _fail("author.name is required")
    if len(str(author["name"])) > 120:
        _fail("author.name is at most 120 chars")
    if author.get("url"):
        _https(author["url"], "author.url")

    ext = plugin.get("extensions", {}).get("com.openai")
    if not isinstance(ext, dict):
        _fail("extensions.com.openai is required")
    iface = ext.get("interface")
    if not isinstance(iface, dict):
        _fail("extensions.com.openai.interface is required")
    if not isinstance(iface.get("displayName"), str) \
            or not iface["displayName"].strip() \
            or len(iface["displayName"]) > 30 \
            or "\n" in iface["displayName"]:
        _fail("interface.displayName: one line, at most 30 chars")
    if not isinstance(iface.get("shortDescription"), str) \
            or not iface["shortDescription"].strip() \
            or len(iface["shortDescription"]) > 30 \
            or "\n" in iface["shortDescription"]:
        _fail("interface.shortDescription: one line, at most 30 chars")
    if not isinstance(iface.get("longDescription"), str) \
            or not iface["longDescription"].strip() \
            or len(iface["longDescription"]) > 4000:
        _fail("interface.longDescription: required, at most 4000 chars")
    if not isinstance(iface.get("developerName"), str) \
            or not iface["developerName"].strip() \
            or len(iface["developerName"]) > 80:
        _fail("interface.developerName: one line, at most 80 chars")
    if iface.get("category") not in CATEGORIES:
        _fail("interface.category must be one of: "
              + ", ".join(sorted(CATEGORIES)))
    caps = iface.get("capabilities", [])
    if not isinstance(caps, list) or len(caps) > 20 \
            or any(not isinstance(c, str) or not c.strip()
                   or len(c) > 120 or "\n" in c for c in caps):
        _fail("capabilities: at most 20, each one line, at most 120 chars")
    prompts = iface.get("starterPrompts", [])
    if not isinstance(prompts, list) or len(prompts) > 3 \
            or any(not isinstance(p, str) or not p.strip()
                   or len(p) > 128 or "\n" in p or "@" in p
                   for p in prompts):
        _fail("starterPrompts: at most 3, each one line, at most 128 "
              "chars, no MCP server @mention")
    if len(set(prompts)) != len(prompts):
        _fail("starterPrompts must be unique")

    review = ext.get("review")
    if not isinstance(review, dict):
        _fail("extensions.com.openai.review is required (test cases)")
    cases = review.get("test_cases")
    if not isinstance(cases, list):
        _fail("review.test_cases must be a list")
    pos = [c for c in cases if isinstance(c, dict)
           and c.get("type") == "positive"]
    neg = [c for c in cases if isinstance(c, dict)
           and c.get("type") == "negative"]
    if len(pos) != 5 or len(neg) != 3:
        _fail(f"review.test_cases must be exactly 5 positive + 3 "
              f"negative (found {len(pos)} + {len(neg)})")
    for c in cases:
        for field in ("id", "prompt", "expected_tools", "expected_result"):
            if field not in c or c[field] in ("", None):
                _fail(f"test case {c.get('id')} is missing {field}")
        if not isinstance(c["expected_tools"], list):
            _fail(f"test case {c.get('id')}: expected_tools must be a list")


def validate_mcp(mcp: dict) -> None:
    servers = mcp.get("mcpServers")
    if not isinstance(servers, dict) or len(servers) != 1:
        _fail("mcp.json must declare exactly one MCP server")
    name, server = next(iter(servers.items()))
    if server.get("type") != "streamable-http":
        _fail(f"server {name}: type must be streamable-http")
    url = server.get("url", "")
    if url != f"{BASE}/mcp":
        _fail(f"server {name}: url must be {BASE}/mcp, got {url!r}")
    auth = server.get("extensions", {}).get("com.openai", {}).get("auth")
    if not isinstance(auth, dict):
        _fail("mcp.json server must declare OAuth under "
              "extensions.com.openai.auth (see chatgpt/README.md)")
    if auth.get("type") != "oauth" or auth.get("mode") != "dcr":
        _fail("mcp.json auth must be OAuth with mode dcr")
    for field, want in (
            ("authorization_endpoint", f"{BASE}/oauth/authorize"),
            ("token_endpoint", f"{BASE}/oauth/token"),
            ("registration_endpoint", f"{BASE}/oauth/register")):
        if auth.get(field) != want:
            _fail(f"mcp.json auth.{field} must be {want}")
    scopes = auth.get("scopes")
    if not isinstance(scopes, list) or "mcp" not in scopes:
        _fail("mcp.json auth.scopes must include mcp")


def validate_files() -> None:
    logo = PKG / "assets" / "logo.svg"
    if not logo.is_file():
        _fail("assets/logo.svg is missing")
    if logo.stat().st_size > 5 * 1024 * 1024:
        _fail("assets/logo.svg exceeds 5 MiB")
    skills = sorted((PKG / "skills").glob("*/SKILL.md"))
    if not skills:
        _fail("at least one skill (skills/*/SKILL.md) is required")
    for skill in skills:
        text = skill.read_text(encoding="utf-8")
        if not text.startswith("---\n") or "name:" not in text.split(
                "---", 2)[1] or "description:" not in text.split("---", 2)[1]:
            _fail(f"{skill.relative_to(REPO)}: front-matter must "
                  "declare name and description")
    if (PKG / ".app.json").exists() or (PKG / "app.json").exists():
        _fail("remove .app.json / app.json from the package")
    for path in PKG.rglob("*"):
        if path.is_file() and path.suffix in (".key", ".pem"):
            _fail(f"credential file in the package: {path}")


def build(out: Path) -> Path:
    plugin = _load(PKG / "plugin.json")
    mcp = _load(PKG / "mcp.json")
    validate_plugin(plugin)
    validate_mcp(mcp)
    validate_files()
    out.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in PKG.rglob("*")
                   if p.is_file() and p.name != "README.md")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            zf.write(path, path.relative_to(PKG).as_posix())
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="dist/ai-code-security-gate-chatgpt-plugin.zip")
    args = ap.parse_args(argv)
    try:
        out = build(Path(args.out))
    except CheckError as e:
        print(f"PLUGIN CHECK FAILED: {e}", file=sys.stderr)
        return 1
    with zipfile.ZipFile(out) as zf:
        members = zf.namelist()
    print(f"OK: {out} ({out.stat().st_size} bytes, "
          f"{len(members)} files: {', '.join(members)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
