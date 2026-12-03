"""MCP server — الجسر بين وكلاء الذكاء الاصطناعي وبوابة أمان الكود.
نفس المحرك الذي يستخدمه POST /scan، بواجهة MCP بدل REST، حتى يقدر أي وكيل
(Claude Desktop، Cursor، أي عميل MCP) يفحص الكود قبل ما يكتبه أو يدمجه.

أداة واحدة: scan_code(path, content) -> حكم PASS / WARN / FAIL.

التشغيل:
  pip install -r requirements-mcp.txt
  python mcp_server.py                      # stdio — للربط مع عميل MCP محلي
  python mcp_server.py --http --port 8001   # streamable HTTP — للوكلاء البعيدين

وضعان للفحص:
  1. محلي (الافتراضي): يستدعي المحرك مباشرة — detectors + policy — بدون ما
     يحتاج خادم API شغال. نفس النتيجة التي يعطيها POST /scan.
  2. عن بُعد: إذا حددت GATE_API_URL (مثلاً الخدمة الحية على Render)، يحوّل
     الفحص إلى POST {GATE_API_URL}/scan، ويرجع للمحلي إذا تعذّر الاتصال.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request

from fastmcp import FastMCP

from gate import detectors
from gate.policy import decide, load_policy

mcp = FastMCP("ai-code-security-gate")

GATE_API_URL = os.environ.get("GATE_API_URL", "").rstrip("/")


def _scan_local(files: list[dict]) -> dict:
    """نفس منطق POST /scan في gate/api.py — بدون HTTP."""
    findings = []
    for f in files:
        findings.extend(detectors.scan_text(f["path"], f["content"]))
    decision = decide(findings, load_policy())
    return {
        "verdict": decision["verdict"],
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
        "files_scanned": len(files),
    }


def _scan_remote(files: list[dict]) -> dict:
    """حوّل الفحص إلى الـ API الحي."""
    body = json.dumps({"files": files}).encode()
    req = urllib.request.Request(
        f"{GATE_API_URL}/scan", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def _scan(files: list[dict]) -> dict:
    if GATE_API_URL:
        try:
            return _scan_remote(files)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            pass  # تعذّر الوصول للـ API — ارجع للمحرك المحلي
    return _scan_local(files)


@mcp.tool
def scan_code(path: str, content: str) -> str:
    """Scan one code file before writing, committing, or merging it.

    Args:
        path: File path, e.g. "app.py" — used to pick language-aware rules.
        content: The full file content to scan.

    Returns a verdict line plus JSON: verdict is PASS (safe to ship),
    WARN (passes with a warning), or FAIL (blocked — do not merge or run).
    On FAIL the findings list exactly what is wrong and where.
    """
    result = _scan([{"path": path, "content": content}])
    emoji = {"PASS": "✅", "WARN": "⚠️", "FAIL": "🚫"}.get(result["verdict"], "")
    counts = result["counts"]
    headline = (
        f"{emoji} {result['verdict']} — "
        f"Critical: {counts.get('critical', 0)} | "
        f"High: {counts.get('high', 0)} | "
        f"Secrets: {result['secrets']}"
    )
    if result["reasons"]:
        headline += "\n" + "\n".join(f"- {r}" for r in result["reasons"])
    return headline + "\n" + json.dumps(result, ensure_ascii=False, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Code Security Gate — MCP server")
    parser.add_argument("--http", action="store_true",
                        help="serve over streamable HTTP instead of stdio")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    if args.http:
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()  # stdio


if __name__ == "__main__":
    main()
