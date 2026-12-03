"""MCP server — الجسر بين وكلاء الذكاء الاصطناعي وبوابة أمان الكود.
نفس المحرك الذي يستخدمه POST /scan، بواجهة MCP بدل REST، حتى يقدر أي وكيل
(Claude Desktop، Cursor، أي عميل MCP) يفحص الكود قبل ما يكتبه أو يدمجه.

أداة واحدة: scan_code(path, content) -> حكم PASS / WARN / FAIL.

الدفع لكل استدعاء: 5 سنت للفحص، أول 20 فحصاً مجاناً لكل مفتاح API.
مرّر المفتاح في معامل api_key أو في متغير البيئة GATE_API_KEY؛ بدون مفتاح
لا يعمل الفحص إطلاقاً — الوصول إلى الـ API يكون مع مفتاح مشترى فقط.
عند نفاد الرصيد ترجع الأداة تعليمات الدفع (USDC على Base).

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

from gate import billing, detectors, mcp_shield
from gate.policy import decide, load_policy

mcp = FastMCP("ai-code-security-gate")

GATE_API_URL = os.environ.get("GATE_API_URL", "").rstrip("/")


def _scan_local(files: list[dict]) -> dict:
    """نفس منطق POST /scan في gate/api.py — بدون HTTP."""
    findings = []
    for f in files:
        # الكاشفات المدمجة + درع MCP (لتكوينات mcp.json تلقائياً)
        findings.extend(mcp_shield.scan_text_full(f["path"], f["content"]))
    decision = decide(findings, load_policy())
    return {
        "verdict": decision["verdict"],
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
        "files_scanned": len(files),
    }


def _scan_remote(files: list[dict], api_key: str | None = None) -> dict:
    """حوّل الفحص إلى الـ API الحي — مع تمرير المفتاح (الـ API يتطلبه)."""
    body = json.dumps({"files": files}).encode()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(
        f"{GATE_API_URL}/scan", data=body, headers=headers, method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def _scan(files: list[dict], api_key: str | None = None) -> dict:
    if GATE_API_URL:
        try:
            return _scan_remote(files, api_key)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            pass  # تعذّر الوصول للـ API — ارجع للمحرك المحلي
    return _scan_local(files)


def _billing_line(info: dict) -> str:
    charged = info.get("charged_cents", 0)
    if charged:
        return (f"\n[paid] charged ${charged / 100:.2f} — "
                f"balance ${info['balance_cents'] / 100:.2f} — "
                f"free scans left: {info['free_scans_left']}")
    return (f"\n[free] free scan — free scans left: {info['free_scans_left']} "
            f"(then ${billing.PRICE_PER_SCAN_CENTS / 100:.2f} per scan)")


@mcp.tool
def scan_code(path: str, content: str, api_key: str | None = None) -> str:
    """Scan one code file before writing, committing, or merging it.

    Args:
        path: File path, e.g. "app.py" — used to pick language-aware rules.
        content: The full file content to scan.
        api_key: Your paid API key (required — or set GATE_API_KEY once).
            Without a key no scan runs. With a key, each scan costs $0.05
            after your first 20 free scans; out of credit returns payment
            instructions (USDC on Base) instead of a scan.

    Returns a verdict line plus JSON: verdict is PASS (safe to ship),
    WARN (passes with a warning), or FAIL (blocked — do not merge or run).
    On FAIL the findings list exactly what is wrong and where.
    """
    key = api_key or os.environ.get("GATE_API_KEY", "")
    if not key:
        return ("🔑 An API key is required to scan — there is no free demo. "
                "Buy a key on the landing page "
                "(https://ai-code-security-gate.onrender.com): send USDC on "
                "Base, submit the transaction hash, and your key appears "
                "instantly. Then pass it as api_key (or set GATE_API_KEY).")
    row = billing.verify_key(key)
    if row is None:
        return ("❌ Invalid API key. Buy a key on the landing page "
                "(https://ai-code-security-gate.onrender.com) — send USDC on "
                "Base, submit the transaction hash, and your key appears "
                "instantly.")
    try:
        info = billing.charge(row["id"], endpoint="mcp")
    except billing.InsufficientBalance as e:
        return ("💳 Payment required (HTTP 402).\n" + json.dumps(
            billing.payment_instructions(e.balance_cents, e.free_scans_left),
            ensure_ascii=False, indent=2))
    result = _scan([{"path": path, "content": content}], api_key=key)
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
    if info is not None:
        headline += _billing_line(info)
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
