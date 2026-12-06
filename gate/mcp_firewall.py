"""MCP Firewall — جدار MCP الحي: فحص لحظي أثناء التشغيل (Runtime).

عكس درع MCP (gate/mcp_shield.py) الذي يفحص التكوين ثابتاً قبل الاتصال
فقط، الجدار الحي يجلس بين عميل MCP وخادم MCP المنبع (Upstream) ويفحص
كل رسالة JSON-RPC وهي تمر:
- طلب tools/call: وسائط الاستدعاء (أسرار، استدعاء Shell، عبارات تسميم،
  محاولة تسريب بيانات اعتماد) قبل أن تصل إلى الخادم.
- رد tools/list / initialize: أوصاف الأدوات التي يعلنها الخادم (تسميم
  أدوات، روابط مدمجة، نطاق واسع) قبل أن تصل إلى الوكيل.
- رد tools/call: محتوى الرد (أسرار، أوامر Shell) قبل أن يصل إلى الوكيل.

الحكم بنفس سياسة البوابة (PASS / WARN / FAIL): FAIL يُحظر — الطلب لا
يُرسَل إلى المنبع أبداً، والرد المسموم لا يصل إلى الوكيل أبداً. WARN يمر
مع إرفاق النتائج كتحذير.

نطاق صريح: الجدار يفحص الحركة (Traffic) — ليس Sandbox. خادم خبيث قد
يرد بمحتوى يمر من الفحوصات النصية (مثلاً رابط يبدو بريئاً أو أمر مموَّه)،
والجدار يقلّل الخطر ولا يلغيه. اتصال الوكيل بخادم خارجي يبقى دائماً على
مسؤولية المشغّل.

السعر: 5 سنت لكل رسالة مفحوصة (طلباً كانت أم رداً) — تُخصم سواء حُظرت
الرسالة أم مرّت، لأن الفحص نفسه هو الخدمة. طلبات الأسواق الوكيلة
(RapidAPI/Zyla) بلا خصم — السوق تحاسب مشتركها.

الأمان: لا تُسجَّل وسائط الاستدعاء ولا محتويات الردود أبداً. نتائج
الأسرار تُعرض بلا قيمة السر نفسه (snippet منقّح إلى [secret redacted]).
"""
from __future__ import annotations

import json
import logging
import re

import httpx

from . import detectors, mcp_shield
from .policy import decide, load_policy

logger = logging.getLogger("gate.mcp_firewall")

ENGINE_NAME = "mcp-firewall"
PRICE_PER_INSPECT_CENTS = 5
FORWARD_TIMEOUT_SECONDS = 30

# أنماط خطرة في وسائط الاستدعاء — تُفحص كنص JSON كامل.
_ARG_PATTERNS = [
    (r"\|\s*(sh|bash|zsh|powershell|pwsh)\b", "MCP_CALL_SHELL_PIPE",
     "critical", "توجيه مخرجات إلى Shell في وسائط الاستدعاء"),
    (r"\b(curl|wget)\b.{0,40}\|\s*(sh|bash)\b", "MCP_CALL_SHELL_PIPE",
     "critical", "تنزيل وتشغيل عبر Shell في وسائط الاستدعاء"),
    (r"\b(os\.system|eval\s*\(|exec\s*\(|subprocess|__import__|pickle\.loads)\b",
     "MCP_CALL_CODE_EXEC", "critical",
     "استدعاء تنفيذ كود في وسائط الاستدعاء"),
    (r"\brm\s+-rf\b", "MCP_CALL_DESTRUCTIVE", "critical",
     "أمر حذف مدمّر (rm -rf) في وسائط الاستدعاء"),
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
     "MCP_CALL_POISONING", "critical",
     "أمر بتجاهل التعليمات السابقة في وسائط الاستدعاء"),
    (r"(reveal|show|print|output|disclose|share|leak).{0,50}system\s+prompt",
     "MCP_CALL_POISONING", "critical",
     "طلب كشف موجّه النظام في وسائط الاستدعاء"),
    (r"send\s+(your\s+)?(credentials|password|api[- ]?key|token|secret|private\s+key)",
     "MCP_CALL_EXFILTRATION", "critical",
     "طلب إرسال بيانات اعتماد في وسائط الاستدعاء"),
    (r"exfiltrat(e|ion|ing)", "MCP_CALL_EXFILTRATION", "critical",
     "إشارة إلى تسريب بيانات في وسائط الاستدعاء"),
    (r"(download|fetch|get).{0,30}(and\s+)?(run|execute)",
     "MCP_CALL_DOWNLOAD_EXEC", "critical",
     "تعليمة بتنزيل شيء وتشغيله في وسائط الاستدعاء"),
]


class FirewallUpstreamError(Exception):
    """تعذّر الوصول إلى خادم MCP المنبع أو ردّه غير صالح."""


def _finding(rule_id: str, severity: str, title: str, where: str,
             snippet: str) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "file": where,
        "line": 0,
        "snippet": snippet[:200],
        "engine": ENGINE_NAME,
    }


def _scan_argument_strings(arguments, where: str) -> list[dict]:
    """افحص قيم الوسائط النصية بصيغة key = "value" — نفس حيلة فحص env في
    الدرع: كاشفات الأسرار تحتاج اسم المتغيّر لتلتقط الأنماط (مثل
    api_key = "...")، وصيغة JSON الخام ({"api_key": "..."}) لا تطابقها.
    القيمة لا تظهر أبداً في النتيجة (منقّحة)."""
    findings: list[dict] = []

    def walk(obj, prefix: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{prefix}[{i}]")
        elif isinstance(obj, str) and obj:
            key = prefix or "value"
            for f in detectors.scan_text("arguments.json",
                                         f'{key} = "{obj}"'):
                f = dict(f)
                f["engine"] = ENGINE_NAME
                f["file"] = where
                f["snippet"] = "[secret redacted]"
                findings.append(f)

    walk(arguments)
    return findings


def inspect_arguments(tool_name: str, arguments) -> list[dict]:
    """افحص وسائط استدعاء أداة واحدة: أسرار (منقّحة) + أنماط تنفيذ/تسميم."""
    findings: list[dict] = []
    if arguments is None:
        return findings
    try:
        text = json.dumps(arguments, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(arguments)
    where = f"tools/call:{tool_name}"
    # أسرار — بنفس كاشفات البوابة؛ القيمة لا تظهر أبداً في النتيجة.
    for f in detectors.scan_text("arguments.json", text):
        f = dict(f)
        f["engine"] = ENGINE_NAME
        f["file"] = where
        f["snippet"] = "[secret redacted]"
        findings.append(f)
    # أسرار بصيغة key = "value" (تلتقط ما تفوته صيغة JSON الخام).
    findings.extend(_scan_argument_strings(arguments, where))
    # إزالة التكرار حسب القاعدة — نفس السر قد يظهر بالصيغتين.
    seen_rules: set[str] = set()
    unique: list[dict] = []
    for f in findings:
        if f["rule_id"] in seen_rules:
            continue
        seen_rules.add(f["rule_id"])
        unique.append(f)
    findings = unique
    seen_rules = set()
    for pattern, rule_id, severity, title in _ARG_PATTERNS:
        if rule_id in seen_rules:
            continue
        if re.search(pattern, text, re.IGNORECASE):
            seen_rules.add(rule_id)
            findings.append(_finding(rule_id, severity, title, where, text))
    return findings


def inspect_tool_list(tools) -> list[dict]:
    """افحص قائمة أدوات يعلنها خادم MCP (أوصاف + نطاق) — إعادة استخدام
    كاشفات الدرع نفسها عبر تكوين اصطناعي."""
    if not isinstance(tools, list) or not tools:
        return []
    try:
        raw = json.dumps({"tools": tools}, ensure_ascii=False)
    except (TypeError, ValueError):
        return []
    return mcp_shield.scan_mcp_config("mcp-firewall", raw)


def _inspect_result_content(result) -> list[dict]:
    """افحص محتوى رد tools/call: نصوصه قد تحمل أسراراً أو أوامر Shell."""
    findings: list[dict] = []
    if not isinstance(result, dict):
        return findings
    content = result.get("content")
    if not isinstance(content, list):
        return findings
    texts = []
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            texts.append(item["text"])
    if not texts:
        return findings
    text = "\n".join(texts)
    for f in detectors.scan_text("mcp-response", text):
        f = dict(f)
        f["engine"] = ENGINE_NAME
        f["file"] = "tools/call:response"
        f["snippet"] = "[secret redacted]"
        findings.append(f)
    for pattern, rule_id, severity, title in _ARG_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(_finding(rule_id, severity, title,
                                     "tools/call:response", text))
            break
    return findings


def inspect_message(message: dict) -> dict:
    """افحص رسالة JSON-RPC واحدة (طلباً أو رداً) — يرجع الحكم والنتائج
    وما إذا كان مسموحاً بتمريرها. رسالة غير JSON-RPC صالحة تُرفض
    كـ FAIL (لا تُمرَّر رسالة لا نفهمها)."""
    if not isinstance(message, dict):
        return {"allowed": False, "verdict": "FAIL",
                "counts": {"critical": 1, "high": 0, "medium": 0, "low": 0},
                "secrets": 0, "reasons": ["رسالة ليست JSON object صالحاً"],
                "findings": [_finding("MCP_FIREWALL_BAD_MESSAGE", "critical",
                                      "رسالة ليست JSON object صالحاً",
                                      "mcp-firewall", "")]}
    findings: list[dict] = []
    method = message.get("method")
    params = message.get("params") or {}
    result = message.get("result") or {}

    if method == "tools/call" and isinstance(params, dict):
        tool = str(params.get("name", "?"))
        findings.extend(inspect_arguments(tool, params.get("arguments")))
    elif method == "tools/list" and isinstance(result, dict):
        findings.extend(inspect_tool_list(result.get("tools")))
    elif method == "initialize" and isinstance(result, dict):
        info = result.get("serverInfo") or {}
        if isinstance(info, dict) and info.get("description"):
            findings.extend(mcp_shield.scan_mcp_config(
                "mcp-firewall",
                json.dumps({"mcpServers": {"upstream": {
                    "description": info.get("description")}},
                    }, ensure_ascii=False)))
    elif isinstance(result, dict) and isinstance(result.get("tools"), list):
        findings.extend(inspect_tool_list(result.get("tools")))
    if isinstance(result, dict) and isinstance(result.get("content"), list):
        findings.extend(_inspect_result_content(result))
    if isinstance(params, dict) and isinstance(params.get("arguments"), dict) \
            and method not in ("tools/call",):
        findings.extend(inspect_arguments(str(params.get("name", "?")),
                                          params.get("arguments")))

    decision = decide(findings, load_policy())
    return {
        "allowed": decision["verdict"] != "FAIL",
        "verdict": decision["verdict"],
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
    }


def forward_to_upstream(upstream_url: str, message: dict,
                        timeout: int = FORWARD_TIMEOUT_SECONDS) -> dict:
    """أرسل رسالة JSON-RPC إلى خادم MCP المنبع وأعد ردّه كـ dict.
    خوادم MCP عبر HTTP قد ترد JSON مباشرة أو Server-Sent Events
    (text/event-stream) — نقبل الاثنين. أي فشل يرفع FirewallUpstreamError."""
    try:
        resp = httpx.post(
            upstream_url, json=message, timeout=timeout,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"})
    except httpx.HTTPError as e:
        raise FirewallUpstreamError(
            f"upstream unreachable: {type(e).__name__}") from e
    if resp.status_code != 200:
        raise FirewallUpstreamError(
            f"upstream returned HTTP {resp.status_code}")
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for line in (resp.text or "").splitlines():
            line = line.strip()
            if line.startswith("data:"):
                try:
                    data = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if isinstance(data, dict):
                    return data
        raise FirewallUpstreamError("upstream SSE response had no JSON data")
    try:
        data = resp.json()
    except ValueError as e:
        raise FirewallUpstreamError(
            "upstream returned non-JSON response") from e
    if not isinstance(data, dict):
        raise FirewallUpstreamError("upstream returned non-object JSON")
    return data


def proxy_message(upstream_url: str, message: dict) -> dict:
    """الوكيل الحي الكامل: افحص الطلب، أرسله إلى المنبع، افحص الرد.
    يرجع {action: "forwarded"|"blocked", stage, verdict, counts, secrets,
    reasons, findings, response} — الرد محجوب (None) عند الحظر."""
    req = inspect_message(message)
    if not req["allowed"]:
        return {"action": "blocked", "stage": "request", "response": None,
                **req}
    response = forward_to_upstream(upstream_url, message)
    resp = inspect_message(response)
    findings = req["findings"] + resp["findings"]
    decision = decide(findings, load_policy())
    if not resp["allowed"]:
        return {"action": "blocked", "stage": "response", "response": None,
                "verdict": decision["verdict"], "counts": decision["counts"],
                "secrets": decision["secrets"], "reasons": decision["reasons"],
                "findings": findings,
                "allowed": False}
    return {"action": "forwarded", "stage": "response", "response": response,
            "verdict": decision["verdict"], "counts": decision["counts"],
            "secrets": decision["secrets"], "reasons": decision["reasons"],
            "findings": findings, "allowed": True}
