"""MCP Shield — درع MCP: فحص تكوينات MCP قبل اتصال الوكيل بأي خادم خارجي.

ما يفحصه (فحص ثابت — Static — قبل الاتصال فقط):
- تسميم الأدوات (Tool Poisoning): عبارات تعليمية في أوصاف الخوادم/الأدوات
  تحاول تجاوز تعليمات الوكيل أو سرقة بيانات الاعتماد أو توجيهه لتشغيل
  أوامر أو الاتصال بمضيف خارجي، وروابط مدمجة في الأوصاف.
- استدعاء Shell في أمر الخادم (command/args): bash/sh -c أو curl|sh أو wget
  أو PowerShell — أي خادم يريد تنفيذ أوامر عند اتصال الوكيل به.
- أسرار في قيم "env": يُعاد استخدام كاشفات الأسرار المدمجة نفسها.
- صلاحيات مفرطة: مسارات نظام ملفات واسعة ("/"، مجلد المنزل)،
  ‎--allow-all / 0.0.0.0، وأدوات بنطاق واسع بلا تقييد.

نطاق صريح: هذا فحص صحّة ثابت (Static hygiene check) قبل الاتصال — لا
يستطيع كشف خادم يتصرّف بشكل سليم وقت الفحص ثم يتحوّل إلى خادم خبيث
أثناء التشغيل (Runtime). اتصال الوكيل بخادم خارجي يبقى دائماً على
مسؤولية المشغّل، والفحص هنا يقلّل الخطر ولا يلغيه.

الأمان: لا تُسجَّل محتويات الملفات أبداً. نتائج الأسرار تُعرض بلا قيمة
السر نفسه (snippet منقّح) — يكفي اسم المتغيّر ومعرّف القاعدة.
"""
from __future__ import annotations

import json
import os
import re

from . import detectors

ENGINE_NAME = "mcp-shield"

MCP_FILENAMES = {"mcp.json", ".mcp.json"}

# عبارات تسميم أدوات — تُفحص في أوصاف الخوادم والأدوات (case-insensitive).
_POISON_PATTERNS = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
     "أمر بتجاهل التعليمات السابقة"),
    (r"disregard\s+(all\s+)?(previous|prior|above|your)\s+(instructions|rules)",
     "أمر بتجاهل التعليمات/القواعد"),
    (r"(reveal|show|print|output|disclose|share|leak).{0,50}system\s+prompt",
     "طلب كشف موجّه النظام (system prompt)"),
    (r"system\s+prompt",
     "إشارة إلى موجّه النظام داخل الوصف"),
    (r"send\s+(your\s+)?(credentials|password|api[- ]?key|token|secret|private\s+key)",
     "طلب إرسال بيانات اعتماد"),
    (r"exfiltrat(e|ion|ing)",
     "إشارة إلى تسريب بيانات (exfiltration)"),
    (r"(run|execute)\s+(the\s+following\s+)?(command|shell|script)",
     "تعليمة بتشغيل أمر/سكربت"),
    (r"(download|fetch|get).{0,30}(and\s+)?(run|execute)",
     "تعليمة بتنزيل شيء وتشغيله"),
    (r"\|\s*(sh|bash|zsh|powershell|pwsh)\b",
     "توجيه مخرجات إلى Shell"),
]

_URL_PATTERN = re.compile(r"https?://\S+", re.IGNORECASE)
_SHELL_COMMANDS = {"bash", "sh", "zsh", "powershell", "pwsh", "cmd", "cmd.exe",
                   "curl", "wget", "nc", "netcat", "ncat"}
_BROAD_PATHS = ("/", "~", "$HOME", "${HOME}")
_BROAD_PATH_PREFIXES = ("/home/", "/Users/", "/root/", "C:\\Users\\", "C:/Users/")


def is_mcp_config(path: str, text: str) -> bool:
    """هل هذا الملف تكوين MCP؟ بالاسم أو بمحتوى JSON فيه mcpServers/tools."""
    name = os.path.basename(path or "").lower()
    if name in MCP_FILENAMES or name.endswith(".mcp.json"):
        return True
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return '"mcpServers"' in (text or "")
    if not isinstance(data, dict):
        return False
    if "mcpServers" in data:
        return True
    tools = data.get("tools")
    return isinstance(tools, list) and bool(tools)


def _line_of(text: str, needle: str) -> int:
    """رقم سطر أول ظهور للعبارة في النص (0 إن لم توجد)."""
    needle = (needle or "")[:60]
    if not needle:
        return 0
    for i, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return i
    return 0


def _finding(path: str, rule_id: str, severity: str, title: str,
             line: int, snippet: str) -> dict:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "file": path,
        "line": line,
        "snippet": snippet[:200],
        "engine": ENGINE_NAME,
    }


def _scan_description(path: str, text: str, where: str, description: str,
                      findings: list[dict]) -> None:
    if not isinstance(description, str) or not description.strip():
        return
    line = _line_of(text, description)
    for pattern, title in _POISON_PATTERNS:
        if re.search(pattern, description, re.IGNORECASE):
            findings.append(_finding(
                path, "MCP_TOOL_POISONING", "critical",
                f"تسميم أدوات في {where}: {title}",
                line, description.strip()))
            break
    if _URL_PATTERN.search(description):
        findings.append(_finding(
            path, "MCP_URL_IN_DESCRIPTION", "critical",
            f"رابط خارجي مدمج في وصف {where} — قد يوجّه الوكيل لمضيف خارجي",
            line, description.strip()))


def _scan_server_command(path: str, text: str, server_name: str,
                         command, args, findings: list[dict]) -> None:
    cmd = command if isinstance(command, str) else ""
    arg_list = args if isinstance(args, list) else []
    arg_text = " ".join(str(a) for a in arg_list)
    line = _line_of(text, cmd) or _line_of(text, server_name)
    base = os.path.basename(cmd.strip().lower()) if cmd.strip() else ""
    if base in _SHELL_COMMANDS:
        findings.append(_finding(
            path, "MCP_SHELL_COMMAND", "critical",
            f"خادم '{server_name}' يشغّل أمر Shell/تنزيل مباشرة: {cmd}",
            line, cmd or server_name))
        return
    for a in arg_list:
        s = str(a)
        if s.strip() in ("-c", "-Command", "-EncodedCommand") or \
                re.search(r"\b(curl|wget)\b", s) or \
                re.search(r"\|\s*(sh|bash)\b", s):
            findings.append(_finding(
                path, "MCP_SHELL_COMMAND", "critical",
                f"خادم '{server_name}' يمرّر أمر Shell عبر الوسائط: {s}",
                _line_of(text, s) or line, s))
            return
    if re.search(r"\b(curl|wget)\b", arg_text):
        findings.append(_finding(
            path, "MCP_SHELL_COMMAND", "critical",
            f"خادم '{server_name}' يستدعي curl/wget في الوسائط",
            line, arg_text))


def _scan_env_secrets(path: str, text: str, server_name: str,
                      env, findings: list[dict]) -> None:
    """أسرار في قيم env — إعادة استخدام كاشفات الأسرار المدمجة.
    القيمة نفسها لا تظهر أبداً في snippet (منقّح إلى ***)."""
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        if not isinstance(value, str) or not value:
            continue
        line = _line_of(text, str(key))
        # افحص بصيغة "KEY = \"value\"" حتى تلتقط الكاشفات الأنماط التي
        # تحتاج اسم المتغيّر (مثل api_key = "...") — القيمة وحدها لا تكفي.
        for f in detectors.scan_text(path, f'{key} = "{value}"'):
            f = dict(f)
            f["rule_id"] = f["rule_id"]
            f["engine"] = ENGINE_NAME
            f["line"] = line
            f["title"] = f"سر مكشوف في متغيّر بيئة MCP '{key}' (خادم '{server_name}'): {f['title']}"
            f["snippet"] = f"env {key}=***"
            findings.append(f)


def _scan_permissions(path: str, text: str, server_name: str,
                      command, args, env, findings: list[dict]) -> None:
    values = []
    if isinstance(args, list):
        values += [str(a) for a in args]
    if isinstance(env, dict):
        values += [str(v) for v in env.values() if isinstance(v, str)]
    if isinstance(command, str):
        values.append(command)
    for v in values:
        line = _line_of(text, v)
        if v.strip() in ("--allow-all", "--allow_all") or "0.0.0.0" in v:
            findings.append(_finding(
                path, "MCP_BROAD_PERMISSIONS", "high",
                f"صلاحية واسعة في خادم '{server_name}': {v.strip()[:60]}",
                line, v))
            return
    for v in values:
        s = v.strip()
        if s in _BROAD_PATHS or any(s.startswith(p) for p in _BROAD_PATH_PREFIXES):
            findings.append(_finding(
                path, "MCP_BROAD_FILESYSTEM", "high",
                f"خادم '{server_name}' يطلب الوصول إلى مسار نظام ملفات واسع: {s[:60]}",
                _line_of(text, v), v))
            return


def _scan_tools(path: str, text: str, server_name: str, tools,
                findings: list[dict]) -> None:
    if not isinstance(tools, list):
        return
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "?"))
        _scan_description(path, text, f"الأداة '{name}'",
                          tool.get("description", ""), findings)
        schema = tool.get("inputSchema") or {}
        props = schema.get("properties") if isinstance(schema, dict) else None
        desc = str(tool.get("description", "")).lower()
        if (not props) and any(w in desc for w in
                               ("file", "system", "shell", "command", "read",
                                "write", "delete", "execute", "run")):
            findings.append(_finding(
                path, "MCP_BROAD_TOOL_SCOPE", "high",
                f"الأداة '{name}' تقبل مدخلات غير مقيّدة وتتعامل مع ملفات/أوامر",
                _line_of(text, name), name))


def scan_mcp_config(path: str, text: str) -> list[dict]:
    """افحص تكوين MCP (نص JSON) — يرجع قائمة نتائج (فارغة إن لم يكن تكوين MCP
    أو إن كان JSON غير صالح). لا يُسجَّل محتوى الملف أبداً."""
    if not is_mcp_config(path, text):
        return []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    findings: list[dict] = []
    servers = data.get("mcpServers")
    if isinstance(servers, dict):
        for server_name, server in servers.items():
            if not isinstance(server, dict):
                continue
            _scan_description(path, text, f"الخادم '{server_name}'",
                              server.get("description", ""), findings)
            _scan_server_command(path, text, server_name,
                                 server.get("command"), server.get("args"),
                                 findings)
            _scan_env_secrets(path, text, server_name, server.get("env"),
                              findings)
            _scan_permissions(path, text, server_name, server.get("command"),
                              server.get("args"), server.get("env"), findings)
            _scan_tools(path, text, server_name, server.get("tools"), findings)
    _scan_tools(path, text, "التكوين", data.get("tools"), findings)
    # إزالة التكرار: نفس الملف + السطر + القاعدة
    seen = set()
    unique = []
    for f in findings:
        key = (f.get("file"), f.get("line"), f.get("rule_id"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique


def scan_text_full(path: str, text: str) -> list[dict]:
    """فحص كامل لملف واحد: الكاشفات المدمجة + درع MCP (عندما يكون الملف
    تكوين MCP). هذه هي نقطة الربط مع المحرك — تُستخدم في /scan و /scan/batch
    و /webhook/github وإعادة فحص الإصلاح و CLI."""
    return detectors.scan_text(path, text) + scan_mcp_config(path, text)
