"""Orchestration Layer — طبقة التنسيق.
تشغّل الأدوات الخارجية إن وجدت (Semgrep / Gitleaks / Bandit)،
وتضيف الكاشفات المدمجة، ثم توحّد النتائج وتزيل التكرار.
لا تبيع الأدوات — تبيع طريقة تشغيلها معاً واتخاذ القرار.
"""
from __future__ import annotations
import json, os, shutil, subprocess
from . import detectors, mcp_shield
from .policy import load_policy, decide

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", "dist", "build"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz", ".mp4", ".woff", ".woff2"}
CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php", ".yaml", ".yml", ".json", ".env", ".sh", ".tf"}

def _collect_files(root: str):
    files = []
    if os.path.isfile(root):
        return [root]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            p = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1].lower()
            if ext in SKIP_EXTS:
                continue
            if ext in CODE_EXTS or name in {"Dockerfile", ".env"}:
                files.append(p)
    return sorted(files)

def _run_json(cmd, timeout=120):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or "").strip()
        if not out:
            return []
        data = json.loads(out)
        return data
    except Exception:
        return []

def _semgrep(root: str):
    if not shutil.which("semgrep"):
        return []
    data = _run_json(["semgrep", "--config", "auto", "--json", "--quiet", root])
    findings = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        sev = str(item.get("extra", {}).get("severity", "MEDIUM")).lower()
        sev = {"error": "high", "warning": "medium", "info": "low"}.get(sev, sev)
        if sev not in SEVERITY_ORDER:
            sev = "medium"
        findings.append({
            "rule_id": item.get("check_id", "semgrep"),
            "severity": sev,
            "title": item.get("extra", {}).get("message", "Semgrep finding"),
            "file": item.get("path", ""),
            "line": item.get("start", {}).get("line", 0),
            "snippet": (item.get("extra", {}).get("lines", "") or "").strip()[:200],
            "engine": "semgrep",
        })
    return findings

def _bandit(root: str):
    if not shutil.which("bandit"):
        return []
    data = _run_json(["bandit", "-r", root, "-f", "json", "-q"])
    findings = []
    for item in data.get("results", []) if isinstance(data, dict) else []:
        sev = str(item.get("issue_severity", "MEDIUM")).lower()
        findings.append({
            "rule_id": item.get("test_id", "bandit"),
            "severity": sev if sev in SEVERITY_ORDER else "medium",
            "title": item.get("issue_text", "Bandit finding"),
            "file": item.get("filename", ""),
            "line": item.get("line_number", 0),
            "snippet": (item.get("code", "") or "").strip()[:200],
            "engine": "bandit",
        })
    return findings

def _gitleaks(root: str):
    if not shutil.which("gitleaks"):
        return []
    # gitleaks detect --no-git for a directory scan, JSON to stdout
    data = _run_json(["gitleaks", "detect", "--no-git", "--source", root,
                      "--report-format", "json", "--report-path", "/dev/stdout", "-v"])
    findings = []
    items = data if isinstance(data, list) else []
    for item in items:
        findings.append({
            "rule_id": "SECRET_" + str(item.get("RuleID", "LEAK")).upper(),
            "severity": "critical",
            "title": f"سر مكشوف: {item.get('Description', item.get('RuleID', ''))}",
            "file": item.get("File", ""),
            "line": item.get("StartLine", 0),
            "snippet": (item.get("Secret", "") or "")[:20] + "***",
            "engine": "gitleaks",
        })
    return findings

def scan(root: str, policy_path: str | None = None, use_external: bool = True):
    """Scan a path, return unified report dict."""
    files = _collect_files(root)
    findings = []
    engines = ["builtin"]
    for f in files:
        # الكاشفات المدمجة + درع MCP (لتكوينات mcp.json تلقائياً)
        try:
            with open(f, encoding="utf-8", errors="ignore") as fh:
                findings.extend(mcp_shield.scan_text_full(f, fh.read()))
        except OSError:
            continue
    if any(x.get("engine") == mcp_shield.ENGINE_NAME for x in findings):
        engines.append("mcp-shield")
    if use_external:
        for name, fn in [("semgrep", _semgrep), ("bandit", _bandit), ("gitleaks", _gitleaks)]:
            try:
                extra = fn(root)
                if extra:
                    findings.extend(extra)
                if shutil.which(name):
                    engines.append(name)
            except Exception:
                pass
    # Deduplication: same file + line + rule
    seen = set()
    unique = []
    for f in findings:
        key = (f.get("file"), f.get("line"), f.get("rule_id"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "low"), 3), x.get("file", ""), x.get("line", 0)))
    policy = load_policy(policy_path)
    decision = decide(unique, policy)
    return {
        "target": root,
        "files_scanned": len(files),
        "engines": engines,
        "findings": unique,
        "decision": decision,
        "policy": {k: v for k, v in policy.items() if not k.startswith("_")},
    }
