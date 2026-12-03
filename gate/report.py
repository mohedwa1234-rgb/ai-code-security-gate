"""Reports: Markdown for PR comments, SARIF for GitHub Code Scanning, JSON for API."""
from __future__ import annotations
import json

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}

def to_markdown(report: dict) -> str:
    d = report["decision"]
    verdict = d["verdict"]
    badge = {"PASS": "✅ PASS — الكود جاهز للشحن", "WARN": "⚠️ WARN — يمر مع تحذير", "FAIL": "🚫 FAIL — محظور الدمج"}[verdict]
    lines = [
        "## 🛡️ AI Code Security Gate",
        "",
        f"**الحكم: {badge}**",
        "",
        f"- الملفات المفحوصة: {report['files_scanned']}",
        f"- المحركات: {', '.join(report['engines'])}",
        f"- Critical: {d['counts']['critical']} | High: {d['counts']['high']} | Medium: {d['counts']['medium']} | Low: {d['counts']['low']}",
        f"- أسرار مكشوفة: {d['secrets']}",
    ]
    if d["reasons"]:
        lines.append("")
        lines.append("**الأسباب:**")
        for r in d["reasons"]:
            lines.append(f"- {r}")
    if report["findings"]:
        lines.append("")
        lines.append("| الخطورة | القاعدة | الملف | السطر | الوصف |")
        lines.append("|---|---|---|---|---|")
        for f in report["findings"][:30]:
            lines.append(f"| {SEV_EMOJI.get(f['severity'],'')} {f['severity']} | `{f['rule_id']}` | `{f['file']}` | {f['line']} | {f['title']} |")
        if len(report["findings"]) > 30:
            lines.append(f"\n_... و {len(report['findings'])-30} مشكلة أخرى في التقرير الكامل._")
    else:
        lines.append("")
        lines.append("لا توجد مشاكل. الكود نظيف.")
    lines.append("")
    lines.append("_تم الفحص بواسطة AI Code Security Gate — Semgrep + Gitleaks + Bandit + كاشفات مدمجة._")
    return "\n".join(lines)

def to_sarif(report: dict) -> dict:
    results = []
    for f in report["findings"]:
        level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(f["severity"], "warning")
        results.append({
            "ruleId": f["rule_id"],
            "level": level,
            "message": {"text": f"{f['title']} ({f['engine']})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": int(f["line"] or 1)},
            }}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI Code Security Gate", "version": "0.1.0",
                     "informationUri": "https://github.com/mohedwa1234-rgb/ai-code-security-gate",
                     "rules": []}},
            "results": results,
        }],
    }

def to_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)
