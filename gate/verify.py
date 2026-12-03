"""Independent verification — التحقق المزدوج المستقل من الكود المُصلح.

القاعدة: الإصلاح لا يُحسب مكتملاً إلا إذا نجح فحصان مستقلان:
  (أ) إعادة فحص كاملة بالمحرك (builtin engine) بحكم PASS — وتتم خارج هذا
      الملف في نقطة استدعاء الإصلاح.
  (ب) تحقّق مستقل هنا يؤكد أن كل قاعدة من القواعد الأصلية اختفت فعلاً،
      بأداة/طريقة مختلفة عن التي اكتشفتها:
      - ملفات Python: محلّل AST (لا regex من الكاشفات) للتحقق من اختفاء
        استدعاءات تنفيذ الكود (os.system/os.popen/subprocess بـ shell=True /
        eval/exec/pickle.loads) و SQL المبني من f-strings و MD5 و random
        و DEBUG — كلها عبر بنية AST لا عبر التعبيرات النمطية.
      - الأسرار: فحص مستقل بالإنتروبيا (Shannon entropy) + مجموعة أنماط
        ثانية مكتوبة بشكل مستقل عن كاشفات detectors.py (أسماء متغيّرات
        حساسة + قيم عالية الإنتروبيا)، لا نفس الـ regexات.
      - ملفات غير Python: نفس الفحص المستقل بالأنماط الثانية + الإنتروبيا
        (يُتخطى فحص AST).
      - قواعد MCP: إعادة تشغيل درع MCP نفسه على المحتوى المُصلح والتأكد
        من اختفاء القواعد الأصلية.
- إذا كان Bandit أو Semgrep مثبّتاً في البيئة، يُشغَّل أيضاً كأداة ثانية
  (best-effort، مهلة قصيرة، ولا يفشل الطلب أبداً عند غيابه — يعود إلى
  محقّق AST). نتائجهما تُحتسب فقط عندما تُطابِق عائلة قاعدة أصلية، حتى
  لا تُفشل الإصلاحات بسبب إنذارات غير متعلقة بالقواعد الأصلية.
- النتيجة تبلّغ `verified_by` (مثال: ["ast-verifier"] أو
  ["ast-verifier", "bandit"]) حتى يكون ادعاء "أداة مختلفة" قابلاً
  للتحقق، لا مجرد تسويق.
- لا تُسجَّل محتويات الملفات أبداً — فقط المسار ومعرّفات القواعد.
"""
from __future__ import annotations

import ast
import json
import logging
import math
import os
import re
import shutil
import subprocess
import tempfile

logger = logging.getLogger("gate.verify")

# ---- تصنيف القواعد الأصلية إلى عائلات ----
def _family(rule_id: str) -> str:
    rid = (rule_id or "").upper()
    if rid.startswith("SECRET_"):
        return "secret"
    if rid.startswith("SQL_INJECTION"):
        return "sql"
    if rid.startswith("MCP_"):
        return "mcp"
    if rid.startswith(("COMMAND_INJECTION", "CODE_INJECTION",
                       "INSECURE_DESERIALIZATION")):
        return "code-exec"
    return "other"


# ---- فحص الإنتروبيا للأسرار (مستقل عن regexات الكاشفات) ----
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_SENSITIVE_NAME = re.compile(
    r"(?i)(api[_-]?key|apikey|secret|token|passwd|password|pwd|private[_-]?key)")
_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_\-+/=]{20,}$")


def _independent_secret_check(text: str) -> list[str]:
    """ابحث عن أسرار بطريقة مستقلة: إنتروبيا عالية + اسم متغيّر حساس.
    يرجع قائمة بأرقام الأسطر التي فيها قيمة مشبوهة (بلا القيمة نفسها)."""
    hits = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for m in re.finditer(r"['\"]([^'\"]{12,})['\"]", line):
            value = m.group(1)
            if len(value) >= 20 and _TOKEN_SHAPE.match(value) \
                    and _shannon_entropy(value) > 4.3:
                hits.append(lineno)
                break
            if _SENSITIVE_NAME.search(line[:m.start()]) and len(value) >= 12 \
                    and _shannon_entropy(value) > 4.0:
                hits.append(lineno)
                break
    return hits


# ---- مجموعة أنماط ثانية مستقلة (للملفات غير Python) ----
# مكتوبة بصياغة مختلفة عن detectors.py عمداً — تنفيذ مستقل لا نفس الكود.
_SECOND_PATTERNS = [
    ("code-exec", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("code-exec", re.compile(r"\bexec\s*\(", re.IGNORECASE)),
    ("code-exec", re.compile(r"\bos\s*\.\s*system\s*\(", re.IGNORECASE)),
    ("code-exec", re.compile(r"\bos\s*\.\s*popen\s*\(", re.IGNORECASE)),
    ("code-exec", re.compile(r"shell\s*=\s*True", re.IGNORECASE)),
    ("code-exec", re.compile(r"\bpickle\s*\.\s*loads?\s*\(", re.IGNORECASE)),
    ("code-exec", re.compile(r"child_process\s*\.\s*exec", re.IGNORECASE)),
    ("sql", re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{[^}]*\}")),
    ("other", re.compile(r"hashlib\s*\.\s*md5\s*\(")),
    ("other", re.compile(r"\brandom\s*\.\s*(random|randint|choice)\s*\(")),
    ("other", re.compile(r"(?i)\bDEBUG\s*=\s*True\b")),
]


def _independent_pattern_check(text: str) -> set[str]:
    """مجموعة الأنماط الثانية: يرجع عائلات القواعد التي ما زالت موجودة."""
    found: set[str] = set()
    for family, pattern in _SECOND_PATTERNS:
        if pattern.search(text):
            found.add(family)
    return found


# ---- محقّق AST لملفات Python ----
class _DangerousCalls(ast.NodeVisitor):
    """يجمع العائلات الموجودة في ملف Python عبر بنية AST فقط."""

    def __init__(self) -> None:
        self.families: set[str] = set()

    @staticmethod
    def _dotted(node) -> str:
        parts = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))

    def visit_Call(self, node: ast.Call) -> None:
        dotted = self._dotted(node.func)
        if dotted in {"os.system", "os.popen", "os.execl", "os.execle",
                      "os.execlp", "os.execv", "os.execve", "os.execvp",
                      "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp",
                      "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
                      "os.startfile"}:
            self.families.add("code-exec")
        elif dotted in {"eval", "exec"}:
            self.families.add("code-exec")
        elif dotted in {"pickle.loads", "pickle.load", "marshal.loads",
                        "marshal.load", "yaml.load"}:
            self.families.add("code-exec")
        elif dotted.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                        and kw.value.value is True:
                    self.families.add("code-exec")
        elif dotted in {"hashlib.md5"}:
            self.families.add("other")
        elif dotted.startswith("random."):
            self.families.add("other")
        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        text = "".join(
            v.value for v in node.values if isinstance(v, ast.Constant))
        if re.search(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE)\b", text):
            self.families.add("sql")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "DEBUG" \
                    and isinstance(node.value, ast.Constant) \
                    and node.value.value is True:
                self.families.add("other")
        self.generic_visit(node)


def _ast_check(text: str) -> set[str] | None:
    """افحص Python بـ AST — يرجع العائلات الموجودة، أو None إن تعذّر التحليل."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    visitor = _DangerousCalls()
    visitor.visit(tree)
    return visitor.families


# ---- أدوات خارجية (best-effort) ----
_BANDIT_FAMILY = {
    "B102": "code-exec", "B301": "code-exec", "B307": "code-exec",
    "B602": "code-exec", "B603": "code-exec", "B604": "code-exec",
    "B605": "code-exec", "B606": "code-exec", "B607": "code-exec",
    "B105": "secret", "B106": "secret", "B107": "secret",
    "B608": "sql",
}

_SEMGREP_KEYWORDS = {
    "eval": "code-exec", "exec": "code-exec", "system": "code-exec",
    "subprocess": "code-exec", "shell": "code-exec", "pickle": "code-exec",
    "secret": "secret", "password": "secret", "api-key": "secret",
    "api_key": "secret", "token": "secret", "sql": "sql",
}


def _run_tool(cmd: list[str], timeout: int) -> dict | list | None:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (r.stdout or "").strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def _bandit_families(path: str, content: str) -> set[str] | None:
    """شغّل Bandit على المحتوى المُصلح — يرجع العائلات المطابقة للقواعد
    المعروفة، أو None إن لم يكن Bandit مثبّتاً أو فشل تشغيله."""
    if not shutil.which("bandit"):
        return None
    suffix = os.path.splitext(path)[1] or ".py"
    try:
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False,
                                         encoding="utf-8") as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            data = _run_tool(["bandit", tmp_path, "-f", "json", "-q"], 20)
        finally:
            os.unlink(tmp_path)
    except OSError:
        return None
    if not isinstance(data, dict):
        return None
    families: set[str] = set()
    for item in data.get("results", []) or []:
        fam = _BANDIT_FAMILY.get(str(item.get("test_id", "")))
        if fam:
            families.add(fam)
    return families


def _semgrep_families(path: str, content: str) -> set[str] | None:
    """شغّل Semgrep على المحتوى المُصلح — مثل Bandit لكن بأي لغة."""
    if not shutil.which("semgrep"):
        return None
    suffix = os.path.splitext(path)[1] or ".txt"
    try:
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False,
                                         encoding="utf-8") as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            data = _run_tool(["semgrep", "--config", "auto", "--json",
                              "--quiet", tmp_path], 30)
        finally:
            os.unlink(tmp_path)
    except OSError:
        return None
    if not isinstance(data, dict):
        return None
    families: set[str] = set()
    for item in data.get("results", []) or []:
        check_id = str(item.get("check_id", "")).lower()
        for keyword, fam in _SEMGREP_KEYWORDS.items():
            if keyword in check_id:
                families.add(fam)
    return families


# ---- نقطة الدخول ----
def verify_fixed(path: str, fixed_content: str,
                 original_findings: list[dict]) -> dict:
    """تحقّق مستقل من أن كل قاعدة أصلية اختفت من المحتوى المُصلح.

    يرجع {"ok": bool, "verified_by": [...], "failures": [...],
           "external_tools": {"bandit": "ok"/"absent"/"error",
                              "semgrep": ...}}.
    - verified_by يسرد الطرق التي شُغّلت ونجحت فعلاً.
    - failures يسرد القواعد الأصلية التي ما زالت موجودة (rule_id + family).
    """
    families = {_family(f.get("rule_id", "")) for f in original_findings or []}
    failures: list[dict] = []
    verified_by: list[str] = []
    external_tools: dict[str, str] = {}
    is_python = (path or "").lower().endswith(".py")

    if is_python:
        ast_families = _ast_check(fixed_content)
        if ast_families is not None:
            verified_by.append("ast-verifier")
            for f in original_findings or []:
                if _family(f.get("rule_id", "")) in ast_families:
                    failures.append({"rule_id": f.get("rule_id"),
                                     "family": _family(f.get("rule_id", "")),
                                     "checker": "ast-verifier"})
    else:
        pattern_families = _independent_pattern_check(fixed_content)
        verified_by.append("independent-pattern-check")
        for f in original_findings or []:
            if _family(f.get("rule_id", "")) in pattern_families:
                failures.append({"rule_id": f.get("rule_id"),
                                 "family": _family(f.get("rule_id", "")),
                                 "checker": "independent-pattern-check"})

    if "secret" in families:
        secret_lines = _independent_secret_check(fixed_content)
        if "independent-secret-check" not in verified_by:
            verified_by.append("independent-secret-check")
        if secret_lines:
            for f in original_findings or []:
                if _family(f.get("rule_id", "")) == "secret" and \
                        not any(x["rule_id"] == f.get("rule_id")
                                for x in failures):
                    failures.append({"rule_id": f.get("rule_id"),
                                     "family": "secret",
                                     "checker": "independent-secret-check",
                                     "lines": secret_lines[:5]})

    if "mcp" in families:
        from . import mcp_shield
        remaining = mcp_shield.scan_mcp_config(path, fixed_content)
        remaining_ids = {r["rule_id"] for r in remaining}
        if "mcp-shield" not in verified_by:
            verified_by.append("mcp-shield")
        for f in original_findings or []:
            if _family(f.get("rule_id", "")) == "mcp" and \
                    f.get("rule_id") in remaining_ids and \
                    not any(x["rule_id"] == f.get("rule_id") for x in failures):
                failures.append({"rule_id": f.get("rule_id"),
                                 "family": "mcp",
                                 "checker": "mcp-shield"})

    # أدوات خارجية إن توفرت — تُحتسب فقط عند مطابقتها عائلة أصلية.
    if is_python:
        bandit_families = _bandit_families(path, fixed_content)
        if bandit_families is None:
            external_tools["bandit"] = "absent"
        else:
            external_tools["bandit"] = "ok"
            if bandit_families & families:
                for f in original_findings or []:
                    if _family(f.get("rule_id", "")) in bandit_families and \
                            not any(x["rule_id"] == f.get("rule_id")
                                    for x in failures):
                        failures.append({"rule_id": f.get("rule_id"),
                                         "family": _family(f.get("rule_id", "")),
                                         "checker": "bandit"})
            else:
                # شُغّل ولم يجد شيئاً من العائلات الأصلية — تحقّق ناجح
                verified_by.append("bandit")
    semgrep_families = _semgrep_families(path, fixed_content)
    if semgrep_families is None:
        external_tools["semgrep"] = "absent"
    else:
        external_tools["semgrep"] = "ok"
        if semgrep_families & families:
            for f in original_findings or []:
                if _family(f.get("rule_id", "")) in semgrep_families and \
                        not any(x["rule_id"] == f.get("rule_id")
                                for x in failures):
                    failures.append({"rule_id": f.get("rule_id"),
                                     "family": _family(f.get("rule_id", "")),
                                     "checker": "semgrep"})
        else:
            verified_by.append("semgrep")

    return {
        "ok": not failures,
        "verified_by": verified_by,
        "failures": failures,
        "external_tools": external_tools,
    }
