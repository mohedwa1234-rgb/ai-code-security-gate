"""Built-in detectors — تشتغل بدون أي أداة خارجية.
تغطي 80% من أخطاء الكود المولّد بالذكاء الاصطناعي:
أسرار مكشوفة، حقن SQL، حقن أوامر، eval/exec، وغيرها.
الأدوات الخارجية (Semgrep/Gitleaks/Bandit) تُضاف فوقها عندما تكون متوفّرة.
"""
import re

# (rule_id, severity, title, pattern, languages)
RULES = [
    ("SECRET_AWS_KEY", "critical", "مفتاح AWS مكشوف",
     r"AKIA[0-9A-Z]{16}", None),
    ("SECRET_GENERIC_API_KEY", "critical", "مفتاح API مكشوف",
     r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", None),
    ("SECRET_GITHUB_TOKEN", "critical", "توكن GitHub مكشوف",
     r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}", None),
    ("SECRET_PRIVATE_KEY", "critical", "مفتاح خاص مكشوف",
     r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", None),
    ("SECRET_PASSWORD", "critical", "كلمة مرور مكتوبة داخل الكود",
     r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]", None),
    ("SECRET_JWT", "critical", "توكن JWT مكشوف",
     r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", None),
    ("SECRET_SLACK_TOKEN", "critical", "توكن Slack مكشوف",
     r"xox[baprs]-[A-Za-z0-9\-]{10,}", None),
    ("SQL_INJECTION_FSTRING", "critical", "حقن SQL محتمل — استعلام مبني من متغيّر",
     r"(?i)(execute|executemany|query)\s*\(\s*f['\"]", None),
    ("SQL_INJECTION_FSTRING_ASSIGN", "critical", "حقن SQL محتمل — استعلام f-string فيه متغيّر",
     r"f['\"].*(SELECT|INSERT|UPDATE|DELETE).*\{[^}]+\}.*['\"]", None),
    ("SQL_INJECTION_CONCAT", "high", "حقن SQL محتمل — دمج نص في استعلام",
     r"(?i)(execute|query)\s*\(\s*['\"].*SELECT.*['\"]\s*\+", None),
    ("COMMAND_INJECTION_OS_SYSTEM", "critical", "حقن أوامر — os.system مع مدخل مستخدم",
     r"os\.system\s*\(", None),
    ("COMMAND_INJECTION_SHELL_TRUE", "high", "تنفيذ أوامر مع shell=True",
     r"subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True", None),
    ("CODE_INJECTION_EVAL", "high", "تنفيذ كود ديناميكي — eval()",
     r"(?<![A-Za-z0-9_])eval\s*\(", None),
    ("CODE_INJECTION_EXEC", "high", "تنفيذ كود ديناميكي — exec()",
     r"(?<![A-Za-z0-9_])exec\s*\(", None),
    ("INSECURE_DESERIALIZATION", "high", "فك تسلسل غير آمن — pickle.loads",
     r"pickle\.(loads|load)\s*\(", None),
    ("WEAK_HASH_MD5", "medium", "تشفير ضعيف — MD5",
     r"hashlib\.md5\s*\(", None),
    ("WEAK_RANDOM", "medium", "عشوائية غير آمنة — random لاستخدام أمني",
     r"random\.(random|randint|choice)\s*\(", None),
    ("DEBUG_ENABLED", "medium", "وضع التصحيح مفعّل في الإنتاج",
     r"(?i)DEBUG\s*=\s*True", None),
    ("SQL_INJECTION_JS", "critical", "حقن SQL محتمل في JS — دمج متغيّر في استعلام",
     r"(?i)(query|execute)\s*\(\s*`[^`]*\$\{", None),
    ("COMMAND_INJECTION_JS", "high", "حقن أوامر في JS — child_process.exec",
     r"child_process\.(exec|execSync)\s*\(", None),
]

COMPILED = [(rid, sev, title, re.compile(pat)) for rid, sev, title, pat, _ in RULES]

def scan_text(path: str, text: str):
    """Scan one file's text, return list of findings."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, severity, title, pattern in COMPILED:
            if pattern.search(line):
                findings.append({
                    "rule_id": rule_id,
                    "severity": severity,
                    "title": title,
                    "file": path,
                    "line": lineno,
                    "snippet": line.strip()[:200],
                    "engine": "builtin",
                })
    return findings

def scan_file(path: str):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return scan_text(path, f.read())
    except OSError:
        return []
