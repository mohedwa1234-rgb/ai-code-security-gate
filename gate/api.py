"""FastAPI service — نقطة اعتراض للوكلاء والـ PR.
GET  /        -> صفحة فحص تفاعلية ثنائية اللغة (عربي / English) مع زر تبديل لغة
GET  /health
POST /scan  {files: [{path, content}]} -> {verdict, counts, findings}
POST /webhook/github  {repository, pull_number, files: [{path, content}]}
  -> {verdict, should_block, comment_markdown} — نقطة اعتراض الـ PR: المتصل
  يجلب ملفات الـ PR ويرسلها هنا، والبوابة ترد بالحكم وبتعليق جاهز للنشر على الـ PR.
تشغيل: uvicorn gate.api:app --port 8000
هذه هي نواة خادم MCP لاحقاً: نفس المحرك، واجهة مختلفة.
"""
from __future__ import annotations
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from . import detectors, report
from .policy import load_policy, decide

app = FastAPI(title="AI Code Security Gate", version="0.1.0")

LANDING = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Code Security Gate — بوابة أمان الكود</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;line-height:1.7}
h1{font-size:28px}textarea{width:100%;height:180px;direction:ltr;text-align:left;font-family:monospace}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
button.lang{background:#fff;color:#111;border:1px solid #111;padding:6px 14px;font-size:14px}
.top{display:flex;justify-content:space-between;align-items:center}
pre{background:#f4f4f4;padding:14px;white-space:pre-wrap;border-radius:8px;direction:ltr;text-align:left}
.badge{font-size:20px;font-weight:bold}</style></head><body>
<div class="top"><h1>🛡️ AI Code Security Gate</h1>
<button class="lang" id="langBtn" onclick="toggleLang()">English</button></div>
<p data-i18n="subtitle">بوابة أمان الكود المولّد بالذكاء الاصطناعي — الصق كوداً، واحصل على حكم فوري:
<b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).</p>
<p data-i18n="policy">السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.</p>
<textarea id="code" placeholder="API_KEY = &quot;sk-live-1234567890abcdef&quot;&#10;import os&#10;os.system(user_input)">import os
API_KEY = os.environ.get("API_KEY")
def greet(name):
    return f"أهلاً {name}"</textarea><br><br>
<button id="scanBtn" onclick="scan()" data-i18n="scan">افحص الكود الآن</button>
<p id="verdict" class="badge"></p>
<pre id="out" data-i18n="resultHere">النتيجة ستظهر هنا…</pre>
<script>
const I18N = {
  ar: {
    subtitle: 'بوابة أمان الكود المولّد بالذكاء الاصطناعي — الصق كوداً، واحصل على حكم فوري: <b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).',
    policy: 'السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.',
    scan: 'افحص الكود الآن',
    resultHere: 'النتيجة ستظهر هنا…',
    secrets: 'أسرار',
    apiWith: 'بـ',
    title: 'AI Code Security Gate — بوابة أمان الكود'
  },
  en: {
    subtitle: 'AI-generated code security gate — paste code and get an instant verdict: <b>PASS</b> (ready to ship), <b>WARN</b>, or <b>FAIL</b> (blocked).',
    policy: 'Default policy: any exposed secret or Critical → FAIL. Any High → WARN.',
    scan: 'Scan code now',
    resultHere: 'The result will appear here…',
    secrets: 'Secrets',
    apiWith: 'with',
    title: 'AI Code Security Gate'
  }
};
let lang = localStorage.getItem('gate-lang') || 'ar';
function applyLang(){
  const t = I18N[lang];
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.title = t.title;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    if (t[k] !== undefined) el.innerHTML = t[k];
  });
  document.getElementById('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  document.getElementById('apiWith').textContent = t.apiWith;
  localStorage.setItem('gate-lang', lang);
}
function toggleLang(){ lang = lang === 'ar' ? 'en' : 'ar'; applyLang(); }
async function scan(){
  const code = document.getElementById('code').value;
  const r = await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({files:[{path:'app.py',content:code}]})});
  const d = await r.json();
  const emoji = d.verdict==='PASS'?'✅':d.verdict==='FAIL'?'🚫':'⚠️';
  document.getElementById('verdict').textContent = emoji+' '+d.verdict+' — Critical: '+d.counts.critical+' | High: '+d.counts.high+' | '+I18N[lang].secrets+': '+d.secrets;
  document.getElementById('out').textContent = JSON.stringify(d,null,2);
}
applyLang();
</script>
<p><a href="/health">health</a> ·
API: <code>POST /scan</code> <span id="apiWith">بـ</span> <code>{files: [{path, content}]}</code><br>
Webhook: <code>POST /webhook/github</code> — PR verdict + comment</p>
</body></html>"""

class FileIn(BaseModel):
    path: str
    content: str

class ScanIn(BaseModel):
    files: list[FileIn] = []
    policy: dict | None = None

@app.get("/", response_class=HTMLResponse)
def home():
    return LANDING

@app.get("/health")
def health():
    return {"status": "ok", "service": "ai-code-security-gate", "version": "0.1.0"}

@app.post("/scan")
def scan_code(payload: ScanIn):
    findings = []
    for f in payload.files:
        findings.extend(detectors.scan_text(f.path, f.content))
    policy = load_policy()
    if payload.policy:
        policy.update({k: v for k, v in payload.policy.items() if k in policy})
    decision = decide(findings, policy)
    return {"verdict": decision["verdict"], "counts": decision["counts"],
            "secrets": decision["secrets"], "reasons": decision["reasons"],
            "findings": findings, "files_scanned": len(payload.files)}

class GitHubWebhookIn(BaseModel):
    repository: str | None = None
    pull_number: int | None = None
    action: str | None = None
    files: list[FileIn] = []
    policy: dict | None = None

@app.post("/webhook/github")
def github_webhook(payload: GitHubWebhookIn):
    """GitHub PR webhook — الـ API اللي ما كان موجود قبل.
    المتصل (GitHub Action أو خدمة وسيطة) يجلب ملفات الـ PR ويرسلها هنا،
    والبوابة ترد بالحكم وبتعليق Markdown جاهز للنشر على الـ PR،
    وبـ should_block التي تمنع الدمج عند FAIL.
    يقبل أيضاً شكل حدث GitHub الخام: {action, pull_request: {number},
    repository: {full_name}} مع files.
    """
    findings = []
    for f in payload.files:
        findings.extend(detectors.scan_text(f.path, f.content))
    policy = load_policy()
    if payload.policy:
        policy.update({k: v for k, v in payload.policy.items() if k in policy})
    decision = decide(findings, policy)
    verdict = decision["verdict"]
    scan_report = {
        "target": payload.repository or "pull-request",
        "files_scanned": len(payload.files),
        "engines": ["builtin"],
        "findings": findings,
        "decision": decision,
        "policy": {k: v for k, v in policy.items() if not k.startswith("_")},
    }
    return {
        "verdict": verdict,
        "should_block": verdict == "FAIL",
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
        "files_scanned": len(payload.files),
        "repository": payload.repository,
        "pull_number": payload.pull_number,
        "comment_markdown": report.to_markdown(scan_report),
    }
