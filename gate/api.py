"""FastAPI service — نقطة اعتراض للوكلاء والـ PR.
GET  /        -> صفحة فحص تفاعلية (للعرض على Render)
GET  /health
POST /scan  {files: [{path, content}]} -> {verdict, counts, findings}
تشغيل: uvicorn gate.api:app --port 8000
هذه هي نواة خادم MCP لاحقاً: نفس المحرك، واجهة مختلفة.
"""
from __future__ import annotations
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from . import detectors
from .policy import load_policy, decide

app = FastAPI(title="AI Code Security Gate", version="0.1.0")

LANDING = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Code Security Gate — بوابة أمان الكود</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;line-height:1.7}
h1{font-size:28px}textarea{width:100%;height:180px;direction:ltr;text-align:left;font-family:monospace}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
pre{background:#f4f4f4;padding:14px;white-space:pre-wrap;border-radius:8px;direction:ltr;text-align:left}
.badge{font-size:20px;font-weight:bold}</style></head><body>
<h1>🛡️ AI Code Security Gate</h1>
<p>بوابة أمان الكود المولّد بالذكاء الاصطناعي — الصق كوداً، واحصل على حكم فوري:
<b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).</p>
<p>السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.</p>
<textarea id="code" placeholder="API_KEY = &quot;sk-live-1234567890abcdef&quot;&#10;import os&#10;os.system(user_input)">import os
API_KEY = os.environ.get("API_KEY")
def greet(name):
    return f"أهلاً {name}"</textarea><br><br>
<button onclick="scan()">افحص الكود الآن</button>
<p id="verdict" class="badge"></p>
<pre id="out">النتيجة ستظهر هنا…</pre>
<script>
async function scan(){
  const code = document.getElementById('code').value;
  const r = await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({files:[{path:'app.py',content:code}]})});
  const d = await r.json();
  const emoji = d.verdict==='PASS'?'✅':d.verdict==='FAIL'?'🚫':'⚠️';
  document.getElementById('verdict').textContent = emoji+' '+d.verdict+' — Critical: '+d.counts.critical+' | High: '+d.counts.high+' | أسرار: '+d.secrets;
  document.getElementById('out').textContent = JSON.stringify(d,null,2);
}
</script>
<p><a href="/health">health</a> · <a href="https://github.com/mohedwa1234-rgb/ai-code-security-gate">المستودع على GitHub</a> ·
API: <code>POST /scan</code> بـ <code>{files: [{path, content}]}</code></p>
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
