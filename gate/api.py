"""FastAPI service — نقطة اعتراض للوكلاء والـ PR.
GET  /        -> صفحة فحص تفاعلية ثنائية اللغة (عربي / English) مع زر تبديل لغة،
               وقسم "كيف يعمل النظام؟" وأمثلة API جاهزة للنسخ
GET  /health
POST /scan  {files: [{path, content}]} -> {verdict, counts, findings}
POST /webhook/github  {repository, pull_number, files: [{path, content}]}
  -> {verdict, should_block, comment_markdown} — نقطة اعتراض الـ PR
تشغيل: uvicorn gate.api:app --port 8000
هذه هي نواة خادم MCP لاحقاً: نفس المحرك، واجهة مختلفة.
"""
from __future__ import annotations
import os
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from . import billing, detectors, report
from .policy import load_policy, decide

# MCP over HTTP على نفس الخدمة: يُنشأ تطبيق MCP هنا لأن FastAPI يحتاج
# lifespan الخاص به في المُنشئ — بدونه يفشل /mcp بخطأ task group.
from mcp_server import mcp as _mcp
_mcp_app = _mcp.http_app()

app = FastAPI(title="AI Code Security Gate", version="0.1.0",
              lifespan=_mcp_app.lifespan)

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()

LANDING = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Code Security Gate — بوابة أمان الكود</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;line-height:1.7;overflow-x:hidden}
h1{font-size:clamp(22px,6vw,28px);margin:0}h2{font-size:20px;margin-top:28px}
textarea{width:100%;height:180px;direction:ltr;text-align:left;font-family:monospace;box-sizing:border-box}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
button.lang{background:#fff;color:#111;border:1px solid #111;padding:6px 14px;font-size:14px;flex-shrink:0}
button.copy{background:#fff;color:#111;border:1px solid #111;padding:6px 12px;font-size:13px}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
pre{background:#f4f4f4;padding:14px;white-space:pre-wrap;border-radius:8px;direction:ltr;text-align:left;overflow-x:auto;word-break:break-word}
code{word-break:break-all}
.api-box{background:#f4f4f4;padding:12px;border-radius:8px;margin:12px 0;overflow-x:auto}
.api-box .row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.badge{font-size:20px;font-weight:bold}</style></head><body>
<div class="top"><h1>🛡️ AI Code Security Gate</h1>
<button class="lang" id="langBtn" onclick="toggleLang()">English</button></div>
<p data-i18n="subtitle">بوابة أمان الكود المولّد بالذكاء الاصطناعي — الصق كوداً، واحصل على حكم فوري:
<b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).</p>
<p data-i18n="policy">السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.</p>
<h2 data-i18n="howTitle">كيف يعمل النظام؟</h2>
<ol>
<li data-i18n="how1"><b>أرسل الكود:</b> الصقه هنا، أو أرسله عبر الـ API، أو دعه يأتي تلقائياً من الـ Pull Request.</li>
<li data-i18n="how2"><b>البوابة تفحصه:</b> تبحث عن أسرار مكشوفة، حقن SQL، حقن أوامر، eval/exec، وغيرها — بأدوات Semgrep و Gitleaks و Bandit وكاشفات مدمجة.</li>
<li data-i18n="how3"><b>يصدر الحكم:</b> <b>PASS</b> يعني الكود جاهز للشحن، <b>WARN</b> يمر مع تحذير، <b>FAIL</b> يعني محظور الدمج — مع تعليق جاهز للنشر على الـ PR.</li>
</ol>
<textarea id="code" placeholder="API_KEY = &quot;sk-live-1234567890abcdef&quot;&#10;import os&#10;os.system(user_input)">import os
API_KEY = os.environ.get("API_KEY")
def greet(name):
    return f"أهلاً {name}"</textarea><br><br>
<button id="scanBtn" onclick="scan()" data-i18n="scan">افحص الكود الآن</button>
<p id="verdict" class="badge"></p>
<pre id="out" data-i18n="resultHere">النتيجة ستظهر هنا…</pre>
<h2 data-i18n="apiTitle">استخدام الـ API</h2>
<p data-i18n="apiIntro">أرسل الكود من أي برنامج أو وكيل AI إلى هذا الرابط، وستصلك النتيجة فوراً:</p>
<div class="api-box"><div class="row"><code id="apiBase">__ORIGIN__</code>
<button class="copy" onclick="copyText(document.getElementById('apiBase').textContent, this)" data-i18n="copy">نسخ الرابط</button></div></div>
<div class="api-box"><div class="row"><b>POST /scan</b>
<button class="copy" onclick="copyExample('curlScan', this)" data-i18n="copyExample">نسخ المثال</button></div>
<pre id="curlScan">curl -X POST __ORIGIN__/scan -H 'Content-Type: application/json' -d '{"files": [{"path": "app.py", "content": "API_KEY = \"sk-live-1234567890abcdef\""}]}'</pre></div>
<div class="api-box"><div class="row"><b>POST /webhook/github</b>
<button class="copy" onclick="copyExample('curlHook', this)" data-i18n="copyExample">نسخ المثال</button></div>
<pre id="curlHook">curl -X POST __ORIGIN__/webhook/github -H 'Content-Type: application/json' -d '{"repository": "owner/repo", "pull_number": 12, "files": [{"path": "app.py", "content": "x = 1"}]}'</pre></div>
<div class="api-box"><div class="row"><b data-i18n="actionTitle">GitHub Action — انسخها إلى .github/workflows/security-gate.yml</b>
<button class="copy" onclick="copyExample('actionYaml', this)" data-i18n="copyExample">نسخ المثال</button></div>
<pre id="actionYaml"># مثال جاهز للنسخ — للعميل: انسخ هذا الملف إلى مستودعك في
# .github/workflows/security-gate.yml
# يفحص ملفات الـ PR عبر الـ API الحي، يعلّق بالحكم، ويفشل الـ job عند FAIL.
# لاحظ: هذا المثال لا يحتاج أي كود من البوابة داخل مستودعك — الفحص يتم عبر
# POST /webhook/github على الخدمة الحية، على عكس ملف
# .github/workflows/security-gate.yml في هذا المستودع، فهو فحص ذاتي لهذا
# المستودع نفسه ويشغّل python -m gate.cli (يحتاج مجلد gate/ في المستودع).
#
# لمنع الدمج فعلاً: فعّل Branch protection على main واجعل check
# "AI Code Security Gate" مطلوباً (Required status checks) — فشل الـ job
# وحده لا يمنع الدمج بدون ذلك.
# مهم: اسم الـ job أدناه هو اسم الـ check — لا تغيّره إلا إذا غيّرت
# الـ check المطلوب معه في Branch protection.
name: AI Code Security Gate
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  gate:
    name: AI Code Security Gate
    runs-on: ubuntu-latest
    env:
      GATE_URL: https://ai-code-security-gate.onrender.com
    steps:
      - name: Scan PR files and block on FAIL
        uses: actions/github-script@v7
        with:
          script: |
            const gateUrl = process.env.GATE_URL;
            const pr = context.payload.pull_request;
            const files = await github.paginate(github.rest.pulls.listFiles, {
              owner: context.repo.owner,
              repo: context.repo.repo,
              pull_number: pr.number,
              per_page: 100,
            });
            const payloadFiles = [];
            for (const f of files.slice(0, 50)) {
              if (f.status === 'removed') continue;
              try {
                const res = await github.rest.repos.getContent({
                  owner: context.repo.owner,
                  repo: context.repo.repo,
                  path: f.filename,
                  ref: pr.head.sha,
                });
                if (Array.isArray(res.data) || res.data.encoding !== 'base64') continue;
                const content = Buffer.from(res.data.content, 'base64').toString('utf8');
                if (content.length &gt; 200000) continue; // تجاهل الملفات الضخمة
                payloadFiles.push({ path: f.filename, content });
              } catch (e) {
                core.warning(`Skipped ${f.filename}: ${e.message}`);
              }
            }
            const r = await fetch(`${gateUrl}/webhook/github`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                repository: `${context.repo.owner}/${context.repo.repo}`,
                pull_number: pr.number,
                files: payloadFiles,
              }),
            });
            if (!r.ok) {
              core.setFailed(`Security Gate API error: HTTP ${r.status}`);
              return;
            }
            const data = await r.json();
            await github.rest.issues.createComment({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: pr.number,
              body: data.comment_markdown,
            });
            if (data.should_block) {
              core.setFailed(`AI Code Security Gate: FAIL — merging is blocked. ${data.reasons.join('; ')}`);
            } else {
              core.info(`AI Code Security Gate: ${data.verdict}`);
            }
</pre></div>

<p data-i18n="apiNote">النتيجة تكون: <code>verdict</code> بقيمة PASS أو WARN أو FAIL، و <code>should_block</code> بقيمة true عند FAIL، مع <code>comment_markdown</code> جاهز للنشر على الـ PR.</p>
<script>
const I18N = {
  ar: {
    subtitle: 'بوابة أمان الكود المولّد بالذكاء الاصطناعي — الصق كوداً، واحصل على حكم فوري: <b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).',
    policy: 'السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.',
    scan: 'افحص الكود الآن',
    resultHere: 'النتيجة ستظهر هنا…',
    secrets: 'أسرار',
    apiWith: 'بـ',
    title: 'AI Code Security Gate — بوابة أمان الكود',
    howTitle: 'كيف يعمل النظام؟',
    how1: '<b>أرسل الكود:</b> الصقه هنا، أو أرسله عبر الـ API، أو دعه يأتي تلقائياً من الـ Pull Request.',
    how2: '<b>البوابة تفحصه:</b> تبحث عن أسرار مكشوفة، حقن SQL، حقن أوامر، eval/exec، وغيرها — بأدوات Semgrep و Gitleaks و Bandit وكاشفات مدمجة.',
    how3: '<b>يصدر الحكم:</b> <b>PASS</b> يعني الكود جاهز للشحن، <b>WARN</b> يمر مع تحذير، <b>FAIL</b> يعني محظور الدمج — مع تعليق جاهز للنشر على الـ PR.',
    apiTitle: 'استخدام الـ API',
    apiIntro: 'أرسل الكود من أي برنامج أو وكيل AI إلى هذا الرابط، وستصلك النتيجة فوراً:',
    apiNote: 'النتيجة تكون: verdict بقيمة PASS أو WARN أو FAIL، و should_block بقيمة true عند FAIL، مع comment_markdown جاهز للنشر على الـ PR.',
    actionTitle: 'GitHub Action — انسخها إلى .github/workflows/security-gate.yml',
    copy: 'نسخ الرابط',
    copyExample: 'نسخ المثال',
    copied: 'تم النسخ ✓'
  },
  en: {
    subtitle: 'AI-generated code security gate — paste code and get an instant verdict: <b>PASS</b> (ready to ship), <b>WARN</b>, or <b>FAIL</b> (blocked).',
    policy: 'Default policy: any exposed secret or Critical → FAIL. Any High → WARN.',
    scan: 'Scan code now',
    resultHere: 'The result will appear here…',
    secrets: 'Secrets',
    apiWith: 'with',
    title: 'AI Code Security Gate',
    howTitle: 'How does it work?',
    how1: '<b>Send the code:</b> paste it here, send it via the API, or let it arrive automatically from a Pull Request.',
    how2: '<b>The gate scans it:</b> looking for exposed secrets, SQL injection, command injection, eval/exec and more — with Semgrep, Gitleaks, Bandit and built-in detectors.',
    how3: '<b>It issues a verdict:</b> <b>PASS</b> means ready to ship, <b>WARN</b> passes with a warning, <b>FAIL</b> means merging is blocked — with a comment ready to post on the PR.',
    apiTitle: 'Using the API',
    apiIntro: 'Send code from any program or AI agent to this URL and get the result instantly:',
    apiNote: 'The result contains: verdict (PASS, WARN or FAIL), should_block (true on FAIL), and comment_markdown ready to post on the PR.',
    actionTitle: 'GitHub Action — copy into .github/workflows/security-gate.yml',
    copy: 'Copy link',
    copyExample: 'Copy example',
    copied: 'Copied ✓'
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
function fillOrigin(){
  document.querySelectorAll('#apiBase, #curlScan, #curlHook').forEach(el => {
    el.textContent = el.textContent.split('__ORIGIN__').join(window.location.origin);
  });
}
function copyText(text, btn){
  const done = () => {
    const old = btn.textContent;
    btn.textContent = I18N[lang].copied;
    setTimeout(() => { btn.textContent = old; }, 2000);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  } else { fallbackCopy(text, done); }
}
function fallbackCopy(text, done){
  const ta = document.createElement('textarea');
  ta.value = text; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (e) {}
  document.body.removeChild(ta);
}
function copyExample(id, btn){ copyText(document.getElementById(id).textContent, btn); }
async function scan(){
  const code = document.getElementById('code').value;
  const r = await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({files:[{path:'app.py',content:code}]})});
  const d = await r.json();
  const emoji = d.verdict==='PASS'?'✅':d.verdict==='FAIL'?'🚫':'⚠️';
  document.getElementById('verdict').textContent = emoji+' '+d.verdict+' — Critical: '+d.counts.critical+' | High: '+d.counts.high+' | '+I18N[lang].secrets+': '+d.secrets;
  document.getElementById('out').textContent = JSON.stringify(d,null,2);
}
fillOrigin();
applyLang();
</script>
<p><a href="/health">health</a> ·
API: <code>POST /scan</code> <span id="apiWith">بـ</span> <code>{files: [{path, content}]}</code></p>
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
def scan_code(payload: ScanIn,
              x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """فحص فوري. بدون مفتاح: تجربة مجانية (كما في صفحة الهبوط).
    مع X-API-Key: يُخصم 5 سنت بعد أول 20 فحصاً مجانياً للمفتاح،
    وعند نفاد الرصيد يرجع 402 مع تعليمات الدفع بـ USDC على Base."""
    billing_info = None
    if x_api_key:
        row = billing.verify_key(x_api_key)
        if row is None:
            raise HTTPException(status_code=401, detail="invalid API key")
        try:
            billing_info = billing.charge(row["id"], endpoint="scan")
        except billing.InsufficientBalance as e:
            raise HTTPException(
                status_code=402,
                detail=billing.payment_instructions(e.balance_cents,
                                                    e.free_scans_left))
    findings = []
    for f in payload.files:
        findings.extend(detectors.scan_text(f.path, f.content))
    policy = load_policy()
    if payload.policy:
        policy.update({k: v for k, v in payload.policy.items() if k in policy})
    decision = decide(findings, policy)
    result = {"verdict": decision["verdict"], "counts": decision["counts"],
              "secrets": decision["secrets"], "reasons": decision["reasons"],
              "findings": findings, "files_scanned": len(payload.files)}
    if billing_info is not None:
        result["billing"] = billing_info
    return result

class GitHubWebhookIn(BaseModel):
    repository: str | None = None
    pull_number: int | None = None
    action: str | None = None
    files: list[FileIn] = []
    policy: dict | None = None

@app.post("/webhook/github")
def github_webhook(payload: GitHubWebhookIn):
    """GitHub PR webhook — نقطة اعتراض الـ PR: المتصل (GitHub Action أو خدمة
    وسيطة) يجلب ملفات الـ PR ويرسلها هنا، والبوابة ترد بالحكم وبتعليق
    Markdown جاهز للنشر على الـ PR، وبـ should_block التي تمنع الدمج عند FAIL.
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


# ---- Billing: الدفع لكل استدعاء (5 سنت/فحص، USDC على Base) ----

class KeyCreateIn(BaseModel):
    name: str

class TopupIn(BaseModel):
    api_key: str
    tx_hash: str

@app.post("/billing/key")
def create_api_key(payload: KeyCreateIn,
                   x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """ينشئ مفتاح API جديداً — للمالك فقط (X-Admin-Token = ADMIN_TOKEN).
    المفتاح الكامل يظهر مرة واحدة في الرد."""
    if not ADMIN_TOKEN:
        raise HTTPException(status_code=503,
                            detail="key creation is disabled: ADMIN_TOKEN is not configured")
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="invalid admin token")
    key, key_id = billing.create_key(payload.name)
    return {"api_key": key, "key_id": key_id, "name": payload.name,
            "price_cents": billing.PRICE_PER_SCAN_CENTS,
            "free_scans": billing.FREE_SCANS_PER_KEY,
            "warning": "Save this key now — it will not be shown again."}

@app.get("/billing/balance")
def get_balance(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    row = billing.verify_key(x_api_key or "")
    if row is None:
        raise HTTPException(status_code=401, detail="invalid API key")
    return billing.balance_info(row)

@app.post("/billing/topup")
def topup(payload: TopupIn):
    """اشحن رصيدك: أرسل USDC على Base إلى محفظة المالك، ثم أرسل هنا
    {api_key, tx_hash} — نتحقق من التحويل على السلسلة ونضيف الرصيد."""
    row = billing.verify_key(payload.api_key)
    if row is None:
        raise HTTPException(status_code=401, detail="invalid API key")
    result = billing.apply_topup(row["id"], payload.tx_hash)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return result


# ---- MCP over HTTP on the same service: الوكلاء يتصلون بـ /mcp ----
# نفس كائن MCP في mcp_server.py، ونفس قاعدة الفوترة — خدمة واحدة،
# فلا حاجة لخدمة ثانية على Render.
# ملاحظة: http_app() ينشئ مساراً على /mcp داخل التطبيق المركَّب، لذلك
# يُركَّب على الجذر "/" (فيصير /mcp)، لا على "/mcp" (كان سيصير /mcp/mcp).
# يُضاف في النهاية حتى تبقى مسارات FastAPI (/scan وغيرها) لها الأولوية.
app.mount("/", _mcp_app)
