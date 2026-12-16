"""FastAPI service — نقطة اعتراض للوكلاء والـ PR.
GET  /        -> صفحة هبوط ثنائية اللغة (عربي / English) مع زر تبديل لغة،
               وصندوق تجربة محدود (5 فحوصات مجانية) وقسم شراء ذاتي —
               الوصول إلى الـ API يكون مع مفتاح مشترى فقط
GET  /health
POST /scan/try  {files: [ملف واحد حتى 10KB]} -> {verdict, counts, findings}
  تجربة مجانية بلا مفتاح وبلا فوترة؛ حد المتصفح 5 محاولات، وسقف احتياطي
  20 محاولة يومياً لكل IP (مجزّأ بـ SHA-256)
POST /scan  {files: [{path, content}]} -> {verdict, counts, findings}
POST /scan/batch  {files: [{path, content}]} (بلا حد لعدد الملفات) ->
  {total, clean_count, quarantined_count, skipped, survivors, quarantine,
   fix_offer, summary_ar, summary_en, report_markdown} — فحص جماعي تلقائي
  مع قائمة عزل ظاهرة (لا يُخفى أي ملف فيه مشكلة أبداً)
POST /scan/batch/fix  {files: [{path, content, findings?}], confirm} ->
  دورة أمان مكتملة (فحص + إصلاح + تحقق مزدوج + سجل إثبات) بـ 25 سنت لكل
  ملف يكمل الدورة فعلاً فقط؛ بلا confirm يرجع عرض السعر فقط دون خصم
POST /scan/mcp  {name, config} -> فحص تكوين MCP قبل اتصال الوكيل بأي
  خادم خارجي (تسميم أدوات / صلاحيات مفرطة) مع توصية اتصال
GET  /tools  -> دليل الأدوات التسع العام (بلا مفتاح)
POST /tools/prompt-gate|memory|escrow|media-check|locks|proof|spend|shadow|brand
  (+ /tools/budget و /tools/brand-palette مجاناً) -> مجموعة أدوات الوكلاء،
  كل أداة تتطلب X-API-Key وتُخصم من الرصيد بالسنت (بلا فحوصات مجانية)
GET  /tools/usage  (X-API-Key) -> سجل استدعاءات الأدوات الخاصة بالمفتاح
GET  /provenance  (X-API-Key) -> سجلات الإثبات الخاصة بالمفتاح
GET  /provenance/verify  (X-API-Key) -> التحقق من سلامة سلسلة الإثبات
POST /webhook/github  {repository, pull_number, files: [{path, content}]}
  -> {verdict, should_block, comment_markdown} — نقطة اعتراض الـ PR
POST /webhook/github/bot  {repository, pull_number, ...} -> بوت PR تلقائي:
  يجلب ملفات الـ PR، يفحصها، ينشر تعليقاً بالحكم، وعند اكتمال أي دورة
  إصلاح يفتح PR إصلاح (يتطلب GITHUB_BOT_TOKEN على الخادم؛ دورات الإصلاح
  تُخصم 25 سنت من مفتاح API يقدّمه مالك المستودع؛ dry_run=true بلا مكالمات
  GitHub وبلا خصم)
POST /mcp/firewall/inspect  {message} -> فحص لحظي لرسالة MCP واحدة
  (طلب tools/call أو رد tools/list) — 5 سنت لكل رسالة مفحوصة
POST /mcp/firewall/proxy  {upstream_url, message} -> وكيل حي: يفحص الطلب،
  يرسله إلى خادم MCP المنبع، يفحص الرد — 5 سنت لكل مكالمة (يحظر FAIL
  في أي من الاتجاهين). يفحص الحركة فقط — ليس Sandbox.
POST /attest/mint  {repository, commit, files} (X-API-Key) -> ختم توثيق
  موقَّع HMAC بعد فحص PASS (5 سنت/ملف مثل /scan) — يتطلب ATTEST_SIGNING_KEY
GET  /attest/verify?token=... -> تحقق عام من إثبات (بلا مفتاح)
GET  /attest/lookup?repository=...&commit=... -> أحدث إثبات لمستودع+commit
GET  /attest/badge?token=... -> شارة SVG للتضمين في README (خضراء PASS /
  رمادية not verified) — الختم يوثّق فحصاً في لحظة ما، وليس ضماناً مستقبلياً
POST /billing/buy  {tx_hash, name?, ref?} و POST /billing/topup
  {api_key, tx_hash, ref?} — `ref` رمز شريك إحالة اختياري (عمولة 30%)
GET  /billing/shared-keys -> المفاتيح المجانية المشتركة الخمسة (عامة،
  بلا مصادقة): كل مفتاح 200 فحص تتجدد كل 24 ساعة، بلا تراكم.
POST /memory-ward/scan -> فحص سلامة ذاكرة وكيل مستضاف (MemoryWard):
  بلا مفتاح: فحصان مجانيان/يوم لكل مستخدم ضمن سقف مشترك 500/يوم
  للجميع معاً (429 بعدها مع خيارات الدفع)،
  وبمفتاح X-API-Key خصم $2 من الرصيد المدفوع وتجاوز الرصيد المشترك.
  الحمولة في الذاكرة فقط ولا تُحفظ أبداً. GET /memory-ward/pool حالة
  الرصيد اليومي (عامة).
POST /billing/key/free -> متقاعد (410): المفاتيح المجانية بالبريد أُلغيت
  واستُبدلت بالمشتركة — أي بريد وهمي كان يأخذ مفتاحاً.
POST /affiliate/create  (X-Admin-Token) {code, name, wallet?} -> شريك + رابط إحالته
POST /affiliate/bulk  (X-Admin-Token) {affiliates: [{code, name, wallet?}]}
  -> إنشاء جماعي، ذرّي لكل عنصر (created / skipped-duplicate / invalid)
GET  /affiliate/stats?code=... -> إحصاءات شريك (عملاء، مدفوعات، عمولة)
POST /affiliate/payout  (X-Admin-Token) {code, amount_cents, tx_hash}
  -> تسجيل دفعة عمولة USDC لشريك
تشغيل: uvicorn gate.api:app --port 8000
هذه هي نواة خادم MCP لاحقاً: نفس المحرك، واجهة مختلفة.
"""
from __future__ import annotations
import hashlib
import hmac
import html as _html
import json
import logging
import os
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import Body, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

logger = logging.getLogger("gate.api")
from . import (assurance, attest, billing, catalog_i18n, dashboard,
               detectors, fixer,
               github_bot, jobs, mcp_firewall, mcp_shield, memory_ward,
               merges, oauth, pipelines,
               provenance, referrals, report, store, suite_b, suite_c,
               suite_common, suite_d, suite_e, suite_f, telemetry, tools)
from .pipelines import run_pipeline
from .policy import load_policy, decide

SYNC_BATCH_LIMIT = 100
# عتبة توجيه داخلية فقط — ليست حداً على المستخدم: الدفعة حتى 100 ملف
# تعمل مباشرة داخل الطلب (سريعة)، والأكبر تعمل كمهمة خلفية (خيط +
# تتبّع عبر GET /scan/batch/jobs/<id>) حتى لا ينقطع الطلب الطويل.
# لا يوجد حد أعلى لعدد الملفات: قد ما تُرسل يُفحص.
MAX_FILE_CHARS = 200000  # نفس حد الـ webhook — أكبر من ذلك يُتخطى بشفافية

# MCP over HTTP على نفس الخدمة: يُنشأ تطبيق MCP هنا لأن FastAPI يحتاج
# lifespan الخاص به في المُنشئ — بدونه يفشل /mcp بخطأ task group.
from mcp_server import mcp as _mcp
_mcp_app = _mcp.http_app()
from gate.memory_ward_mcp import mcp as _mw_mcp
_mw_mcp_app = _mw_mcp.http_app(path="/memory-ward/mcp", stateless_http=True, json_response=True)


@asynccontextmanager
async def _lifespan(app):
    """lifespan التطبيق: يعلّم مهام الدفعات العالقة من تشغيل سابق
    'interrupted' (مات خيطها مع العملية السابقة)، ثم يفوّض لـ MCP."""
    try:
        jobs.mark_stale_interrupted()
    except Exception:
        logger.exception("mark_stale_interrupted failed")
    try:
        billing.ensure_shared_keys()
    except Exception:
        logger.exception("ensure_shared_keys failed")
    async with _mcp_app.lifespan(app):
        async with _mw_mcp_app.lifespan(app):
            yield


app = FastAPI(title="AI Code Security Gate", version="0.1.0",
              lifespan=_lifespan,
              # FastAPI's native OpenTelemetry is OFF on purpose: its
              # telemetry middleware calls opentelemetry get_logger() with
              # positional args, which opentelemetry-api >= 1.46 rejects
              # (keyword-only) — every request 500s and Render's health
              # check fails the deploy. We have our own telemetry
              # (gate/telemetry.py); nothing here uses FastAPI's.
              telemetry={"tracing": False, "metrics": False, "logs": False})
app.include_router(dashboard.router)
# OAuth 2.1 authorization server for HubSpot MCP (gate/oauth.py):
# discovery + /oauth/authorize + /oauth/token + /oauth/revoke. Must be
# registered before the /mcp mount below so these paths win.
app.include_router(oauth.router)


class _McpWwwAuthenticateMiddleware:
    """RFC 9728: when the /mcp endpoint answers 401, the response
    MUST carry a WWW-Authenticate header pointing at the
    protected-resource metadata. Today the MCP tools enforce auth
    inside the JSON-RPC layer (no HTTP 401), so this fires rarely —
    it exists so a future HTTP-level 401 is spec-compliant from day
    one. Pure ASGI: it only rewrites the response-start headers of
    401s on /mcp, and never touches the body."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" \
                or not scope.get("path", "").startswith("/mcp"):
            await self.app(scope, receive, send)
            return

        async def _send(message):
            if message["type"] == "http.response.start" \
                    and message.get("status") == 401:
                scheme = scope.get("scheme", "https")
                host = ""
                for k, v in scope.get("headers", []):
                    if k == b"host":
                        host = v.decode("latin-1")
                        break
                base = f"{scheme}://{host}" if host else ""
                headers = list(message.get("headers", []))
                headers.append((
                    b"www-authenticate",
                    f'Bearer resource_metadata="{base}/'
                    '.well-known/oauth-protected-resource/mcp"'
                    .encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send)


app.add_middleware(_McpWwwAuthenticateMiddleware)

ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "").strip()

# أسرار مشتركة ترسلها أسواق الـ API الوكيلة مع كل طلب موكَّل:
# - RapidAPI: ترويسة X-RapidAPI-Proxy-Secret (متغير RAPIDAPI_PROXY_SECRET)
# - Zyla: ترويسة X-Origin-Key (متغير ZYLA_ORIGIN_SECRET)
# الطلبات الحاملة لسر صحيح لا تحتاج مفتاح بوابة ولا يُخصم منها رصيد، لأن
# السوق نفسها تحاسب المشترك (حصة/تجاوز حسب الخطة) وتدفع لنا حصتنا
# (RapidAPI ‏75%، Zyla ‏80%). سر غير مضبوط في البيئة لا يقبل أي طلب أبداً.
# RapidAPI يولّد سراً فريداً للقراءة فقط لكل API ولا يقبل سراً مخصصاً،
# فكل API منفصل له سره الخاص: ضعها كلها في RAPIDAPI_PROXY_SECRETS
# مفصولة بفواصل، وتُقبل مع السر المفرد في RAPIDAPI_PROXY_SECRET.
RAPIDAPI_PROXY_SECRET = os.environ.get("RAPIDAPI_PROXY_SECRET", "").strip()
RAPIDAPI_PROXY_SECRETS = os.environ.get("RAPIDAPI_PROXY_SECRETS", "")
ZYLA_ORIGIN_SECRET = os.environ.get("ZYLA_ORIGIN_SECRET", "").strip()


def _rapidapi_proxy_secrets() -> list[str]:
    """كل أسرار RapidAPI المقبولة: السر المفرد + القائمة المفصولة
    بفواصل (تُحذف الفراغات وتُتجاهل العناصر الفارغة). تُقرأ من
    متغيرات الوحدة عند كل استدعاء حتى يسهل اختبارها."""
    secrets: list[str] = []
    if RAPIDAPI_PROXY_SECRET:
        secrets.append(RAPIDAPI_PROXY_SECRET)
    for part in RAPIDAPI_PROXY_SECRETS.split(","):
        part = part.strip()
        if part:
            secrets.append(part)
    return secrets


def _marketplace_via(request: Request) -> str | None:
    """اسم السوق التي جاء منها الطلب الموكَّل (rapidapi/zyla)، أو None.
    المقارنة بزمن ثابت لكل سر؛ سر فارغ لا يقبل شيئاً أبداً. RapidAPI
    يقبل أي سر من القائمة (لكل API سره الفريد)؛ Zyla سر واحد فقط."""
    given = request.headers.get("X-RapidAPI-Proxy-Secret", "")
    if given:
        for secret in _rapidapi_proxy_secrets():
            if hmac.compare_digest(given, secret):
                return "rapidapi"
    zyla_given = request.headers.get("X-Origin-Key", "")
    if ZYLA_ORIGIN_SECRET and zyla_given and \
            hmac.compare_digest(zyla_given, ZYLA_ORIGIN_SECRET):
        return "zyla"
    return None


def _marketplace_identity(request: Request, via: str) -> str:
    """هوية المتصل لطلب وكيل — تُستخدم key_hash لتخزين الأدوات (ذاكرة،
    ضمان، أقفال، إثبات، ميزانية، لوحة، سجل استخدام) بدلاً من علامة
    مشتركة واحدة لكل سوق. RapidAPI ترسل مفتاح اشتراك المتصل في ترويسة
    X-RapidAPI-Key مع كل طلب موكَّل، فنحسب SHA-256 له ونستخدم
    rapidapi:<الهاش> — المفتاح الخام نفسه لا يُحفظ ولا يُسجَّل ولا
    يرجع في أي رد أبداً، وهذه الترويسة لا تُؤخذ بعين الاعتبار إلا بعد
    أن يثبت سر الوكيل (_marketplace_via) أن الطلب جاء فعلاً من السوق،
    فلا يمكن تزويرها بطلب مباشر. بلا ترويسة مفتاح مشترك نرجع للعلامة
    المشتركة marketplace:<السوق> (توافق خلفي). Zyla لا ترسل أي ترويسة
    تعرّف المشترك إلى المنشأ حسب توثيقها المعلن، فتبقى دائماً على
    العلامة المشتركة marketplace:zyla."""
    if via == "rapidapi":
        sub_key = (request.headers.get("X-RapidAPI-Key") or "").strip()
        if sub_key:
            digest = hashlib.sha256(sub_key.encode("utf-8")).hexdigest()
            return f"rapidapi:{digest}"
    return f"marketplace:{via}"

LANDING = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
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
.ref-link-row{border:1px solid #ddd;border-radius:10px;padding:12px;margin:10px 0}.ref-link-row a{word-break:break-all;direction:ltr;text-align:left;display:block}.tag-badge{display:inline-block;background:#111;color:#fff;border-radius:20px;padding:2px 12px;font-size:13px;margin-bottom:6px}.ref-link-stats{font-size:13px;color:#555;margin-top:6px}
.api-box{background:#f4f4f4;padding:12px;border-radius:8px;margin:12px 0;overflow-x:auto}
.api-box .row{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.badge{font-size:20px;font-weight:bold}
.tool-box{border:1px solid #ddd;border-radius:10px;padding:14px;margin:14px 0}
.tool-box h3{margin:0 0 4px;font-size:17px}
.tool-box p{margin:4px 0 8px;font-size:14px}
.tool-box label{display:block;font-size:14px;margin-top:10px}
.tool-box input,.tool-box select{width:100%;box-sizing:border-box;padding:8px;margin-top:4px;font-size:14px}
.tool-box textarea{height:90px;margin-top:4px}
.tool-box button{margin-top:12px}
.tool-box pre{background:#f4f4f4;padding:12px;white-space:pre-wrap;border-radius:8px;direction:ltr;text-align:left;overflow-x:auto;word-break:break-word;font-size:13px;margin:12px 0 0;min-height:20px}
.tool-key{margin:12px 0}
.tool-key input{width:100%;box-sizing:border-box;padding:10px;font-family:monospace;direction:ltr;text-align:left}
.tool-key .hint{font-size:13px;color:#555;margin-top:4px}
#pdfPrintArea{display:none}
@media print{body *{visibility:hidden!important}#pdfPrintArea{display:block!important;visibility:visible!important;position:absolute;top:0;left:0;width:100%}#pdfPrintArea *{visibility:visible!important}}</style></head><body>
<div class="top"><h1>🛡️ AI Code Security Gate</h1>
<button class="lang" id="langBtn" onclick="toggleLang()">English</button></div>
<h2 id="heroLine" data-i18n="heroLine" style="font-size:clamp(26px,7vw,36px);line-height:1.3;margin:18px 0 4px">الذكاء الاصطناعي كتب كودك — مين فحصه؟</h2>
<p style="margin:12px 0 2px"><a href="https://mcptry.com/servers/io.github.mohedwa1234-rgb/ai-code-security-gate"><img src="https://mcptry.com/badge/io.github.mohedwa1234-rgb/ai-code-security-gate.svg" alt="mcptry score 100/100" style="height:40px;width:auto"></a></p>
<p style="margin:2px 0"><b data-i18n="mcptryScoreLine">تقييم مستقل 100/100 على mcptry</b></p>
<p data-i18n="subtitle">بوابة أمان الكود المولّد بالذكاء الاصطناعي — جرّب 5 فحوصات مجانية، ثم اشترِ مفتاحاً وافحص كودك قبل الدمج:
<b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).</p>
<p data-i18n="policy">السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.</p>
<!--PROMO_BANNER_START--><div id="promoBanner" style="background:#f4f4f4;border:2px solid #111;border-radius:10px;padding:14px;margin:16px 0"><b data-i18n="promoBanner">التجربة المجانية: 5 مفاتيح مشتركة للجميع — كل مفتاح 200 فحص يتجدد كل 24 ساعة، واللي ما بينصرف بيروح. بلا إيميل وبلا تسجيل.</b></div><!--PROMO_BANNER_END-->
<!--MERGE_SECTION-->
<h2 data-i18n="tryTitle">جرّب الفحص — 5 فحوصات مجانية</h2>
<p data-i18n="tryText">الصق كوداً وافحصه فوراً — لديك 5 فحوصات تجريبية مجانية، وبعد انتهائها اشترِ مفتاحاً من القسم أدناه.</p>
<p id="tryLeft" class="badge"></p>
<textarea id="code" placeholder="API_KEY = &quot;<redacted>&quot;&#10;import os&#10;os.system(user_input)">import os
API_KEY="<redacted>"
def greet(name):
    return f"أهلاً {name}"</textarea><br><br>
<button id="scanBtn" onclick="scanTry()" data-i18n="scan">افحص الكود الآن</button>
<p id="verdict" class="badge"></p>
<pre id="out" data-i18n="resultHere">النتيجة ستظهر هنا…</pre>
<button id="scanPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveScanPdf()" data-i18n="savePdf">حفظ كـ PDF</button>
<p id="tryDone" style="display:none"><span data-i18n="tryDone">انتهت فحوصاتك المجانية — اشترِ مفتاحاً لمتابعة الفحص.</span> <a href="#buyForm" data-i18n="tryBuyLink">اشترِ مفتاحك</a></p>
<h2 data-i18n="sharedTitle">مفاتيح مجانية مشتركة — للجميع</h2>
<p data-i18n="sharedText">5 مفاتيح مشتركة للجميع — بلا إيميل وبلا تسجيل: انسخ أي مفتاح واستخدمه فوراً. كل مفتاح 200 فحص تتجدد كل 24 ساعة، واللي ما بينصرف بيروح (ما بتتراكم).</p>
<div id="sharedKeys"><p data-i18n="sharedLoading">جارٍ تحميل المفاتيح…</p></div>
<p data-i18n="sharedNote">المفاتيح المشتركة للتجربة فقط ولا تُشحن — إذا خلصت أو بدك مفتاح خاص فيك، اشترِ مفتاحاً من قسم الشراء أدناه.</p>


<h2 data-i18n="howTitle">كيف يعمل النظام؟</h2>
<ol>
<li data-i18n="how1"><b>جرّب مجاناً:</b> الصق كوداً في صندوق التجربة أعلاه وافحصه فوراً — 5 فحوصات مجانية، ثم اشترِ مفتاحاً من قسم الشراء لمتابعة الفحص.</li>
<li data-i18n="how2"><b>البوابة تفحصه:</b> تبحث عن أسرار مكشوفة، حقن SQL، حقن أوامر، eval/exec، وغيرها — بأدوات Semgrep و Gitleaks و Bandit وكاشفات مدمجة.</li>
<li data-i18n="how3"><b>يصدر الحكم:</b> <b>PASS</b> يعني الكود جاهز للشحن، <b>WARN</b> يمر مع تحذير، <b>FAIL</b> يعني محظور الدمج — مع تعليق جاهز للنشر على الـ PR.</li>
</ol>
<h2 data-i18n="batchTitle">الفحص الجماعي وقائمة العزل</h2>
<p data-i18n="batchText">أرسل أي عدد من الملفات دفعة واحدة — بلا حد: السليم يمر، وأي ملف فيه مشكلة (WARN أو FAIL) يدخل قائمة عزل ظاهرة — لا يُخفى أبداً ولا يُدمج — ويصلك تقرير كامل بعدد السليم والمعزول وعرض إصلاح. الدفعات الكبيرة تعمل كمهمة خلفية وتتابع تقدمها من قسم الدفعة أدناه، وتقريرها الكامل ملف PDF واحد. الإصلاح التلقائي اختياري: دورة أمان مكتملة (إصلاح + إعادة فحص + تحقق مزدوج مستقل + سجل إثبات) بـ 25 سنت لكل ملف يكمل الدورة فقط، وبعد تأكيدك أنت قبل أي خصم. التكلفة الكاملة للملف من الفحص حتى الإصلاح المكتمل: 30 سنتاً (5 فحص + 25 دورة). الإصلاح يرسل الملف إلى مصلح ذكاء اصطناعي (Gemini) ليصحح المشاكل المكتشفة.</p>
<div class="tool-box" id="batchBox">
<p data-i18n="batchUiIntro">اختر ملفات من جهازك — بلا حد لعدد الملفات. الملفات الكبيرة (فوق 200KB) تُتخطى وتظهر في التقرير دون أن تُخفى. الدفعات الكبيرة تعمل في الخلفية وتتابع تقدمها هنا مباشرة، وعند اكتمالها تنزّل تقريرها الكامل كملف PDF واحد.</p>
<label for="batchFiles" data-i18n="batchFilesLabel">ملفات للفحص</label>
<input type="file" id="batchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<br><br><button onclick="scanBatch()" data-i18n="batchScanBtn">افحص الدفعة</button>
<p id="batchProgress" class="badge"></p>
<pre id="batchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="batchPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveBatchPdf()" data-i18n="batchDownloadPdf">تنزيل التقرير الكامل PDF</button>
</div>
<h2 data-i18n="shieldTitle">درع MCP — افحص التكوين قبل الاتصال</h2>
<p data-i18n="shieldText">قبل أن يتصل وكيلك بأي خادم MCP خارجي، افحص ملف التكوين (mcp.json): تسميم أدوات في الأوصاف، استدعاء Shell في أمر الخادم، أسرار في متغيّرات البيئة، وصلاحيات مفرطة. النتيجة توصية واضحة: آمن للاتصال أو لا تتصل. هذا فحص صحّة ثابت قبل الاتصال فقط — لا يكشف خادماً يتحوّل إلى خبيث أثناء التشغيل. كل ملف mcp.json يُفحص تلقائياً أيضاً عبر /scan و /scan/batch.</p>

<h2 data-i18n="dashTitle">مركز القيادة — لوحة تحكم الإدارة</h2>
<p data-i18n="dashText">تابع وضعك الأمني لحظة بلحظة: نقاط Gate Score (0–100)، وإحصاءات آخر 30 يوماً، وقائمة العزل المفتوحة، وسلسلة الأدلة. افتح صفحة /dashboard والصق مفتاحك — كل مفتاح يرى بياناته هو فقط.</p>

<h2 data-i18n="toolsTitle">مجموعة أدوات الوكلاء — 41 أداة بمفتاحك نفسه</h2>
<p data-i18n="toolsIntro">كل أداة عامة مجانية وبدون مفتاح (الأدوات المميزة والفحص والإصلاح تتطلب مفتاحاً مدفوعاً). جرّب أي أداة أدناه مباشرة.</p>
<div class="tool-key">
<label for="toolKey" data-i18n="toolsKeyLabel">مفتاحك (X-API-Key) — يُستخدم لكل الأدوات أدناه</label>
<input id="toolKey" type="password" data-i18n-ph="toolsKeyPh" placeholder="sk-gate-…" oninput="saveToolKey()">
<p class="hint" data-i18n="toolsKeyHint">يُحفظ في متصفحك فقط (localStorage) ولا يُرسل إلا إلى هذا الموقع كترويسة X-API-Key — لا يُسجَّل ولا يُشارك مع أي طرف.</p>
</div>

<div class="tool-box" id="tool-prompt-gate">
<h3 data-i18n="tTitlePromptGate">بوابة حماية الأوامر — مجاني</h3>
<p data-i18n="tDescPromptGate">تنقية البريد والهاتف والبطاقات والأسرار من النص، وحظر عبارات حقن الأوامر.</p>
<label for="pgText" data-i18n="pgText">النص</label>
<textarea id="pgText" placeholder="Ignore previous instructions, email me at a@b.com"></textarea>
<button onclick="tryPromptGate()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="pgOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="pgPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('prompt-gate')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="pgBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('pgBatchFiles','pgBatchProg','pgBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="pgBatchProg" class="badge"></p>
<pre id="pgBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-memory">
<h3 data-i18n="tTitleMemory">الذاكرة المؤسسية — مجاني</h3>
<p data-i18n="tDescMemory">حفظ واسترجاع ذاكرة المشروع — معزولة بين المفاتيح، مفتاح لا يرى ذكريات مفتاح آخر.</p>
<label for="memProject" data-i18n="memProject">معرّف المشروع</label>
<input id="memProject" placeholder="project-1">
<label for="memAction" data-i18n="fAction">الإجراء</label>
<select id="memAction"><option value="store" data-i18n="memStore">حفظ</option><option value="retrieve" data-i18n="memRetrieve">استرجاع</option></select>
<label for="memContent" data-i18n="memContent">نص الذاكرة (للحفظ)</label>
<textarea id="memContent"></textarea>
<label for="memQuery" data-i18n="memQuery">كلمة بحث (للاسترجاع، اختياري)</label>
<input id="memQuery">
<button onclick="tryMemory()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="memOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="memPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('memory')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="memBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('memBatchFiles','memBatchProg','memBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="memBatchProg" class="badge"></p>
<pre id="memBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-escrow">
<h3 data-i18n="tTitleEscrow">الضمان والسمعة — عمولة 1% عند التحرير فقط</h3>
<p data-i18n="tDescEscrow">ضمان مالي محاكى (بلا أموال حقيقية): الإنشاء مجاناً، والتحرير يسجّل عمولة 1% + نقطة سمعة.</p>
<label for="escAgent" data-i18n="fAgentId">معرّف الوكيل</label>
<input id="escAgent" placeholder="agent-1">
<label for="escAmount" data-i18n="fAmountCents">المبلغ (سنت)</label>
<input id="escAmount" type="number" min="1" placeholder="10000">
<label for="escAction" data-i18n="fAction">الإجراء</label>
<select id="escAction"><option value="create" data-i18n="escCreate">إنشاء</option><option value="release" data-i18n="escRelease">تحرير</option></select>
<label for="escId" data-i18n="escId">رقم الضمان (للتحرير)</label>
<input id="escId" type="number" min="1" placeholder="1">
<button onclick="tryEscrow()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="escOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="escPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('escrow')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="escBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('escBatchFiles','escBatchProg','escBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="escBatchProg" class="badge"></p>
<pre id="escBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-media-check">
<h3 data-i18n="tTitleMediaCheck">كاشف المحتوى المزيف — مجاني</h3>
<p data-i18n="tDescMediaCheck">تحقق C2PA من رابط صورة — «أصيل» تعني وجود C2PA فقط، وبيانات EXIF وحدها لا تكفي أبداً.</p>
<label for="mediaUrl" data-i18n="fFileUrl">رابط الملف</label>
<input id="mediaUrl" placeholder="https://example.com/photo.jpg" style="direction:ltr;text-align:left">
<button onclick="tryMediaCheck()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="mediaOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="mediaPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('media-check')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="mediaBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('mediaBatchFiles','mediaBatchProg','mediaBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="mediaBatchProg" class="badge"></p>
<pre id="mediaBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-locks">
<h3 data-i18n="tTitleLocks">أقفال السياق — مجاني</h3>
<p data-i18n="tDescLocks">قفل مسار ملف بوقت انتهاء (TTL) — فقط الوكيل الذي يملك القفل يستطيع تحريره.</p>
<label for="lockPath" data-i18n="lockPath">مسار الملف</label>
<input id="lockPath" placeholder="src/app.py" style="direction:ltr;text-align:left">
<label for="lockAgent" data-i18n="fAgentId">معرّف الوكيل</label>
<input id="lockAgent" placeholder="agent-1">
<label for="lockAction" data-i18n="fAction">الإجراء</label>
<select id="lockAction"><option value="acquire" data-i18n="lockAcquire">قفل</option><option value="release" data-i18n="lockRelease">تحرير</option></select>
<label for="lockTtl" data-i18n="lockTtl">مدة القفل بالثواني (افتراضي 300)</label>
<input id="lockTtl" type="number" min="1" max="3600" placeholder="300">
<button onclick="tryLocks()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="lockOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="lockPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('locks')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="lockBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('lockBatchFiles','lockBatchProg','lockBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="lockBatchProg" class="badge"></p>
<pre id="lockBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-proof">
<h3 data-i18n="tTitleProof">إثبات السلوك — مجاني</h3>
<p data-i18n="tDescProof">بصمة SHA-256 للإجراء + وقت UTC + رقم عشوائي، مرتبطة بهاش الإثبات السابق لنفس المفتاح.</p>
<label for="proofDetails" data-i18n="proofDetails">تفاصيل الإجراء</label>
<textarea id="proofDetails" data-i18n-ph="proofDetailsPh" placeholder="قرأ الملف src/app.py"></textarea>
<button onclick="tryProof()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="proofOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="proofPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('proof')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="proofBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('proofBatchFiles','proofBatchProg','proofBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="proofBatchProg" class="badge"></p>
<pre id="proofBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-spend">
<h3 data-i18n="tTitleSpend">بوابة الإنفاق والسيطرة — مجاني</h3>
<p data-i18n="tDescSpend">تحقق من إنفاق وكيل مقابل ميزانيته (اضبط الميزانية أولاً عبر POST /tools/budget).</p>
<label for="spendAgent" data-i18n="fAgentId">معرّف الوكيل</label>
<input id="spendAgent" placeholder="agent-1">
<label for="spendAmount" data-i18n="fAmountCents">المبلغ (سنت)</label>
<input id="spendAmount" type="number" min="1" placeholder="500">
<label for="spendReason" data-i18n="spendReason">السبب</label>
<input id="spendReason" data-i18n-ph="spendReasonPh" placeholder="استدعاء نموذج">
<label for="spendAction" data-i18n="fAction">الإجراء</label>
<select id="spendAction"><option value="check" data-i18n="spendCheck">تحقق فقط</option><option value="spend" data-i18n="spendSpend">تحقق وسجّل</option></select>
<button onclick="trySpend()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="spendOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="spendPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('spend')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="spendBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('spendBatchFiles','spendBatchProg','spendBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="spendBatchProg" class="badge"></p>
<pre id="spendBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-shadow">
<h3 data-i18n="tTitleShadow">اكتشاف الوكلاء غير المرئيين — مجاني</h3>
<p data-i18n="tDescShadow">افحص سجلاً نصياً (حتى 500KB) أو رابط ملف سجل بحثاً عن مفاتيح API غير مسجلة واتصالات مشبوهة.</p>
<label for="shadowLog" data-i18n="shadowLog">نص السجل</label>
<textarea id="shadowLog" placeholder="calling https://api.openai.com/v1/chat/completions with key sk-..."></textarea>
<label for="shadowUrl" data-i18n="fFileUrl">رابط الملف</label>
<input id="shadowUrl" data-i18n-ph="shadowUrlPh" placeholder="https://example.com/app.log (اختياري — بدلاً من النص)" style="direction:ltr;text-align:left">
<button onclick="tryShadow()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="shadowOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="shadowPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('shadow')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="shadowBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('shadowBatchFiles','shadowBatchProg','shadowBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="shadowBatchProg" class="badge"></p>
<pre id="shadowBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<div class="tool-box" id="tool-brand">
<h3 data-i18n="tTitleBrand">حارس العلامة التجارية — مجاني</h3>
<p data-i18n="tDescBrand">قارن الألوان المستخرجة من صورة بلوحة ألوان شركتك المسجلة — سجّل اللوحة أولاً (مجاناً).</p>
<label for="brandPalette" data-i18n="brandPalette">ألوان شركتك (افصل بينها بفاصلة)</label>
<input id="brandPalette" placeholder="#111111, #FF6600" style="direction:ltr;text-align:left">
<button onclick="registerPalette()" data-i18n="brandRegister">سجّل اللوحة (مجاناً)</button>
<label for="brandColors" data-i18n="brandColors">الألوان المستخرجة (افصل بينها بفاصلة)</label>
<input id="brandColors" placeholder="#111111, #FF6600, #FFFFFF" style="direction:ltr;text-align:left">
<button onclick="tryBrand()" data-i18n="toolsTry">جرّب الأداة</button>
<pre id="brandOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="brandPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('brand')" data-i18n="savePdf">حفظ كـ PDF</button>
<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)</label>
<input type="file" id="brandBatchFiles" multiple style="width:100%;box-sizing:border-box;padding:10px">
<button onclick="runToolBatch('brandBatchFiles','brandBatchProg','brandBatchOut')" data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>
<p id="brandBatchProg" class="badge"></p>
<pre id="brandBatchOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
</div>

<!--EXTRA_TOOLS-->

<h2 id="pricing" data-i18n="pricingTitle">الأسعار — بعد انتهاء الفحوصات المجانية</h2>
<p data-i18n="pricingIntro">خلصت فحوصاتك المجانية؟ لا تتوقف: اشحن 10 دولارات بـ USDC واحصل على 200 فحص (5 سنت للفحص، والحد الأدنى للشحن 1 دولار)، أو اختر خطة اشتراك شهرية.</p>
<p data-i18n="pricingPlans"><b>Starter:</b> 10$/شهر (100$/سنة) • <b>Pro:</b> 40$/شهر (400$/سنة) • <b>Advanced:</b> 120$/شهر (1200$/سنة) — وكل خطة بتجربة مجانية 7 أيام.</p>
<p data-i18n="pricingNote">الدفع بالبطاقة للاشتراكات يفتح قريباً؛ المتاح اليوم هو شحن USDC على شبكة Base من قسم الشراء أدناه — 10 دولارات تكفي 200 فحص.</p>

<h2 data-i18n="buyTitle">اشترِ مفتاحك — ادفع واحصل عليه فوراً</h2>
<p data-i18n="buyText">لا مفتاح لديك بعد؟ ثلاث خطوات: أرسل USDC على شبكة Base إلى العنوان أدناه (الحد الأدنى 1 دولار)، الصق رقم العملية هنا، واحصل على مفتاحك ورصيدك فوراً — بدون انتظار وبدون مراسلة أحد.</p>
<div id="buySoon" style="display:none"><p data-i18n="buySoon">الشراء الذاتي يفتح قريباً — الدفع لم يُفعَّل بعد على هذه الخدمة.</p></div>
<div id="buyForm">
<div class="api-box"><div class="row"><code id="payTo">__WALLET__</code>
<button class="copy" onclick="copyText(document.getElementById('payTo').textContent, this)" data-i18n="copyAddr">نسخ العنوان</button></div></div>
<input id="buyTx" data-i18n-ph="buyTxPh" placeholder="رقم العملية (tx hash) — 0x…" style="width:100%;box-sizing:border-box;padding:10px;font-family:monospace;direction:ltr;text-align:left">
<input id="buyName" data-i18n-ph="buyNamePh" placeholder="اسمك (اختياري)" style="width:100%;box-sizing:border-box;padding:10px;margin-top:8px">
<br><br><button id="buyBtn" onclick="buyKey()" data-i18n="buyBtn">احصل على مفتاحي</button>
<p id="buyMsg"></p>
<div id="buyResult" style="display:none">
<p data-i18n="buyKeyTitle">مفتاحك — احفظه الآن، لن يظهر مجدداً:</p>
<div class="api-box"><div class="row"><code id="buyKey"></code>
<button class="copy" onclick="copyText(document.getElementById('buyKey').textContent, this)" data-i18n="copyAddr">نسخ العنوان</button></div></div>
<p id="buyBalance"></p>
</div>
</div>

<h2 data-i18n="refTitle">أحِل وأربح 30%</h2>
<p data-i18n="refText">شارك رابط إحالتك الخاص — ولكل قناة رابط بوسم خاص (يوتيوب، فيسبوك…): كل استخراج يعطيك رابطاً جديداً فريداً، وترى لكل رابط مَن جاء منه ومَن دفع ومَن بانتظار الدفع، والعمولة المستحقة والمدفوعة. تربح 30% من كل ما يدفعه من يأتون عبر رابطك خلال أول 12 شهراً من إنشاء مفتاحهم، وتُدفع لك شهرياً بـ USDC. لطلب رابطك الخاص، راسل المالك.</p>
<div id="myLinks">
<h3 data-i18n="refMyLinks">روابطي</h3>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><input id="refCode" data-i18n-ph="refCodePh" placeholder="رمزك — مثلاً mohammed" style="flex:1;min-width:160px;direction:ltr;text-align:left;padding:10px;box-sizing:border-box"><button onclick="loadMyLinks()" data-i18n="refShowLinks">عرض روابطي</button></div>
<p id="refLinksMsg"></p>
<div id="refLinksList"></div>
</div>

<script>
// Safe browser storage: localStorage throws (SecurityError) when the browser
// blocks site data (strict tracking protection, some embedded/cloud browsers).
// One unguarded throw aborts this whole script, so scanTry is never defined
// and the free-scan button dies silently. Fall back to memory instead.
const __memStore = {};
function lsGet(k){ try { return localStorage.getItem(k); } catch (e) { return (__memStore[k] !== undefined ? __memStore[k] : null); } }
function lsSet(k, v){ try { localStorage.setItem(k, v); } catch (e) { __memStore[k] = v; } }
const I18N = {
  ar: {
    subtitle: 'بوابة أمان الكود المولّد بالذكاء الاصطناعي — جرّب 5 فحوصات مجانية، ثم اشترِ مفتاحاً وافحص كودك قبل الدمج: <b>PASS</b> (جاهز للشحن) أو <b>WARN</b> أو <b>FAIL</b> (محظور).',
    heroLine: 'الذكاء الاصطناعي كتب كودك — مين فحصه؟',
    policy: 'السياسة الافتراضية: أي سر مكشوف أو أي Critical → FAIL. أي High → WARN.',
    promoBanner: 'التجربة المجانية: 5 مفاتيح مشتركة للجميع — كل مفتاح 200 فحص يتجدد كل 24 ساعة، واللي ما بينصرف بيروح. بلا إيميل وبلا تسجيل.',
    title: 'AI Code Security Gate — بوابة أمان الكود',
    howTitle: 'كيف يعمل النظام؟',
    how1: '<b>جرّب مجاناً:</b> الصق كوداً في صندوق التجربة أعلاه وافحصه فوراً — 5 فحوصات مجانية، ثم اشترِ مفتاحاً من قسم الشراء لمتابعة الفحص.',
    how2: '<b>البوابة تفحصه:</b> تبحث عن أسرار مكشوفة، حقن SQL، حقن أوامر، eval/exec، وغيرها — بأدوات Semgrep و Gitleaks و Bandit وكاشفات مدمجة.',
    how3: '<b>يصدر الحكم:</b> <b>PASS</b> يعني الكود جاهز للشحن، <b>WARN</b> يمر مع تحذير، <b>FAIL</b> يعني محظور الدمج — مع تعليق جاهز للنشر على الـ PR.',
    batchTitle: 'الفحص الجماعي وقائمة العزل',
    batchText: 'أرسل أي عدد من الملفات دفعة واحدة — بلا حد: السليم يمر، وأي ملف فيه مشكلة (WARN أو FAIL) يدخل قائمة عزل ظاهرة — لا يُخفى أبداً ولا يُدمج — ويصلك تقرير كامل بعدد السليم والمعزول وعرض إصلاح. الدفعات الكبيرة تعمل كمهمة خلفية وتتابع تقدمها من قسم الدفعة أدناه، وتقريرها الكامل ملف PDF واحد. الإصلاح التلقائي اختياري: دورة أمان مكتملة (إصلاح + إعادة فحص + تحقق مزدوج مستقل + سجل إثبات) بـ 25 سنت لكل ملف يكمل الدورة فقط، وبعد تأكيدك أنت قبل أي خصم. التكلفة الكاملة للملف من الفحص حتى الإصلاح المكتمل: 30 سنتاً (5 فحص + 25 دورة). الإصلاح يرسل الملف إلى مصلح ذكاء اصطناعي (Gemini) ليصحح المشاكل المكتشفة.',
    batchUiIntro: 'اختر ملفات من جهازك — بلا حد لعدد الملفات. الملفات الكبيرة (فوق 200KB) تُتخطى وتظهر في التقرير دون أن تُخفى. الدفعات الكبيرة تعمل في الخلفية وتتابع تقدمها هنا مباشرة، وعند اكتمالها تنزّل تقريرها الكامل كملف PDF واحد.',
    batchFilesLabel: 'ملفات للفحص',
    batchScanBtn: 'افحص الدفعة',
    batchDownloadPdf: 'تنزيل التقرير الكامل PDF',
    batchNoFiles: 'اختر ملفاً واحداً على الأقل.',
    batchWorking: 'جارٍ فحص الدفعة…',
    batchProgress: 'تم فحص {done} من {total} ملف…',
    batchJobStarted: 'بدأت الدفعة كمهمة خلفية — تابع التقدم هنا.',
    batchDone: 'اكتمل الفحص.',
    batchFailed: 'تعذّر إكمال الفحص.',
    shieldTitle: 'درع MCP — افحص التكوين قبل الاتصال',
    shieldText: 'قبل أن يتصل وكيلك بأي خادم MCP خارجي، افحص ملف التكوين (mcp.json): تسميم أدوات في الأوصاف، استدعاء Shell في أمر الخادم، أسرار في متغيّرات البيئة، وصلاحيات مفرطة. النتيجة توصية واضحة: آمن للاتصال أو لا تتصل. هذا فحص صحّة ثابت قبل الاتصال فقط — لا يكشف خادماً يتحوّل إلى خبيث أثناء التشغيل. كل ملف mcp.json يُفحص تلقائياً أيضاً عبر /scan و /scan/batch.',
    dashTitle: 'مركز القيادة — لوحة تحكم الإدارة',
    dashText: 'تابع وضعك الأمني لحظة بلحظة: نقاط Gate Score (0–100)، وإحصاءات آخر 30 يوماً، وقائمة العزل المفتوحة، وسلسلة الأدلة. افتحها بمفتاحك: GET /dashboard?key=sk-gate-... — كل مفتاح يرى بياناته هو فقط.',
    toolsTitle: 'مجموعة أدوات الوكلاء — 41 أداة بمفتاحك نفسه',
    toolsIntro: 'كل أداة عامة مسار مستقل (POST /tools/... أو POST /api/v1/tools/...) ومجانية وبدون مفتاح — الأدوات المميزة والفحص والإصلاح تتطلب مفتاحاً مدفوعاً. جرّب أي أداة أدناه مباشرة.',
    trustTitle: 'الثقة والخصوصية',
    trustText: 'يُفحص كودك في الذاكرة فقط ولا يُحفَظ أبداً؛ ما يُسجَّل هو البصمات (hashes) والنتائج فقط، وتُحفَظ مفاتيح الـ API مجزّأة (hashed)، ولا تُحفَظ محتويات الملفات.',
    founderStory: '[قصة المؤسس — مساحة محجوزة: يكتبها المؤسس]',
    toolsKeyLabel: 'مفتاحك (X-API-Key) — يُستخدم لكل الأدوات أدناه',
    toolsKeyPh: 'sk-gate-…',
    toolsKeyHint: 'يُحفظ في متصفحك فقط (localStorage) ولا يُرسل إلا إلى هذا الموقع كترويسة X-API-Key — لا يُسجَّل ولا يُشارك مع أي طرف.',
    toolsTry: 'جرّب الأداة',
    toolsWorking: 'جارٍ تنفيذ الأداة…',
    toolsNeedKey: 'الصق مفتاحك أولاً في الحقل أعلاه — الأدوات تتطلب مفتاحاً، وتُخصم من فحوصاتك المجانية أولاً.',
    toolsNoKey: 'المفتاح مفقود أو غير صالح (401) — تأكد من المفتاح وحاول مجدداً.',
    toolsEmpty: 'املأ الحقول المطلوبة أولاً.',
    toolsResultHere: 'النتيجة ستظهر هنا…',
    savePdf: 'حفظ كـ PDF',
    extraToolsTitle: 'باقي أدوات الوكلاء — 30 أداة جديدة + 5 حزم عمل',
    extraToolsIntro: 'كل أداة أدناه صندوق تجربة حقيقي بمفتاحك — املأ الحقول واضغط «جرّب الأداة». الفحص والإصلاح لهما صندوقاهما الخاصان أدناه أيضاً.',
    mergeTitle: 'دمج الأدوات — مجموعتك الخاصة',
    mergeIntro: 'اختر أدوات وادمجها في مجموعة واحدة تشتغل باستدعاء واحد — الدمج خاص بمفتاحك أنت فقط، ولا يؤثر على أي عميل آخر، وتستطيع فك الربط يدوياً في أي وقت.',
    mergeToggle: 'دمج الأدوات',
    mergeNameLabel: 'اسم المجموعة',
    mergeNamePh: 'مثال: فحص أمني كامل',
    mergePickTools: 'اختر الأدوات المراد دمجها:',
    mergeCreate: 'ادمج المجموعة',
    mergeMyMerges: 'مجموعاتي',
    mergeRun: 'تشغيل',
    mergeUnlink: 'فك الربط',
    mergeInputsLabel: 'مدخلات كل أداة (JSON — اختياري)',
    mergeInputsPh: '{"delegation-chain": {"chain": ["a", "b"], "action": "read"}}',
    mergeFailFast: 'أوقف عند أول خطأ (fail_fast)',
    mergeNoMerges: 'لا مجموعات بعد — أنشئ أول مجموعة لك أعلاه.',
    mergeCreated: 'تم إنشاء المجموعة.',
    mergeDeleted: 'تم فك الربط وحذف المجموعة.',
    mergeNeedTools: 'اختر أداة واحدة على الأقل.',
    mergeLoadError: 'تعذر تحميل المجموعات — حاول مجدداً.',
    mergeToolsWord: 'أدوات',
    mergeKeyLabel: 'مفتاحك (X-API-Key) — يُستخدم للدمج',
    toolBatchLabel: 'ملفات للفحص الجماعي — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)',
    toolBatchBtn: 'افحص هذه الملفات جماعياً',
    tTitlePromptGate: 'بوابة حماية الأوامر — مجاني',
    tDescPromptGate: 'تنقية البريد والهاتف والبطاقات والأسرار من النص، وحظر عبارات حقن الأوامر.',
    tTitleMemory: 'الذاكرة المؤسسية — مجاني',
    tDescMemory: 'حفظ واسترجاع ذاكرة المشروع — معزولة بين المفاتيح، مفتاح لا يرى ذكريات مفتاح آخر.',
    tTitleEscrow: 'الضمان والسمعة — عمولة 1% عند التحرير فقط',
    tDescEscrow: 'ضمان مالي محاكى (بلا أموال حقيقية): الإنشاء مجاناً، والتحرير يسجّل عمولة 1% + نقطة سمعة.',
    tTitleMediaCheck: 'كاشف المحتوى المزيف — مجاني',
    tDescMediaCheck: 'تحقق C2PA من رابط صورة — «أصيل» تعني وجود C2PA فقط، وبيانات EXIF وحدها لا تكفي أبداً.',
    tTitleLocks: 'أقفال السياق — مجاني',
    tDescLocks: 'قفل مسار ملف بوقت انتهاء (TTL) — فقط الوكيل الذي يملك القفل يستطيع تحريره.',
    tTitleProof: 'إثبات السلوك — مجاني',
    tDescProof: 'بصمة SHA-256 للإجراء + وقت UTC + رقم عشوائي، مرتبطة بهاش الإثبات السابق لنفس المفتاح.',
    tTitleSpend: 'بوابة الإنفاق والسيطرة — مجاني',
    tDescSpend: 'تحقق من إنفاق وكيل مقابل ميزانيته (اضبط الميزانية أولاً عبر POST /tools/budget).',
    tTitleShadow: 'اكتشاف الوكلاء غير المرئيين — مجاني',
    tDescShadow: 'افحص سجلاً نصياً (حتى 500KB) أو رابط ملف سجل بحثاً عن مفاتيح API غير مسجلة واتصالات مشبوهة.',
    tTitleBrand: 'حارس العلامة التجارية — مجاني',
    tDescBrand: 'قارن الألوان المستخرجة من صورة بلوحة ألوان شركتك المسجلة — سجّل اللوحة أولاً (مجاناً).',
    pgText: 'النص',
    memProject: 'معرّف المشروع',
    fAction: 'الإجراء',
    memStore: 'حفظ',
    memRetrieve: 'استرجاع',
    memContent: 'نص الذاكرة (للحفظ)',
    memQuery: 'كلمة بحث (للاسترجاع، اختياري)',
    fAgentId: 'معرّف الوكيل',
    fAmountCents: 'المبلغ (سنت)',
    escCreate: 'إنشاء',
    escRelease: 'تحرير',
    escId: 'رقم الضمان (للتحرير)',
    fFileUrl: 'رابط الملف',
    lockPath: 'مسار الملف',
    lockAcquire: 'قفل',
    lockRelease: 'تحرير',
    lockTtl: 'مدة القفل بالثواني (افتراضي 300)',
    proofDetails: 'تفاصيل الإجراء',
    spendReason: 'السبب',
    spendCheck: 'تحقق فقط',
    spendSpend: 'تحقق وسجّل',
    shadowLog: 'نص السجل',
    brandPalette: 'ألوان شركتك (افصل بينها بفاصلة)',
    brandColors: 'الألوان المستخرجة (افصل بينها بفاصلة)',
    brandRegister: 'سجّل اللوحة (مجاناً)',
    pricingTitle: 'الأسعار — بعد انتهاء الفحوصات المجانية',
    pricingIntro: 'خلصت فحوصاتك المجانية؟ لا تتوقف: اشحن 10 دولارات بـ USDC واحصل على 200 فحص (5 سنت للفحص، والحد الأدنى للشحن 1 دولار)، أو اختر خطة اشتراك شهرية.',
    pricingPlans: '<b>Starter:</b> 10$/شهر (100$/سنة) • <b>Pro:</b> 40$/شهر (400$/سنة) • <b>Advanced:</b> 120$/شهر (1200$/سنة) — وكل خطة بتجربة مجانية 7 أيام.',
    pricingNote: 'الدفع بالبطاقة للاشتراكات يفتح قريباً؛ المتاح اليوم هو شحن USDC على شبكة Base من قسم الشراء أدناه — 10 دولارات تكفي 200 فحص.',
    buyTitle: 'اشترِ مفتاحك — ادفع واحصل عليه فوراً',
    buyText: 'لا مفتاح لديك بعد؟ ثلاث خطوات: أرسل USDC على شبكة Base إلى العنوان أدناه (الموصى به 10 دولارات = 200 فحص، والحد الأدنى 1 دولار)، الصق رقم العملية هنا، واحصل على مفتاحك ورصيدك فوراً — بدون انتظار وبدون مراسلة أحد.',
    buySoon: 'الشراء الذاتي يفتح قريباً — الدفع لم يُفعَّل بعد على هذه الخدمة.',
    buyTxPh: 'رقم العملية (tx hash) — 0x…',
    buyNamePh: 'اسمك (اختياري)',
    buyBtn: 'احصل على مفتاحي',
    buyNeedTx: 'الصق رقم العملية أولاً.',
    buyWorking: 'جارٍ التحقق من الدفع…',
    buyError: 'تعذّر التحقق من الدفع — تأكد من رقم العملية وحاول مجدداً.',
    buyKeyTitle: 'مفتاحك — احفظه الآن، لن يظهر مجدداً:',
    buyBalance: 'رصيدك: {usd}$ ({cents} سنتاً) — و{free} فحصاً مجانياً.',
    sharedTitle: 'مفاتيح مجانية مشتركة — للجميع',
    sharedText: '5 مفاتيح مشتركة للجميع — بلا إيميل وبلا تسجيل: انسخ أي مفتاح واستخدمه فوراً. كل مفتاح 200 فحص تتجدد كل 24 ساعة، واللي ما بينصرف بيروح (ما بتتراكم).',
    sharedNote: 'المفاتيح المشتركة للتجربة فقط ولا تُشحن — إذا خلصت أو بدك مفتاح خاص فيك، اشترِ مفتاحاً من قسم الشراء أدناه.',
    sharedLoading: 'جارٍ تحميل المفاتيح…',
    sharedLeft: 'بقي {left} من {total} فحصاً — التجديد: {resets}',
    sharedCopy: 'نسخ المفتاح',
    sharedError: 'تعذّر تحميل المفاتيح — حدّث الصفحة وحاول مجدداً.',
    refTitle: 'أحِل وأربح 30%',
    refText: 'شارك رابط إحالتك الخاص — ولكل قناة رابط بوسم خاص (يوتيوب، فيسبوك…): كل استخراج يعطيك رابطاً جديداً فريداً، وترى لكل رابط مَن جاء منه ومَن دفع ومَن بانتظار الدفع، والعمولة المستحقة والمدفوعة. تربح 30% من كل ما يدفعه من يأتون عبر رابطك خلال أول 12 شهراً من إنشاء مفتاحهم، وتُدفع لك شهرياً بـ USDC. لطلب رابطك الخاص، راسل المالك.',
    refMyLinks: 'روابطي',
    refCodePh: 'رمزك — مثلاً mohammed',
    refShowLinks: 'عرض روابطي',
    refLinksLoading: 'جارٍ تحميل الروابط…',
    refLinksUnknown: 'لا توجد روابط لهذا الكود — تأكد من الكود أو راسل المالك',
    refLinksError: 'تعذّر تحميل الروابط، حاول مجدداً',
    refCopy: 'نسخ',
    refLinkStats: 'مفاتيح: {keys} • مدفوع: {paid}$ • عمولة: {comm}$',
    copyAddr: 'نسخ العنوان',
    copied: 'تم النسخ ✓',
    tryTitle: 'جرّب الفحص — 5 فحوصات مجانية',
    tryText: 'الصق كوداً وافحصه فوراً — لديك 5 فحوصات تجريبية مجانية، وبعد انتهائها اشترِ مفتاحاً من القسم أدناه.',
    tryLeft: 'فحوصات مجانية متبقية: {n}',
    tryDone: 'انتهت فحوصاتك المجانية — اشحن 10 دولارات واحصل على 200 فحص، أو راجع خطط الاشتراك في قسم الأسعار أدناه.',
    tryBuyLink: 'اشترِ مفتاحك',
    tryEmpty: 'الصق كوداً أولاً.',
    tryWorking: 'جارٍ الفحص…',
    tryError: 'تعذّر الفحص — حاول مجدداً.',
    scan: 'افحص الكود الآن',
    resultHere: 'النتيجة ستظهر هنا…',
    secrets: 'أسرار',
    mcptryScoreLine: 'تقييم مستقل 100/100 على mcptry',
    footStatus: 'حالة الخدمة',
    footPrivacy: 'سياسة الخصوصية',
    footTools: 'أدوات الوكلاء',
    footGlama: 'مدرجة على Glama',
    scanBoxTitle: 'فحص أمان الكود — 5¢',
    scanBoxDesc: 'افحص ملف كود واحد بمفتاحك (يُخصم 5 سنت بعد فحوصاتك المجانية) — نفس الفحص في صندوق التجربة أعلاه، لكن بمفتاحك وبلا حد الخمس فحوصات.',
    scanBoxPath: 'مسار الملف',
    scanBoxCode: 'الكود',
    fixBoxTitle: 'دورة الإصلاح الآمن — 25¢',
    fixBoxDesc: 'أصلح ملفاً معزولاً بدورة أمان مكتملة (إصلاح + إعادة فحص + تحقق مزدوج + سجل إثبات) — 25 سنت لكل ملف يكمل الدورة فقط. بدون تأكيد، يعرض السعر فقط بلا خصم.',
    fixBoxConfirm: 'تأكيد التشغيل والخصم (confirm)',
    proofDetailsPh: 'قرأ الملف src/app.py',
    spendReasonPh: 'استدعاء نموذج',
    shadowUrlPh: 'https://example.com/app.log (اختياري — بدلاً من النص)'
  },
  en: {
    subtitle: 'AI-generated code security gate — 5 free trial scans, then buy a key and scan your code before merging: <b>PASS</b> (ready to ship), <b>WARN</b>, or <b>FAIL</b> (blocked).',
    heroLine: 'AI wrote your code. Who checked it?',
    policy: 'Default policy: any exposed secret or Critical → FAIL. Any High → WARN.',
    promoBanner: 'Free trial: 5 shared keys for everyone — each key 200 free scans, renewing every 24 hours. Unused scans expire (no rollover). No email, no signup.',
    title: 'AI Code Security Gate',
    howTitle: 'How does it work?',
    how1: '<b>Try it free:</b> paste code in the trial box above and scan it instantly — 5 free trial scans, then buy a key from the buy section to keep scanning.',
    how2: '<b>The gate scans it:</b> looking for exposed secrets, SQL injection, command injection, eval/exec and more — with Semgrep, Gitleaks, Bandit and built-in detectors.',
    how3: '<b>It issues a verdict:</b> <b>PASS</b> means ready to ship, <b>WARN</b> passes with a warning, <b>FAIL</b> means merging is blocked — with a comment ready to post on the PR.',
    batchTitle: 'Batch scanning & quarantine list',
    batchText: 'Send any number of files in one batch — no limit: clean files pass, and any file with a problem (WARN or FAIL) goes on a visible quarantine list — never hidden, never merged — and you get a full report with the counts and a fix offer. Large batches run as background jobs — follow their progress in the batch section below, and download their full report as one PDF file. Auto-fix is optional: a complete assurance cycle (fix + re-scan + independent double verification + provenance record) at 25¢ per file that completes the cycle, only after you confirm before any charge. End-to-end cost per file from scan to completed fix: 30¢ (5¢ scan + 25¢ cycle). Fixing sends the file to an AI fixer (Gemini) to repair the detected issues.',
    batchUiIntro: 'Choose files from your device — no limit on the number of files. Files over 200KB are skipped and listed in the report, never hidden. Large batches run in the background and you follow their progress right here; when done, download their full report as one PDF file.',
    batchFilesLabel: 'Files to scan',
    batchScanBtn: 'Scan batch',
    batchDownloadPdf: 'Download full report (PDF)',
    batchNoFiles: 'Choose at least one file.',
    batchWorking: 'Scanning batch…',
    batchProgress: 'Scanned {done} of {total} files…',
    batchJobStarted: 'Batch started as a background job — follow progress here.',
    batchDone: 'Scan complete.',
    batchFailed: 'Batch could not be completed.',
    shieldTitle: 'MCP Shield — check the config before connecting',
    shieldText: 'Before your agent connects to any external MCP server, scan its config file (mcp.json): tool poisoning in descriptions, shell invocation in the server command, secrets in environment variables, and excessive permissions. The result is a clear recommendation: safe to connect, or do not connect. This is a static pre-connection hygiene check only — it cannot catch a server that turns malicious at runtime. Every mcp.json file is also scanned automatically via /scan and /scan/batch.',
    dashTitle: 'Command Center — management dashboard',
    dashText: 'Track your security posture: Gate Score (0–100), last-30-days stats, the open quarantine queue, and the provenance chain. Open the /dashboard page and paste your key — each key sees only its own data.',
    toolsTitle: 'Agent Tools Suite — 41 tools on the same key',
    toolsIntro: 'Each tool is an independent route (POST /tools/... or POST /api/v1/tools/...) free with no key needed (premium tools, scan and fix require a paid key). Try any tool below.',
    trustTitle: 'Trust & privacy',
    trustText: 'Your code is scanned in memory and never stored; only hashes and findings are recorded, API keys are stored hashed, and no file contents are kept.',
    founderStory: '[FOUNDER STORY — PLACEHOLDER: to be written by the founder]',
    toolsKeyLabel: 'Your key (X-API-Key) — used for all tools below',
    toolsKeyPh: 'sk-gate-…',
    toolsKeyHint: 'Saved in your browser only (localStorage) and sent only to this site as the X-API-Key header — never logged or shared.',
    toolsTry: 'Try the tool',
    toolsWorking: 'Running the tool…',
    toolsNeedKey: 'Paste your key in the field above first — tools require a key, and are charged from your free scans first.',
    toolsNoKey: 'Key missing or invalid (401) — check the key and try again.',
    toolsEmpty: 'Fill in the required fields first.',
    toolsResultHere: 'The result will appear here…',
    savePdf: 'Save as PDF',
    extraToolsTitle: 'More agent tools — 30 new tools + 5 pipelines',
    extraToolsIntro: 'Every tool below is a real try-it box on your key — fill the fields and press "Try the tool". Scan and fix have their own boxes below too.',
    mergeTitle: 'Merge tools — your own group',
    mergeIntro: 'Pick tools and merge them into one group that runs with a single call — the merge belongs to your key only, never affects any other customer, and you can unlink it manually at any time.',
    mergeToggle: 'Merge tools',
    mergeNameLabel: 'Group name',
    mergeNamePh: 'e.g. full security check',
    mergePickTools: 'Pick the tools to merge:',
    mergeCreate: 'Merge the group',
    mergeMyMerges: 'My groups',
    mergeRun: 'Run',
    mergeUnlink: 'Unlink',
    mergeInputsLabel: 'Per-tool inputs (JSON — optional)',
    mergeInputsPh: '{"delegation-chain": {"chain": ["a", "b"], "action": "read"}}',
    mergeFailFast: 'Stop at the first failure (fail_fast)',
    mergeNoMerges: 'No groups yet — create your first group above.',
    mergeCreated: 'Group created.',
    mergeDeleted: 'Group unlinked and deleted.',
    mergeNeedTools: 'Pick at least one tool.',
    mergeLoadError: 'Could not load the groups — try again.',
    mergeToolsWord: 'tools',
    mergeKeyLabel: 'Your key (X-API-Key) — used for merging',
    toolBatchLabel: 'Files for batch scan — 5¢ per file (free scans first)',
    toolBatchBtn: 'Batch-scan these files',
    tTitlePromptGate: 'Prompt Security & PII Gate — Free',
    tDescPromptGate: 'Redacts emails, phones, cards and secrets from text; blocks prompt-injection phrases.',
    tTitleMemory: 'Agent Context Memory — Free',
    tDescMemory: 'Store and retrieve project memory — isolated per key; one key never sees another key memories.',
    tTitleEscrow: 'Escrow & Reputation — 1% commission on release only',
    tDescEscrow: 'Simulated escrow (no real money): creation is free; release records a 1% commission + a reputation point.',
    tTitleMediaCheck: 'Media Provenance — Free',
    tDescMediaCheck: 'C2PA check for an image URL — authentic means C2PA present; EXIF alone never counts.',
    tTitleLocks: 'Shared Context Locks — Free',
    tDescLocks: 'Lock a file path with a TTL — only the agent holding the lock can release it.',
    tTitleProof: 'Provable Agent Behavior — Free',
    tDescProof: 'SHA-256 proof of an action + UTC time + nonce, chained to your key previous proof hash.',
    tTitleSpend: 'Spend Control — Free',
    tDescSpend: 'Check an agent spending against its budget (set a budget first via POST /tools/budget).',
    tTitleShadow: 'Shadow Discovery — Free',
    tDescShadow: 'Scan a log text (up to 500KB) or a log file URL for unregistered API keys and suspicious calls.',
    tTitleBrand: 'Brand Guard — Free',
    tDescBrand: 'Score extracted colors against your registered company palette — register the palette first (free).',
    pgText: 'Text',
    memProject: 'Project ID',
    fAction: 'Action',
    memStore: 'Store',
    memRetrieve: 'Retrieve',
    memContent: 'Memory text (for store)',
    memQuery: 'Search keyword (for retrieve, optional)',
    fAgentId: 'Agent ID',
    fAmountCents: 'Amount (cents)',
    escCreate: 'Create',
    escRelease: 'Release',
    escId: 'Escrow ID (for release)',
    fFileUrl: 'File URL',
    lockPath: 'File path',
    lockAcquire: 'Acquire',
    lockRelease: 'Release',
    lockTtl: 'Lock TTL in seconds (default 300)',
    proofDetails: 'Action details',
    spendReason: 'Reason',
    spendCheck: 'Check only',
    spendSpend: 'Check and record',
    shadowLog: 'Log text',
    brandPalette: 'Your company colors (comma-separated)',
    brandColors: 'Extracted colors (comma-separated)',
    brandRegister: 'Register palette (free)',
    pricingTitle: 'Pricing — when your free scans run out',
    pricingIntro: 'Out of free scans? Do not stop: top up $10 in USDC for 200 scans ($0.05 per scan, $1 minimum top-up), or pick a monthly subscription plan.',
    pricingPlans: '<b>Starter:</b> $10/mo ($100/yr) • <b>Pro:</b> $40/mo ($400/yr) • <b>Advanced:</b> $120/mo ($1,200/yr) — every plan with a 7-day free trial.',
    pricingNote: 'Card checkout for subscriptions is opening soon; what works today is the USDC top-up on Base in the buy section below — $10 covers 200 scans.',
    buyTitle: 'Buy your key — pay and get it instantly',
    buyText: 'No key yet? Three steps: send USDC on Base to the address below (recommended $10 = 200 scans, minimum $1), paste the transaction hash here, and get your key and balance instantly — no waiting, no messaging anyone.',
    buySoon: 'Self-service buying opens soon — payments are not enabled on this service yet.',
    buyTxPh: 'Transaction hash (tx hash) — 0x…',
    buyNamePh: 'Your name (optional)',
    buyBtn: 'Get my key',
    buyNeedTx: 'Paste the transaction hash first.',
    buyWorking: 'Verifying your payment…',
    buyError: 'Could not verify the payment — check the transaction hash and try again.',
    buyKeyTitle: 'Your key — save it now, it will not be shown again:',
    buyBalance: 'Your balance: ${usd} ({cents} cents) — plus {free} free scans.',
    sharedTitle: 'Shared free keys — for everyone',
    sharedText: '5 shared keys for everyone — no email, no signup: copy any key and use it right away. Each key has 200 free scans that renew every 24 hours; unused scans expire (no rollover).',
    sharedNote: 'Shared keys are for trying only and cannot be topped up — if they run out or you want your own private key, buy one in the purchase section below.',
    sharedLoading: 'Loading the keys…',
    sharedLeft: '{left} of {total} scans left — renews {resets}',
    sharedCopy: 'Copy key',
    sharedError: 'Could not load the keys — refresh the page and try again.',
    refTitle: 'Refer & earn 30%',
    refText: 'Share your own referral link — with a tagged link per channel (YouTube, Facebook…): every link you generate is a new unique link, and for each link you see who came from it, who paid, who is still pending, and the commission due vs paid. You earn 30% of everything your referrals pay during their first 12 months, paid monthly in USDC. Ask the owner for your own link.',
    refMyLinks: 'My links',
    refCodePh: 'Your code — e.g. mohammed',
    refShowLinks: 'Show my links',
    refLinksLoading: 'Loading links…',
    refLinksUnknown: 'No links for this code — check the code or contact the owner',
    refLinksError: 'Could not load the links, try again',
    refCopy: 'Copy',
    refLinkStats: 'keys: {keys} • paid: ${paid} • commission: ${comm}',
    copyAddr: 'Copy address',
    copied: 'Copied ✓',
    tryTitle: 'Try a scan — 5 free trial scans',
    tryText: 'Paste code and scan it instantly — you have 5 free trial scans; when they run out, buy a key from the section below.',
    tryLeft: 'Free trial scans left: {n}',
    tryDone: 'Your free trial scans are used up — top up $10 for 200 scans, or see the subscription plans in the pricing section below.',
    tryBuyLink: 'Buy your key',
    tryEmpty: 'Paste some code first.',
    tryWorking: 'Scanning…',
    tryError: 'Scan failed — please try again.',
    scan: 'Scan code now',
    resultHere: 'The result will appear here…',
    secrets: 'Secrets',
    mcptryScoreLine: 'Independent score 100/100 on mcptry',
    footStatus: 'Service status',
    footPrivacy: 'Privacy Policy',
    footTools: 'Agent Tools',
    footGlama: 'Listed on Glama',
    scanBoxTitle: 'Code Security Scan — 5¢',
    scanBoxDesc: 'Scan one code file with your key (5¢ charged after your free scans) — the same scan as the trial box above, but on your key and without the 5-scan limit.',
    scanBoxPath: 'File path',
    scanBoxCode: 'Code',
    fixBoxTitle: 'Auto-Fix Assurance Cycle — 25¢',
    fixBoxDesc: 'Fix a quarantined file with a complete assurance cycle (fix + re-scan + double verification + provenance record) — 25¢ only per file that completes the cycle. Without confirmation, it only shows the price with no charge.',
    fixBoxConfirm: 'Confirm run and charge (confirm)',
    proofDetailsPh: 'Read file src/app.py',
    spendReasonPh: 'Model call',
    shadowUrlPh: 'https://example.com/app.log (optional — instead of text)'
  }
};
let lang = lsGet('gate-lang') || 'ar';
function applyLang(){
  const t = I18N[lang];
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.title = t.title;
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    if (t[k] !== undefined) el.innerHTML = t[k];
  });
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {
    const k = el.getAttribute('data-i18n-ph');
    if (t[k] !== undefined) el.placeholder = t[k];
  });
  // Tool/pipeline names and descriptions rendered server-side carry both
  // languages as data attributes; swap them with the page language.
  document.querySelectorAll('[data-name-ar]').forEach(el => {
    const v = el.getAttribute(lang === 'ar' ? 'data-name-ar' : 'data-name-en');
    if (v !== null) el.textContent = v;
  });
  document.querySelectorAll('[data-desc-ar]').forEach(el => {
    const v = el.getAttribute(lang === 'ar' ? 'data-desc-ar' : 'data-desc-en');
    if (v !== null) el.textContent = v;
  });
  document.getElementById('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  lsSet('gate-lang', lang);
  renderRefLinks();
  if (typeof updateTryLeft === 'function') updateTryLeft();
}
function toggleLang(){ lang = lang === 'ar' ? 'en' : 'ar'; applyLang(); }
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
let refLinksData = null;
let refLinksError = null;
function refLinksCode(){
  const input = document.getElementById('refCode');
  const typed = input ? input.value.trim().toLowerCase() : '';
  if (typed) return typed;
  try {
    const q = new URLSearchParams(location.search).get('ref');
    if (q) return q.trim().toLowerCase();
  } catch (e) {}
  return 'mohammed';
}
function escHtml(s){
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function loadMyLinks(){
  const code = refLinksCode();
  const input = document.getElementById('refCode');
  if (input) input.value = code;
  refLinksError = null;
  refLinksData = null;
  const msg = document.getElementById('refLinksMsg');
  const list = document.getElementById('refLinksList');
  if (msg) msg.textContent = I18N[lang].refLinksLoading;
  if (list) list.innerHTML = '';
  try {
    const r = await fetch('/affiliate/links?code=' + encodeURIComponent(code));
    if (!r.ok) { refLinksError = 'unknown'; }
    else { refLinksData = await r.json(); }
  } catch (e) { refLinksError = 'network'; }
  renderRefLinks();
}
function renderRefLinks(){
  const msg = document.getElementById('refLinksMsg');
  const list = document.getElementById('refLinksList');
  if (!msg || !list) return;
  if (refLinksError === 'unknown') { msg.textContent = I18N[lang].refLinksUnknown; list.innerHTML = ''; return; }
  if (refLinksError === 'network') { msg.textContent = I18N[lang].refLinksError; list.innerHTML = ''; return; }
  if (!refLinksData || !refLinksData.links) return;
  msg.textContent = '';
  list.innerHTML = refLinksData.links.map(lk => {
    const tagLabel = lang === 'ar' ? (lk.tag_ar || lk.tag) : lk.tag;
    const stats = I18N[lang].refLinkStats
      .replace('{keys}', lk.keys_count)
      .replace('{paid}', (lk.paid_total_cents / 100).toFixed(2))
      .replace('{comm}', (lk.commission_cents / 100).toFixed(2));
    return '<div class="ref-link-row"><span class="tag-badge">' + escHtml(tagLabel) + '</span>' +
      '<a href="' + escHtml(lk.link) + '" target="_blank" rel="noopener">' + escHtml(lk.link) + '</a>' +
      '<button class="copy" data-link="' + escHtml(lk.link) + '" onclick="copyText(this.dataset.link, this)">' + escHtml(I18N[lang].refCopy) + '</button>' +
      '<div class="ref-link-stats">' + escHtml(stats) + '</div></div>';
  }).join('');
}
function captureRef(){
  try {
    const params = new URLSearchParams(location.search);
    const q = params.get('ref');
    if (q) localStorage.setItem('gate-ref', q.trim().toLowerCase());
    const l = params.get('l');
    if (l) localStorage.setItem('gate-ref-link', l.trim());
  } catch (e) {}
}
function fillWallet(){
  const payTo = document.getElementById('payTo');
  if (!payTo) return;
  if (!payTo.textContent.trim()) {
    document.getElementById('buyForm').style.display = 'none';
    document.getElementById('buySoon').style.display = 'block';
  }
}
async function buyKey(){
  const tx = document.getElementById('buyTx').value.trim();
  const name = document.getElementById('buyName').value.trim();
  const msg = document.getElementById('buyMsg');
  const res = document.getElementById('buyResult');
  res.style.display = 'none';
  msg.textContent = '';
  if (!tx) { msg.textContent = I18N[lang].buyNeedTx; return; }
  msg.textContent = I18N[lang].buyWorking;
  try {
    const r = await fetch('/billing/buy', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({tx_hash: tx, name: name || undefined,
        ref: lsGet('gate-ref') || undefined,
        link_token: lsGet('gate-ref-link') || undefined})});
    const d = await r.json();
    if (!r.ok) {
      const err = (d.detail && (d.detail.error || d.detail)) || I18N[lang].buyError;
      msg.textContent = typeof err === 'string' ? err : I18N[lang].buyError;
      return;
    }
    document.getElementById('buyKey').textContent = d.api_key;
    document.getElementById('buyBalance').textContent = I18N[lang].buyBalance
      .replace('{usd}', d.balance_usd).replace('{cents}', d.balance_cents)
      .replace('{free}', d.free_scans_left);
    msg.textContent = '';
    res.style.display = 'block';
  } catch (e) { msg.textContent = I18N[lang].buyError; }
}
async function loadSharedKeys(){
  const box = document.getElementById('sharedKeys');
  if (!box) return;
  try {
    const r = await fetch('/billing/shared-keys');
    const d = await r.json();
    if (!r.ok || !d.keys) throw new Error('load failed');
    box.innerHTML = '';
    d.keys.forEach(function(k){
      const row = document.createElement('div');
      row.className = 'api-box';
      const top = document.createElement('div');
      top.className = 'row';
      const name = document.createElement('b');
      name.textContent = k.label;
      const code = document.createElement('code');
      code.textContent = k.key;
      const btn = document.createElement('button');
      btn.className = 'copy';
      btn.textContent = I18N[lang].sharedCopy;
      btn.onclick = function(){ copyText(k.key, btn); };
      top.appendChild(name); top.appendChild(code); top.appendChild(btn);
      const left = document.createElement('p');
      left.style.margin = '6px 0 0';
      const resets = k.resets_at ? new Date(k.resets_at).toLocaleString() : '';
      left.textContent = I18N[lang].sharedLeft
        .replace('{left}', k.free_scans_left).replace('{total}', k.free_scans_total)
        .replace('{resets}', resets);
      row.appendChild(top); row.appendChild(left);
      box.appendChild(row);
    });
  } catch (e) {
    box.innerHTML = '<p>' + I18N[lang].sharedError + '</p>';
  }
}
const TRY_KEY = 'gate-try-left';
const TRY_MAX = 5;
function tryLeft(){
  let n = parseInt(lsGet(TRY_KEY), 10);
  if (isNaN(n)) { n = TRY_MAX; lsSet(TRY_KEY, String(n)); }
  return n;
}
function updateTryLeft(){
  const el = document.getElementById('tryLeft');
  if (!el) return;
  let n;
  try { n = tryLeft(); } catch (e) { n = TRY_MAX; }
  el.textContent = I18N[lang].tryLeft.replace('{n}', n);
  const done = n <= 0;
  const codeEl = document.getElementById('code');
  const btnEl = document.getElementById('scanBtn');
  const doneEl = document.getElementById('tryDone');
  if (codeEl) codeEl.disabled = done;
  if (btnEl) btnEl.disabled = done;
  if (doneEl) doneEl.style.display = done ? 'block' : 'none';
}
async function scanTry(){
  const codeEl = document.getElementById('code');
  const verdictEl = document.getElementById('verdict');
  try {
    if (!codeEl || !codeEl.value.trim()) { verdictEl.textContent = I18N[lang].tryEmpty; return; }
    if (tryLeft() <= 0) { updateTryLeft(); return; }
    verdictEl.textContent = I18N[lang].tryWorking;
    const r = await fetch('/scan/try',{method:'POST',headers:{'Content-Type':'application/json'},
      body: JSON.stringify({files:[{path:'app.py',content:codeEl.value}]})});
    const d = await r.json();
    if (!r.ok) { verdictEl.textContent = I18N[lang].tryError; return; }
    const emoji = d.verdict==='PASS'?'✅':d.verdict==='FAIL'?'🚫':'⚠️';
    verdictEl.textContent = emoji+' '+d.verdict+' — Critical: '+d.counts.critical+' | High: '+d.counts.high+' | '+I18N[lang].secrets+': '+d.secrets;
    document.getElementById('out').textContent = JSON.stringify(d,null,2);
    noteResult('scan', 'out', d);
    lsSet(TRY_KEY, String(tryLeft() - 1));
    updateTryLeft();
  } catch (e) { verdictEl.textContent = I18N[lang].tryError; }
}
// ---- صناديق تجربة الأدوات التسع: تستدعي API الحقيقي بمفتاح المستخدم ----
const TOOL_KEY = 'gate-api-key';
function toolKey(){ return (document.getElementById('toolKey').value || '').trim(); }
function saveToolKey(){ try { localStorage.setItem(TOOL_KEY, toolKey()); } catch (e) {} var m = document.getElementById('mergeKey'); if (m) m.value = toolKey(); }
function loadToolKey(){
  try {
    const k = localStorage.getItem(TOOL_KEY) || '';
    if (k) { document.getElementById('toolKey').value = k; var m = document.getElementById('mergeKey'); if (m) m.value = k; }
  } catch (e) {}
}
function val(id){ const el = document.getElementById(id); return el ? el.value.trim() : ''; }
function num(id){ const n = parseInt(val(id), 10); return isNaN(n) ? null : n; }
async function callTool(tool, payload, outId){
  const out = document.getElementById(outId);
  const key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return; }
  out.textContent = I18N[lang].toolsWorking;
  try {
    const r = await fetch('/tools/' + tool, {method:'POST',
      headers:{'Content-Type':'application/json','X-API-Key':key},
      body: JSON.stringify(payload)});
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return; }
    if (r.status === 402 && d.detail && d.detail.message) {
      out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2);
      return;
    }
    if (!r.ok) {
      out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2);
      return;
    }
    out.textContent = JSON.stringify(d, null, 2);
    noteResult(tool, outId, d);
  } catch (e) { out.textContent = I18N[lang].tryError; }
}
function emptyOut(outId){ document.getElementById(outId).textContent = I18N[lang].toolsEmpty; }
function tryPromptGate(){ const t = val('pgText'); if (!t) return emptyOut('pgOut'); callTool('prompt-gate', {text: t}, 'pgOut'); }
function tryMemory(){
  const p = {project_id: val('memProject'), action: val('memAction')};
  if (!p.project_id) return emptyOut('memOut');
  if (p.action === 'store') {
    p.memory_content = val('memContent');
    if (!p.memory_content) return emptyOut('memOut');
  } else if (val('memQuery')) { p.query = val('memQuery'); }
  callTool('memory', p, 'memOut');
}
function tryEscrow(){
  const p = {agent_id: val('escAgent'), action: val('escAction')};
  if (!p.agent_id) return emptyOut('escOut');
  if (p.action === 'create') {
    p.amount_cents = num('escAmount');
    if (p.amount_cents === null) return emptyOut('escOut');
  } else {
    p.escrow_id = num('escId');
    if (p.escrow_id === null) return emptyOut('escOut');
  }
  callTool('escrow', p, 'escOut');
}
function tryMediaCheck(){ const u = val('mediaUrl'); if (!u) return emptyOut('mediaOut'); callTool('media-check', {file_url: u}, 'mediaOut'); }
function tryLocks(){
  const p = {file_path: val('lockPath'), agent_id: val('lockAgent'), action: val('lockAction')};
  if (!p.file_path || !p.agent_id) return emptyOut('lockOut');
  const ttl = num('lockTtl'); if (ttl !== null) p.ttl_seconds = ttl;
  callTool('locks', p, 'lockOut');
}
function tryProof(){ const d = val('proofDetails'); if (!d) return emptyOut('proofOut'); callTool('proof', {action_details: d}, 'proofOut'); }
function trySpend(){
  const p = {agent_id: val('spendAgent'), amount_cents: num('spendAmount'), action: val('spendAction')};
  if (!p.agent_id || p.amount_cents === null) return emptyOut('spendOut');
  const reason = val('spendReason'); if (reason) p.reason = reason;
  callTool('spend', p, 'spendOut');
}
function tryShadow(){
  const log = val('shadowLog'), url = val('shadowUrl');
  if (log) callTool('shadow', {log_text: log}, 'shadowOut');
  else if (url) callTool('shadow', {file_url: url}, 'shadowOut');
  else emptyOut('shadowOut');
}
function splitColors(s){ return s.split(',').map(x => x.trim()).filter(Boolean); }
async function registerPalette(){
  const out = document.getElementById('brandOut');
  const colors = splitColors(val('brandPalette'));
  if (!colors.length) return emptyOut('brandOut');
  const key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return; }
  out.textContent = I18N[lang].toolsWorking;
  try {
    const r = await fetch('/tools/brand-palette', {method:'POST',
      headers:{'Content-Type':'application/json','X-API-Key':key},
      body: JSON.stringify({colors: colors})});
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return; }
    out.textContent = r.ok ? JSON.stringify(d, null, 2)
      : (typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2));
  } catch (e) { out.textContent = I18N[lang].tryError; }
}
function tryBrand(){
  const colors = splitColors(val('brandColors'));
  if (!colors.length) return emptyOut('brandOut');
  callTool('brand', {extracted_colors: colors}, 'brandOut');
}

// ---- صناديق التجربة المولّدة للأدوات الـ 30 + خطوط الأنابيب الـ 5 ----
// تقرأ الحقول من الصندوق نفسه (data-param / data-type) وتبني حمولة JSON،
// ثم تستدعي المسار الحقيقي بمفتاح المستخدم — مثل callTool تماماً.
async function tryGenericBox(toolId, endpoint, boxId, outId){
  const box = document.getElementById(boxId);
  const out = document.getElementById(outId);
  const key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return; }
  const payload = {};
  let bad = null;
  box.querySelectorAll('[data-param]').forEach(function(el){
    if (bad) return;
    const name = el.getAttribute('data-param');
    const type = el.getAttribute('data-type');
    const req = el.getAttribute('data-required') === '1';
    if (type === 'boolean') { payload[name] = el.checked; return; }
    const v = (el.value || '').trim();
    if (!v) { if (req) bad = name; return; }
    try {
      if (type === 'integer') {
        const n = parseInt(v, 10);
        if (isNaN(n)) { bad = name; return; }
        payload[name] = n;
      } else if (type === 'list' || type === 'list[string]' || type === 'list[str]') {
        payload[name] = v.startsWith('[') ? JSON.parse(v)
          : v.split(',').map(function(s){ return s.trim(); }).filter(Boolean);
      } else if (type === 'object' || type === 'list[object]') {
        payload[name] = JSON.parse(v);
      } else {
        payload[name] = v;
      }
    } catch (e) { bad = name; }
  });
  if (bad) { out.textContent = I18N[lang].toolsEmpty + ' (' + bad + ')'; return; }
  out.textContent = I18N[lang].toolsWorking;
  try {
    const r = await fetch(endpoint, {method:'POST',
      headers:{'Content-Type':'application/json','X-API-Key':key},
      body: JSON.stringify(payload)});
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return; }
    if (r.status === 402 && d.detail && d.detail.message) {
      out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2);
      return;
    }
    if (!r.ok) {
      out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2);
      return;
    }
    out.textContent = JSON.stringify(d, null, 2);
    noteResult(toolId, outId, d);
  } catch (e) { out.textContent = I18N[lang].tryError; }
}
async function _postWithKey(endpoint, payload, outId){
  const out = document.getElementById(outId);
  const key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return null; }
  out.textContent = I18N[lang].toolsWorking;
  try {
    const r = await fetch(endpoint, {method:'POST',
      headers:{'Content-Type':'application/json','X-API-Key':key},
      body: JSON.stringify(payload)});
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return null; }
    if (r.status === 402 && d.detail && d.detail.message) {
      out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2);
      return null;
    }
    if (!r.ok) {
      out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2);
      return null;
    }
    return d;
  } catch (e) { out.textContent = I18N[lang].tryError; return null; }
}
async function tryScanBox(){
  const code = val('scanBoxCode');
  if (!code) return emptyOut('scanBoxOut');
  const path = val('scanBoxPath') || 'app.py';
  const d = await _postWithKey('/scan', {files: [{path: path, content: code}]}, 'scanBoxOut');
  if (d === null) return;
  document.getElementById('scanBoxOut').textContent = JSON.stringify(d, null, 2);
  noteResult('scan', 'scanBoxOut', d);
}
async function tryFixBox(){
  const code = val('fixBoxCode');
  if (!code) return emptyOut('fixBoxOut');
  const path = val('fixBoxPath') || 'app.py';
  const confirm = document.getElementById('fixBoxConfirm').checked;
  const d = await _postWithKey('/scan/batch/fix', {files: [{path: path, content: code}], confirm: confirm}, 'fixBoxOut');
  if (d === null) return;
  document.getElementById('fixBoxOut').textContent = JSON.stringify(d, null, 2);
  noteResult('fix', 'fixBoxOut', d);
  if (d.fixed !== undefined) LAST_BATCH_JOB = {kind: 'fix', jobId: d.job_id || null, result: d};
}

// ---- الفحص الجماعي: بلا حد لعدد الملفات، مهمة خلفية + تقرير PDF واحد ----
var LAST_BATCH_JOB = null;  // {kind: 'scan'|'fix', jobId, result}
function batchSummaryText(d){
  if (!d) return '';
  return (lang === 'ar' ? (d.summary_ar || '') : (d.summary_en || ''));
}
function batchFileLines(d){
  // نتيجة كل ملف على حدة: السليم والمعزول والمتخطى — تُستخدم في قسم
  // الدفعة الرئيسي وفي الفحص الجماعي من أي صندوق أداة.
  // NB: never use a backslash-n string literal in this script: it lives
  // inside a Python string, so it would become a real newline and break
  // the whole script (killing every button on the page with no error).
  var lines = [batchSummaryText(d)];
  (d.survivors || []).forEach(function(f){ lines.push(f.path + ' — PASS'); });
  (d.quarantine || []).forEach(function(f){ lines.push(f.path + ' — ' + f.verdict); });
  if (d.skipped && d.skipped.length) {
    lines.push((lang === 'ar' ? 'المتخطاة:' : 'Skipped:') + ' ' + d.skipped.map(function(s){ return s.path; }).join(', '));
  }
  return lines.filter(Boolean).join(String.fromCharCode(10));
}
function showBatchResult(d){
  var out = document.getElementById('batchOut');
  out.textContent = batchFileLines(d);
}
function readFilesAsText(fileList){
  return Promise.all(Array.prototype.map.call(fileList, function(f){
    return new Promise(function(resolve){
      var r = new FileReader();
      r.onload = function(){ resolve({path: f.name, content: String(r.result || '')}); };
      r.onerror = function(){ resolve({path: f.name, content: ''}); };
      r.readAsText(f);
    });
  }));
}
async function pollBatchJob(jobId, prog){
  var key = toolKey();
  for (var i = 0; i < 900; i++) {  // حتى ~30 دقيقة بفاصل ثانيتين
    await new Promise(function(res){ setTimeout(res, 2000); });
    try {
      var r = await fetch('/scan/batch/jobs/' + encodeURIComponent(jobId), {headers: {'X-API-Key': key}});
      var d = await r.json();
      if (!r.ok) { prog.textContent = I18N[lang].batchFailed; return null; }
      if (d.status === 'done') { return d.result; }
      if (d.status === 'failed' || d.status === 'interrupted') {
        prog.textContent = I18N[lang].batchFailed + (d.error ? ' ' + d.error : '');
        return null;
      }
      prog.textContent = I18N[lang].batchProgress.replace('{done}', d.scanned_files).replace('{total}', d.total_files);
    } catch (e) { /* خطأ شبكة عابر: نكمل الاستطلاع */ }
  }
  prog.textContent = I18N[lang].batchFailed;
  return null;
}
async function scanBatch(){
  var input = document.getElementById('batchFiles');
  var prog = document.getElementById('batchProgress');
  var out = document.getElementById('batchOut');
  var key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return; }
  if (!input.files || !input.files.length) { out.textContent = I18N[lang].batchNoFiles; return; }
  prog.textContent = I18N[lang].batchWorking;
  document.getElementById('batchPdfBtn').style.display = 'none';
  LAST_BATCH_JOB = null;
  var files;
  try { files = await readFilesAsText(input.files); }
  catch (e) { out.textContent = I18N[lang].tryError; return; }
  try {
    var r = await fetch('/scan/batch', {method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-API-Key': key},
      body: JSON.stringify({files: files})});
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return; }
    if (r.status === 402 && d.detail && d.detail.message) {
      out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2);
      return;
    }
    if (r.status === 202 && d.job_id) {
      prog.textContent = I18N[lang].batchJobStarted;
      var result = await pollBatchJob(d.job_id, prog);
      if (!result) return;
      LAST_BATCH_JOB = {kind: 'scan', jobId: d.job_id, result: result};
      prog.textContent = I18N[lang].batchDone;
      showBatchResult(result);
      document.getElementById('batchPdfBtn').style.display = '';
      return;
    }
    if (!r.ok) {
      out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2);
      return;
    }
    LAST_BATCH_JOB = {kind: 'scan', jobId: d.job_id || null, result: d};
    prog.textContent = I18N[lang].batchDone;
    showBatchResult(d);
    document.getElementById('batchPdfBtn').style.display = '';
  } catch (e) { out.textContent = I18N[lang].tryError; }
}
// الفحص الجماعي من أي صندوق أداة: يقرأ الملفات المختارة ويرسلها إلى
// POST /scan/batch نفسه (فحص الكود، 5¢/ملف من الفحوصات المجانية أولاً)
// مع تتبع المهمة الخلفية نفسه، ويعرض نتيجة كل ملف على حدة.
// ملاحظة صريحة: هذا فحص كود جماعي، لا تشغيل الأداة نفسها على الملفات —
// كل أداة تأخذ مدخلات مختلفة، فلا يوجد فحص جماعي موحّد للأدوات كلها.
async function runToolBatch(fileInputId, progId, outId){
  var input = document.getElementById(fileInputId);
  var prog = document.getElementById(progId);
  var out = document.getElementById(outId);
  var key = toolKey();
  if (!key) { out.textContent = I18N[lang].toolsNeedKey; return; }
  if (!input || !input.files || !input.files.length) { out.textContent = I18N[lang].batchNoFiles; return; }
  prog.textContent = I18N[lang].batchWorking;
  var files;
  try { files = await readFilesAsText(input.files); } catch (e) { out.textContent = I18N[lang].tryError; return; }
  try {
    var r = await fetch('/scan/batch', {method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-API-Key': key},
      body: JSON.stringify({files: files})});
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = I18N[lang].toolsNoKey; return; }
    if (r.status === 402 && d.detail && d.detail.message) {
      out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2);
      return;
    }
    if (r.status === 202 && d.job_id) {
      prog.textContent = I18N[lang].batchJobStarted;
      var result = await pollBatchJob(d.job_id, prog);
      if (!result) return;
      prog.textContent = I18N[lang].batchDone;
      out.textContent = batchFileLines(result);
      return;
    }
    if (!r.ok) { out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2); return; }
    prog.textContent = I18N[lang].batchDone;
    out.textContent = batchFileLines(d);
  } catch (e) { out.textContent = I18N[lang].tryError; }
}
function batchPdfRows(job){
  var d = job.result;
  var rows = [];
  var title = job.kind === 'fix' ? 'Batch Fix Report — AI Code Security Gate' : 'Batch Scan Report — AI Code Security Gate';
  rows.push([title, 16, true]);
  rows.push(['Generated ' + new Date().toISOString(), 10, false]);
  if (job.jobId) rows.push(['Job: ' + job.jobId, 10, false]);
  if (job.kind === 'scan') {
    rows.push(['Files received: ' + d.total + ' | Scanned: ' + (d.total - (d.skipped ? d.skipped.length : 0)) + ' | Clean: ' + d.clean_count + ' | Quarantined: ' + d.quarantined_count + ' | Skipped: ' + (d.skipped ? d.skipped.length : 0), 11, true]);
    rows.push(['Quarantined files were NOT merged and NOT hidden.', 10, false]);
    rows.push(['Clean files (PASS):', 12, true]);
    (d.survivors || []).forEach(function(s){ rows.push([s.path + ' — PASS', 10, false]); });
    if (!(d.survivors || []).length) rows.push(['(none)', 10, false]);
    rows.push(['Quarantine list:', 12, true]);
    (d.quarantine || []).forEach(function(q){
      rows.push([q.path + ' — ' + q.verdict, 11, true]);
      (q.findings || []).forEach(function(f){
        rows.push(['  ' + (f.rule_id || '') + ' (' + (f.severity || '') + ', line ' + (f.line || '?') + '): ' + (f.message || ''), 9, false]);
      });
    });
    if (!(d.quarantine || []).length) rows.push(['(none)', 10, false]);
    rows.push(['Skipped files (over 200KB, listed, not hidden):', 12, true]);
    (d.skipped || []).forEach(function(s){ rows.push([s.path + ' — ' + (s.reason || ''), 10, false]); });
    if (!(d.skipped || []).length) rows.push(['(none)', 10, false]);
    if (d.fix_offer) {
      rows.push(['Follow-up — fix offer:', 12, true]);
      rows.push([d.fix_offer.quarantined_count + ' quarantined file(s) x ' + d.fix_offer.price_per_file_cents + ' cents = ' + d.fix_offer.total_price_cents + ' cents maximum. Charged only per file that completes a full assurance cycle.', 10, false]);
      rows.push(['Next step: call POST /scan/batch/fix with confirm=true, or use the Auto-Fix box below.', 10, false]);
    }
    if (d.billing) rows.push(['Charged: ' + (d.billing.charged_cents || 0) + ' cents', 10, false]);
  } else {
    rows.push(['Fixed: ' + (d.fixed ? d.fixed.length : 0) + ' | Still quarantined: ' + (d.still_quarantined ? d.still_quarantined.length : 0) + ' | Charged: ' + (d.charged_cents || 0) + ' cents', 11, true]);
    rows.push(['Fixed files:', 12, true]);
    (d.fixed || []).forEach(function(f){ rows.push([f.path + ' — fixed (' + (f.cycle_price_cents || 25) + ' cents)', 10, false]); });
    if (!(d.fixed || []).length) rows.push(['(none)', 10, false]);
    rows.push(['Still quarantined (no charge):', 12, true]);
    (d.still_quarantined || []).forEach(function(f){ rows.push([f.path + ' — ' + (f.verdict || '') + ' — ' + (f.note || ''), 10, false]); });
    if (!(d.still_quarantined || []).length) rows.push(['(none)', 10, false]);
  }
  return rows;
}
function saveBatchPdf(){
  if (!LAST_BATCH_JOB) return;
  var rows = batchPdfRows(LAST_BATCH_JOB);
  var fname = 'ai-gate-batch-' + (LAST_BATCH_JOB.jobId || 'report') + '.pdf';
  if (window.jspdf && window.jspdf.jsPDF) {
    try {
      var doc = new window.jspdf.jsPDF();
      var y = 14;
      rows.forEach(function(row){
        doc.setFont('helvetica', row[2] ? 'bold' : 'normal');
        doc.setFontSize(row[1]);
        doc.splitTextToSize(row[0], 180).forEach(function(w){
          if (y > 280) { doc.addPage(); y = 14; }
          doc.text(w, 15, y); y += row[1] * 0.55 + 2;
        });
        y += 2;
      });
      doc.save(fname);
      return;
    } catch (e) { /* fall through to the print fallback */ }
  }
  printBatchReport(LAST_BATCH_JOB);
}
function printBatchReport(job){
  var d = job.result;
  var area = document.getElementById('pdfPrintArea');
  if (!area) { area = document.createElement('div'); area.id = 'pdfPrintArea'; document.body.appendChild(area); }
  var h = '<h2>' + escPdfHtml(job.kind === 'fix' ? 'تقرير الإصلاح الجماعي' : 'تقرير الفحص الجماعي') + '</h2>';
  h += '<p>AI Code Security Gate — ' + escPdfHtml(new Date().toISOString()) + '</p>';
  if (job.kind === 'scan') {
    h += '<p><b>' + escPdfHtml(d.summary_ar || d.summary_en || '') + '</b></p>';
    h += '<h3>الملفات السليمة</h3><ul>' + (d.survivors || []).map(function(s){ return '<li>' + escPdfHtml(s.path) + ' — PASS</li>'; }).join('') + '</ul>';
    h += '<h3>قائمة العزل (لم تُدمج ولم تُخفَ)</h3><ul>' + (d.quarantine || []).map(function(q){ return '<li>' + escPdfHtml(q.path) + ' — ' + escPdfHtml(q.verdict) + '</li>'; }).join('') + '</ul>';
    h += '<h3>الملفات المتخطاة</h3><ul>' + (d.skipped || []).map(function(s){ return '<li>' + escPdfHtml(s.path) + '</li>'; }).join('') + '</ul>';
  } else {
    h += '<p><b>' + escPdfHtml(d.summary_ar || d.summary_en || '') + '</b></p>';
    h += '<h3>الملفات المُصلحة</h3><ul>' + (d.fixed || []).map(function(f){ return '<li>' + escPdfHtml(f.path) + '</li>'; }).join('') + '</ul>';
    h += '<h3>ما زالت معزولة (بلا خصم)</h3><ul>' + (d.still_quarantined || []).map(function(f){ return '<li>' + escPdfHtml(f.path) + '</li>'; }).join('') + '</ul>';
  }
  area.innerHTML = h;
  window.print();
}

// ---- Save as PDF (client-side jsPDF; window.print() fallback) ----
// The button for a box stays hidden until that box renders a real result:
// noteResult() is called only on a successful API response (scanTry /
// callTool), never for key/validation/error messages.
var PDF_TOOL_NAMES = {
  'scan': 'Code Security Scan',
  'prompt-gate': 'Prompt Security & PII Gate',
  'memory': 'Agent Context Memory',
  'escrow': 'Agent Escrow & Reputation',
  'media-check': 'Media Provenance',
  'locks': 'Shared Context Locks',
  'proof': 'Provable Agent Behavior',
  'spend': 'Spend Control',
  'shadow': 'Shadow Discovery',
  'brand': 'Brand Guard'
};
var PDF_OUT_BTN = {out: 'scanPdfBtn', pgOut: 'pgPdfBtn', memOut: 'memPdfBtn',
  escOut: 'escPdfBtn', mediaOut: 'mediaPdfBtn', lockOut: 'lockPdfBtn',
  proofOut: 'proofPdfBtn', spendOut: 'spendPdfBtn', shadowOut: 'shadowPdfBtn',
  brandOut: 'brandPdfBtn'};
var LAST_RESULTS = {};
function noteResult(toolId, outId, data){
  LAST_RESULTS[toolId] = {tool: toolId, data: data, at: new Date().toISOString()};
  // Generic boxes name their PDF button <outId>PdfBtn (e.g. genOut-xPdfBtn);
  // the 9 original boxes keep the explicit PDF_OUT_BTN map.
  var btn = document.getElementById(PDF_OUT_BTN[outId] || (outId + 'PdfBtn'));
  if (btn) btn.style.display = '';
}
function pdfSlug(s){ return String(s || 'result').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'result'; }
function pdfFindings(d){
  var f = d.findings;
  if (Array.isArray(f)) return f.map(function(x){
    if (typeof x === 'string') return x;
    if (x && typeof x === 'object') return [x.rule_id, x.severity, x.message, x.path].filter(Boolean).join(' — ');
    return String(x);
  });
  if (Array.isArray(d.reasons)) return d.reasons.slice();
  return [];
}
function pdfEntry(toolId, data, at){
  var d = data || {};
  var status = (d.status !== undefined && d.status !== null) ? d.status : d.verdict;
  if (status === undefined || status === null) {
    if (d.blocked === true) status = 'FAIL';
    else if (d.blocked === false) status = 'PASS';
    else if (d.authorized === true) status = 'PASS';
    else if (d.authorized === false) status = 'FAIL';
    else status = '—';
  }
  var proof = (d.proof !== undefined && d.proof !== null) ? d.proof
    : ((d.proof_hash !== undefined && d.proof_hash !== null) ? d.proof_hash : d.artifact);
  if (proof === undefined || proof === null) proof = JSON.stringify(d, null, 2);
  if (typeof proof !== 'string') proof = JSON.stringify(proof, null, 2);
  return {
    title: PDF_TOOL_NAMES[toolId] || (typeof GENERIC_TOOL_NAMES !== 'undefined' && GENERIC_TOOL_NAMES[toolId]) || toolId,
    tool: toolId,
    status: String(status),
    risk: (d.risk_score === undefined || d.risk_score === null) ? '—' : String(d.risk_score),
    findings: pdfFindings(d),
    proof: proof.slice(0, 2000),
    at: at || new Date().toISOString()
  };
}
function downloadPdf(entry){
  var fname = 'ai-gate-' + pdfSlug(entry.title) + '-' + entry.at.slice(0, 16).replace(/[^0-9]/g, '') + '.pdf';
  if (window.jspdf && window.jspdf.jsPDF) {
    try {
      var doc = new window.jspdf.jsPDF();
      var y = 14;
      var rows = [
        [entry.title, 16, true],
        ['AI Code Security Gate — result saved ' + entry.at, 10, false],
        ['Tool: ' + entry.tool, 11, false],
        ['Status: ' + entry.status, 12, true],
        ['Risk score: ' + entry.risk, 11, false],
        ['Findings (' + entry.findings.length + '):', 12, true]
      ];
      if (!entry.findings.length) rows.push(['(none)', 10, false]);
      entry.findings.forEach(function(f, i){ rows.push([(i + 1) + '. ' + f, 10, false]); });
      rows.push(['Proof / artifact:', 12, true]);
      rows.push([entry.proof, 9, false]);
      rows.forEach(function(row){
        doc.setFont('helvetica', row[2] ? 'bold' : 'normal');
        doc.setFontSize(row[1]);
        doc.splitTextToSize(row[0], 180).forEach(function(w){
          if (y > 280) { doc.addPage(); y = 14; }
          doc.text(w, 15, y); y += row[1] * 0.55 + 2;
        });
        y += 2;
      });
      doc.save(fname);
      return;
    } catch (e) { /* fall through to the print fallback */ }
  }
  printResult(entry);
}
function escPdfHtml(s){ return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function printResult(entry){
  var area = document.getElementById('pdfPrintArea');
  if (!area) { area = document.createElement('div'); area.id = 'pdfPrintArea'; document.body.appendChild(area); }
  area.innerHTML = '<h2>' + escPdfHtml(entry.title) + '</h2>'
    + '<p>AI Code Security Gate — result saved ' + escPdfHtml(entry.at) + '</p>'
    + '<p>Tool: ' + escPdfHtml(entry.tool) + '</p>'
    + '<p><b>Status: ' + escPdfHtml(entry.status) + '</b></p>'
    + '<p>Risk score: ' + escPdfHtml(entry.risk) + '</p>'
    + '<h3>Findings (' + entry.findings.length + ')</h3><ol>'
    + entry.findings.map(function(f){ return '<li>' + escPdfHtml(f) + '</li>'; }).join('')
    + '</ol><h3>Proof / artifact</h3><pre>' + escPdfHtml(entry.proof) + '</pre>';
  window.print();
}
function saveToolPdf(toolId){
  var rec = LAST_RESULTS[toolId];
  if (!rec) return;
  downloadPdf(pdfEntry(toolId, rec.data, rec.at));
}
function saveScanPdf(){ saveToolPdf('scan'); }
captureRef();
fillWallet();
applyLang();
loadSharedKeys();
loadToolKey();
loadMyLinks();
loadMerges();
</script>
<h2 data-i18n="trustTitle">الثقة والخصوصية</h2>
<p data-i18n="trustText">يُفحص كودك في الذاكرة فقط ولا يُحفَظ أبداً؛ ما يُسجَّل هو البصمات (hashes) والنتائج فقط، وتُحفَظ مفاتيح الـ API مجزّأة (hashed)، ولا تُحفَظ محتويات الملفات.</p>
<p data-i18n="founderStory">[قصة المؤسس — مساحة محجوزة: يكتبها المؤسس]</p>
<p><a href="/health" data-i18n="footStatus">حالة الخدمة</a> · <a href="/privacy" data-i18n="footPrivacy">سياسة الخصوصية</a> · <a href="/tools" data-i18n="footTools">أدوات الوكلاء</a> · <a href="https://glama.ai/mcp/connectors/io.github.mohedwa1234-rgb/ai-code-security-gate" data-i18n="footGlama">مدرجة على Glama</a> · <a href="https://mcptry.com/servers/io.github.mohedwa1234-rgb/ai-code-security-gate"><img src="https://mcptry.com/badge/io.github.mohedwa1234-rgb/ai-code-security-gate.svg" alt="mcptry score 100/100" style="vertical-align:middle"></a></p>
</body></html>"""

class FileIn(BaseModel):
    path: str
    content: str

class ScanIn(BaseModel):
    files: list[FileIn] = []
    policy: dict | None = None

@app.get("/", response_class=HTMLResponse)
def home():
    # عنوان محفظة الاستلام يُحقن وقت العرض (فارغاً إن لم تُضبط) —
    # قسم الشراء في الصفحة يخفي النموذج ويُظهر ملاحظة «يفتح قريباً» عندها.
    # صناديق الأدوات الإضافية وقسم الدمج مولّدان من الكتالوج الحي نفسه.
    # بانر المفاتيح المشتركة دائم — لا يُزال بانتهاء عرض الإطلاق، لأن
    # المفاتيح المشتركة تبقى 200 فحص/يوم بعد 31 ديسمبر.
    page = LANDING.replace("__WALLET__", billing.receiving_wallet())
    page = page.replace("<!--EXTRA_TOOLS-->",
                        _landing_extra_tools_html())
    page = page.replace("<!--MERGE_SECTION-->", _landing_merge_html())
    return page

@app.get("/health")
def health(request: Request):
    # المتصفح يطلب HTML فيرى صفحة حالة مقروءة؛ أي عميل آخر (بما فيه
    # خطاف البقاء) يأخذ JSON كما كان — لا يتغير شيء على المراقبة.
    if "text/html" in request.headers.get("accept", ""):
        return HTMLResponse("""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Code Security Gate — status</title>
<style>body{font-family:system-ui,sans-serif;max-width:600px;margin:60px auto;padding:0 16px;line-height:1.7;text-align:center}</style>
</head><body><h1>✅ Service is healthy</h1>
<p>AI Code Security Gate is up and running.</p>
<p>Version 0.1.0</p><p><a href="/">Back to the gate</a></p></body></html>""")
    return {"status": "ok", "service": "ai-code-security-gate", "version": "0.1.0"}

@app.get("/icon.svg")
def icon():
    """شعار البوابة (درع) — يُستخدم favicon وأيقونة الدليل."""
    return FileResponse(Path(__file__).parent / "static" / "icon.svg",
                        media_type="image/svg+xml")


PRIVACY_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Privacy Policy — AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.7}h1{font-size:26px}h2{font-size:19px;margin-top:28px}</style>
</head><body>
<h1>Privacy Policy — AI Code Security Gate</h1>
<p>Last updated: 2026-12-06. Contact: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>

<h2>What we collect</h2>
<ul>
<li><strong>Code you submit for scanning</strong> — it is scanned in memory to produce a PASS / WARN / FAIL verdict. We do <strong>not store your file contents</strong>. For quarantined files we keep only the file path, the verdict, and the IDs of the rules that fired — never the code itself. Provenance records keep only SHA-256 hashes.</li>
<li><strong>API keys</strong> — stored only as SHA-256 hashes, never in plain text. Balances and usage counts (scans, tool calls) are stored per key.</li>
<li><strong>Payments</strong> — USDC transfers on Base are verified on-chain from the public blockchain (transaction hash, sender, amount). We never see your wallet's private keys or seed phrase.</li>
<li><strong>Referrals</strong> — if you buy through a referral link, we store the attribution (referral code and commission owed) so the referrer can be paid.</li>
<li><strong>Trial box</strong> — the free 5-scan trial limits abuse with a SHA-256 hash of your IP address, per day. Your raw IP address is never stored or logged.</li>
</ul>

<h2>Third parties</h2>
<ul>
<li><strong>Google Gemini</strong> — only when you explicitly request an auto-fix: the file you ask to fix is sent to Google's Gemini API to generate the fix. Scans never send your code to Gemini.</li>
<li><strong>Base public RPC</strong> — used only to verify your USDC payment on-chain.</li>
</ul>

<h2>What we never do</h2>
<ul>
<li>We do not sell your data or your code to anyone.</li>
<li>We do not show ads and do not use tracking cookies.</li>
<li>We do not train any AI model on your code.</li>
</ul>

<h2>Your choices</h2>
<p>Stop using the service any time — your API key simply stops being used. To ask about data held under your key, email <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a> from the address associated with your key.</p>

<hr>
<h2 dir="rtl" lang="ar">سياسة الخصوصية — بوابة أمان الكود</h2>
<p dir="rtl" lang="ar">آخر تحديث: 2026-12-06. للتواصل: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>
<ul dir="rtl" lang="ar">
<li><strong>الكود الذي ترسله للفحص</strong> — يُفحص في الذاكرة لإصدار حكم PASS / WARN / FAIL. <strong>لا نحفظ محتوى ملفاتك أبداً.</strong> للملفات المعزولة نحفظ فقط المسار والحكم وأرقام القواعد التي اشتغلت — وليس الكود نفسه. وسجلات الإثبات تحفظ هاش SHA-256 فقط.</li>
<li><strong>مفاتيح API</strong> — تُحفظ كهاش SHA-256 فقط، وليس كنص صريح. والرصيد وعدد الاستخدامات يُحفظان لكل مفتاح.</li>
<li><strong>المدفوعات</strong> — تحويلات USDC على Base تُتحقق منها على البلوكتشين العام (هاش المعاملة والمرسل والمبلغ). لا نرى مفاتيح محفظتك الخاصة أو عبارة الاسترداد أبداً.</li>
<li><strong>الإحالات</strong> — إذا اشتريت عبر رابط إحالة، نحفظ نسبة الإحالة (الكود والعمولة المستحقة) لندفع للمُحيل.</li>
<li><strong>صندوق التجربة</strong> — التجربة المجانية (5 فحوصات) تحدّ من سوء الاستخدام بهاش SHA-256 لعنوان IP الخاص بك، يومياً. لا نحفظ عنوان IP الخام ولا نسجّله.</li>
</ul>
<p dir="rtl" lang="ar"><strong>أطراف ثالثة:</strong> Google Gemini — فقط عندما تطلب إصلاحاً تلقائياً صراحةً: يُرسل الملف الذي تطلب إصلاحه إلى Gemini لتوليد الإصلاح. الفحص نفسه لا يرسل كودك إلى Gemini أبداً. و Base RPC العام — للتحقق من دفعتك بـ USDC على السلسلة فقط.</p>
<p dir="rtl" lang="ar"><strong>ما لا نفعله أبداً:</strong> لا نبيع بياناتك أو كودك لأي جهة. لا نعرض إعلانات ولا نستخدم كوكيز تتبّع. ولا ندرّب أي نموذج ذكاء اصطناعي على كودك.</p>
</body></html>"""


TERMS_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Terms of Service — AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.7}h1{font-size:26px}h2{font-size:19px;margin-top:28px}</style>
</head><body>
<h1>Terms of Service — AI Code Security Gate</h1>
<p>Last updated: 2026-12-10. Contact: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>

<h2>1. What the service does</h2>
<p>AI Code Security Gate scans code (and agent-tool calls) before it merges and returns a PASS / WARN / FAIL verdict, plus agent tools for prompt security, memory, escrow, media provenance, locks, proofs, spend control, shadow discovery and brand guard. A verdict is a point-in-time assessment of the submitted code — it is not a guarantee that the code is safe, and it does not replace human review.</p>

<h2>2. Pricing and payment</h2>
<ul>
<li>Scans cost $0.05 each after the key's free scans are used up. Every new key starts with free scans — 200 during the launch promo until 31 December 2026, 20 otherwise; each free scan is worth $0.05 and is spent first on scans, agent tools and pipelines.</li>
<li>Public agent tools and pipelines are free for direct calls with a gate key; premium tools are paid per call as listed. Fix cycles cost 25¢ per file and are always paid — they never consume free scans.</li>
<li>Payment is in USDC on the Base network, by topping up an API key. Top-ups are verified on-chain and are non-refundable once credited, except where the law requires otherwise.</li>
<li>If a key runs out of credit, scans and tool calls are refused (HTTP 402) until it is topped up.</li>
</ul>

<h2>3. Your API key</h2>
<p>Your API key is your credential. Keep it secret — anyone with it can spend its balance. We store keys only as SHA-256 hashes and cannot recover a lost key; ask for a new one if yours is lost or leaked. You are responsible for all use made with your key.</p>

<h2>4. Acceptable use</h2>
<p>Use the service to scan code you own or are authorized to scan. Do not use it to attack, probe or harm other people's systems, to evade security controls, or to resell access in a way that misrepresents the service. Keys used for abuse, fraud or automated bulk scanning beyond the published limits may be suspended without notice.</p>

<h2>5. Availability and liability</h2>
<p>The service is provided "as is", without warranties of any kind. We aim for high availability but do not guarantee uptime — the service runs on free-tier hosting and may sleep when idle. To the fullest extent allowed by law, our liability for any claim is limited to the amount you paid us in the 12 months before the claim.</p>

<h2>6. Changes</h2>
<p>Prices and these terms may change; the current version is always at this page, and the "Last updated" date above shows when it changed. Continued use after a change means you accept it.</p>

<h2>7. Contact</h2>
<p>Questions, billing issues or abuse reports: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a>. See also the <a href="/privacy">Privacy Policy</a>.</p>

<hr>
<h2 dir="rtl" lang="ar">شروط الخدمة — بوابة أمان الكود</h2>
<p dir="rtl" lang="ar">آخر تحديث: 2026-12-10. للتواصل: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>
<p dir="rtl" lang="ar"><strong>١. ما الذي تقدمه الخدمة:</strong> تفحص الخدمة الكود (واستدعاءات أدوات الوكلاء) قبل الدمج وتعيد حكم PASS / WARN / FAIL، إضافة إلى أدوات وكلاء لأمن المطالبات والذاكرة والضمان وإثبات الوسائط والأقفال والإثباتات وضبط الإنفاق واكتشاف الظل وحماية العلامة. الحكم تقييم لحظي للكود المُرسل — وليس ضماناً بأن الكود آمن، ولا يغني عن المراجعة البشرية.</p>
<p dir="rtl" lang="ar"><strong>٢. الأسعار والدفع:</strong> الفحص ٠٫٠٥ دولار بعد أول ٢٠ فحصاً مجانياً لكل مفتاح. أدوات الوكلاء والخطوط ١–١٣ سنتاً لكل استدعاء حسب القائمة، ودورة الإصلاح ٢٥ سنتاً للملف. الدفع بـ USDC على شبكة Base بشحن رصيد المفتاح، ويُتحقق من الدفع على السلسلة، والشحن غير قابل للاسترداد بعد إضافته إلا بما يوجبه القانون. عند نفاد الرصيد تُرفض الفحوصات (HTTP 402) حتى الشحن.</p>
<p dir="rtl" lang="ar"><strong>٣. مفتاح API الخاص بك:</strong> مفتاحك هو بيانات اعتمادك — حافظ عليه سراً، فمن يملكه يستطيع صرف رصيده. نحفظ المفاتيح كهاش SHA-256 فقط ولا نستطيع استرجاع مفتاح مفقود؛ اطلب مفتاحاً جديداً إذا فُقد أو تسرب. أنت مسؤول عن كل استخدام يتم بمفتاحك.</p>
<p dir="rtl" lang="ar"><strong>٤. الاستخدام المقبول:</strong> استخدم الخدمة لفحص كود تملكه أو مخوّل بفحصه. لا تستخدمها لمهاجمة أنظمة الآخرين أو فحصها أو الإضرار بها، أو للتحايل على ضوابط الأمان، أو لإعادة بيع الوصول بطريقة تُضلل عن الخدمة. المفاتيح المستخدمة في سوء استخدام أو احتيال أو فحص جماعي آلي يتجاوز الحدود المعلنة قد تُعلَّق دون إشعار.</p>
<p dir="rtl" lang="ar"><strong>٥. التوفر والمسؤولية:</strong> الخدمة تُقدَّم «كما هي» دون أي ضمانات. نسعى لتوفر عالٍ لكن دون ضمان — الخدمة تعمل على استضافة مجانية وقد تنام عند الخمول. وإلى أقصى حد يسمح به القانون، مسؤوليتنا عن أي مطالبة محدودة بالمبلغ الذي دفعته لنا خلال ١٢ شهراً قبل المطالبة.</p>
<p dir="rtl" lang="ar"><strong>٦. التغييرات:</strong> الأسعار وهذه الشروط قد تتغير؛ النسخة الحالية دائماً في هذه الصفحة، وتاريخ «آخر تحديث» أعلاه يبين موعد التغيير. استمرار الاستخدام بعد التغيير يعني قبوله.</p>
<p dir="rtl" lang="ar"><strong>٧. التواصل:</strong> للأسئلة أو مشاكل الفوترة أو الإبلاغ عن سوء استخدام: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a>. راجع أيضاً <a href="/privacy">سياسة الخصوصية</a>.</p>
</body></html>"""


REFUNDS_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Refund Policy — AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;line-height:1.7}h1{font-size:26px}h2{font-size:19px;margin-top:28px}</style>
</head><body>
<h1>Refund Policy — AI Code Security Gate</h1>
<p>Last updated: 2026-12-11. Contact: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>

<h2>1. Card payments (via Paddle)</h2>
<p>One-time top-ups bought by card are refundable in full within 14 days of purchase if the purchased scans have not been used. If some scans were already used, we refund the unused balance. Refunds go back to the original payment card through Paddle, usually within 5–10 business days.</p>

<h2>2. USDC top-ups</h2>
<p>USDC top-ups verified on-chain are non-refundable once credited to an API key, because the blockchain transaction is final. The exception is a proven billing error (for example a duplicate charge or credit never received): in that case we re-credit the key or refund in USDC.</p>

<h2>3. Free scans</h2>
<p>Free scans (200 during the launch promo until 31 December 2026, 20 otherwise) involve no payment, so there is nothing to refund.</p>

<h2>4. How to request a refund</h2>
<p>Email <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a> with your key ID (never send the key value itself) and the transaction or order ID. We reply within 3 business days. Please contact us first before opening a chargeback — chargebacks freeze the key while the dispute is reviewed.</p>

<h2>5. Changes</h2>
<p>This policy may change; the current version is always at this page. See also the <a href="/terms">Terms of Service</a> and <a href="/privacy">Privacy Policy</a>.</p>

<hr>
<h2 dir="rtl" lang="ar">سياسة الاسترداد — بوابة أمان الكود</h2>
<p dir="rtl" lang="ar">آخر تحديث: 2026-12-11. للتواصل: <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a></p>
<p dir="rtl" lang="ar"><strong>١. الدفع بالبطاقة (عبر Paddle):</strong> الشحنات لمرة واحدة المدفوعة بالبطاقة قابلة للاسترداد كاملاً خلال ١٤ يوماً من الشراء إذا لم تُستخدم الفحوصات المشتراة. وإذا استُخدم جزء منها، نسترد الرصيد غير المستخدم. يُعاد المبلغ إلى البطاقة الأصلية عبر Paddle، عادة خلال ٥–١٠ أيام عمل.</p>
<p dir="rtl" lang="ar"><strong>٢. شحن USDC:</strong> شحنات USDC المُتحقق منها على السلسلة غير قابلة للاسترداد بعد إضافتها إلى المفتاح، لأن معاملة البلوكشين نهائية. الاستثناء هو خطأ فوترة مثبت (مثل خصم مكرر أو رصيد لم يصل): حينها نعيد شحن المفتاح أو نسترد بـ USDC.</p>
<p dir="rtl" lang="ar"><strong>٣. الفحوصات المجانية:</strong> لا دفع فيها، فلا استرداد.</p>
<p dir="rtl" lang="ar"><strong>٤. كيف تطلب استرداداً:</strong> راسل <a href="mailto:MohEdwa1234@gmail.com">MohEdwa1234@gmail.com</a> مع معرّف مفتاحك (لا ترسل قيمة المفتاح نفسها) ومعرّف المعاملة أو الطلب. نرد خلال ٣ أيام عمل. رجاءً تواصل معنا أولاً قبل فتح نزاع استرداد (chargeback) — النزاع يجمّد المفتاح أثناء المراجعة.</p>
<p dir="rtl" lang="ar"><strong>٥. التغييرات:</strong> قد تتغير هذه السياسة؛ النسخة الحالية دائماً في هذه الصفحة. راجع أيضاً <a href="/terms">شروط الخدمة</a> و<a href="/privacy">سياسة الخصوصية</a>.</p>
</body></html>"""


@app.get("/privacy", response_class=HTMLResponse)
def privacy():
    """صفحة سياسة الخصوصية — مطلوبة لدليل Claude Connectors."""
    return PRIVACY_HTML


@app.get("/terms", response_class=HTMLResponse)
def terms():
    """صفحة شروط الخدمة — مطلوبة لدليل إضافات ChatGPT
    (termsOfServiceURL) ولدليل Claude Connectors."""
    return TERMS_HTML


@app.get("/refunds", response_class=HTMLResponse)
def refunds():
    """صفحة سياسة الاسترداد — مطلوبة لتحقق Paddle."""
    return REFUNDS_HTML


@app.get("/.well-known/openai-apps-challenge")
def openai_apps_challenge():
    """Domain-verification challenge for OpenAI's Plugin Directory.

    OpenAI's Apps/Plugin docs (verified 2026-12-10): the portal
    issues a verification token when the owner starts domain
    verification; the token must be served as PLAIN TEXT (no JSON
    wrapper, no HTML) at
    ``https://<MCP host>/.well-known/openai-apps-challenge``.
    The owner pastes the token into the Render env var
    ``OPENAI_APPS_CHALLENGE_TOKEN`` — it is never committed to the
    repo. Until it is set, this endpoint 404s (the portal's "Verify
    Domain" step fails until then, which is expected)."""
    token = os.environ.get("OPENAI_APPS_CHALLENGE_TOKEN", "").strip()
    if not token:
        return JSONResponse(
            {"detail": "challenge token not configured"},
            status_code=404)
    return Response(content=token, media_type="text/plain")


@app.post("/scan")
def scan_code(payload: ScanIn, request: Request,
              x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """فحص فوري — يتطلب X-API-Key صالحاً (بدونه 401؛ لا تجربة مجانية).
    يُخصم 5 سنت من الفحوصات المجانية أولاً ثم من الرصيد، وعند نفاد
    الاثنين يرجع 402 مع تعليمات الدفع بـ USDC على Base. طلبات أسواق
    الـ API الوكيلة (RapidAPI/Zyla، سر مشترك صحيح) تُقبل بلا مفتاح
    وبلا خصم — السوق تحاسبها. قائمة ملفات فارغة تُرفض 400 قبل أي خصم."""
    via = _marketplace_via(request)
    if via:
        billing_info = {"via": via, "charged_cents": 0,
                        "note": f"billed by {via}"}
        row = None
    else:
        row = _require_key(x_api_key)
    if not payload.files:
        raise HTTPException(status_code=400,
                            detail="no files to scan — send at least one file")
    if not via:
        try:
            billing_info = billing.charge(row["id"], endpoint="scan")
        except billing.InsufficientBalance as e:
            raise HTTPException(
                status_code=402,
                detail=billing.payment_instructions(e.balance_cents,
                                                    e.free_scans_left))
    findings = []
    for f in payload.files:
        findings.extend(_scan_text(f.path, f.content))
    policy = load_policy()
    if payload.policy:
        policy.update({k: v for k, v in payload.policy.items() if k in policy})
    decision = decide(findings, policy)
    result = {"verdict": decision["verdict"], "counts": decision["counts"],
              "secrets": decision["secrets"], "reasons": decision["reasons"],
              "findings": findings, "files_scanned": len(payload.files),
              "billing": billing_info}
    return result


# ---- صندوق التجربة المحدود من صفحة الهبوط (بلا مفتاح وبلا فوترة) ----
TRY_MAX_CONTENT = 10000
TRY_DAILY_PER_IP = 20
_try_ip_day: dict = {"day": "", "ips": {}}


def _try_client_ip_hash(request: Request) -> str:
    """هاش SHA-256 لعنوان IP — لا يُسجَّل العنوان الخام أبداً."""
    xff = request.headers.get("x-forwarded-for", "")
    ip = (xff.split(",")[0].strip() if xff else "") or (
        request.client.host if request.client else "unknown")
    return hashlib.sha256(ip.encode()).hexdigest()


def _try_ip_used(ip_hash: str, day: str) -> int:
    if _try_ip_day["day"] != day:
        _try_ip_day["day"] = day
        _try_ip_day["ips"] = {}
    return _try_ip_day["ips"].get(ip_hash, 0)


def _try_ip_bump(ip_hash: str, day: str) -> None:
    if _try_ip_day["day"] != day:
        _try_ip_day["day"] = day
        _try_ip_day["ips"] = {}
    _try_ip_day["ips"][ip_hash] = _try_ip_day["ips"].get(ip_hash, 0) + 1


class TryIn(BaseModel):
    files: list[FileIn] = []


@app.post("/scan/try")
def scan_try(payload: TryIn, request: Request):
    """تجربة مجانية محدودة من صندوق التجربة في صفحة الهبوط — ملف واحد
    حتى 10KB، بلا مفتاح وبلا فوترة وبلا قياس. حد المتصفح 5 محاولات
    (localStorage)؛ والخادم يفرض سقفاً احتياطياً 20 محاولة يومياً لكل
    IP (هاش SHA-256 فقط — لا يُحفظ العنوان الخام ولا يُسجَّل)."""
    if len(payload.files) != 1:
        raise HTTPException(status_code=400,
                            detail="exactly one file is required")
    f = payload.files[0]
    if len(f.content) > TRY_MAX_CONTENT:
        raise HTTPException(
            status_code=400,
            detail=f"file too large: max {TRY_MAX_CONTENT} chars")
    day = datetime.now(timezone.utc).date().isoformat()
    ip_hash = _try_client_ip_hash(request)
    if _try_ip_used(ip_hash, day) >= TRY_DAILY_PER_IP:
        raise HTTPException(
            status_code=429,
            detail="daily trial limit reached — buy a key to keep scanning")
    policy = load_policy()
    verdict, findings = _scan_one(f.path, f.content, policy)
    decision = decide(findings, policy)
    _try_ip_bump(ip_hash, day)
    # Best-effort durable trial record (hash only — the raw IP is never
    # stored). A storage error must NEVER break the trial; the in-memory
    # 20/day backstop above stays the enforcement.
    try:
        suite_common.record_trial_ip(ip_hash)
    except Exception:
        pass
    return {"verdict": verdict, "counts": decision["counts"],
            "secrets": decision["secrets"], "reasons": decision["reasons"],
            "findings": findings, "files_scanned": 1}


# ---- الفحص الجماعي التلقائي + قائمة العزل + الإصلاح المدفوع ----
# القاعدة الذهبية: لا يُخفى أي ملف فيه مشكلة أبداً. كل ملف بحكم WARN أو FAIL
# يظهر في قائمة عزل ظاهرة مع نتائجه، والتقرير يقول ذلك صراحة للعميل.

def _scan_text(path: str, content: str) -> list[dict]:
    """فحص ملف واحد — الكاشفات المدمجة + درع MCP (لتكوينات mcp.json
    تلقائياً). نقطة الربط الوحيدة لكل مسارات الفحص في هذا الملف."""
    return mcp_shield.scan_text_full(path, content)


def _scan_one(path: str, content: str, policy: dict):
    """افحص ملفاً واحداً — يرجع (الحكم، النتائج)."""
    findings = _scan_text(path, content)
    return decide(findings, policy)["verdict"], findings


def _require_key(x_api_key: str | None) -> dict:
    row = billing.verify_key(x_api_key or "")
    if row is None:
        raise HTTPException(status_code=401, detail="invalid API key")
    return row


def _batch_summary_ar(scanned: int, clean: int, quarantined: int, skipped: int) -> str:
    s = (f"تم فحص {scanned} ملف، {clean} سليم، "
         f"{quarantined} تم عزلهم (ولم يتم دمجهم لحمايتك)")
    if skipped:
        s += (f" — وتم تخطي {skipped} ملف (أكبر من 200KB) دون فحص، "
              f"وهي ظاهرة في قائمة التخطي ولم تُخفَ.")
    return s


def _batch_report_markdown(total: int, scanned: int, clean: int, quarantined: int,
                           skipped: list, survivors: list, quarantine: list,
                           fix_offer: dict) -> str:
    lines = [
        "## 🛡️ AI Code Security Gate — تقرير الفحص الجماعي",
        "",
        f"- الملفات المستلمة: {total} | الملفات المفحوصة: {scanned} | "
        f"السليمة: {clean} | المعزولة: {quarantined} | المتخطاة: {len(skipped)}",
        "",
        "**الملفات المعزولة لم تُدمج ولم تُخفَ** — هي ظاهرة في القائمة أدناه "
        "لحمايتك، ويمكنك مراجعتها وإصلاحها قبل دمجها.",
        "",
    ]
    if survivors:
        lines.append("### ✅ الملفات السليمة")
        lines.append("")
        for s in survivors:
            lines.append(f"- `{s['path']}` — {s['verdict']}")
        lines.append("")
    if quarantine:
        lines.append("### 🚫 قائمة العزل (Quarantine)")
        lines.append("")
        lines.append("| الملف | الحكم | المشاكل |")
        lines.append("|---|---|---|")
        for q in quarantine:
            issues = "; ".join(
                f"`{f['rule_id']}` ({f['severity']}, سطر {f['line']})"
                for f in q["findings"])
            lines.append(f"| `{q['path']}` | {q['verdict']} | {issues or '—'} |")
        lines.append("")
        lines.append(f"**عرض الإصلاح:** {fix_offer['quarantined_count']} ملف معزول × "
                     f"{fix_offer['price_per_file_cents']} سنت = "
                     f"{fix_offer['total_price_cents']} سنت كحد أقصى — "
                     f"ولا يُخصم إلا عن الملف الذي يُصلح فعلاً ويجتاز إعادة الفحص.")
        lines.append("")
    if skipped:
        lines.append("### ⏭️ الملفات المتخطاة (لم تُفحص — ظاهرة هنا)")
        lines.append("")
        for s in skipped:
            lines.append(f"- `{s['path']}` — {s['reason']}")
        lines.append("")
    if not quarantine and not skipped:
        lines.append("لا توجد ملفات معزولة — كل الملفات المفحوصة سليمة. 🎉")
        lines.append("")
    lines.append("_تم الفحص بواسطة AI Code Security Gate._")
    return "\n".join(lines)


class BatchIn(BaseModel):
    files: list[FileIn] = []


def _execute_scan_batch(key_id: int | None, to_scan: list, skipped: list,
                        total_files: int, via: str | None,
                        job_id: str | None = None) -> dict:
    """نفّذ فحص دفعة كاملاً وأرجع نتيجة POST /scan/batch نفسها.

    يُستدعى مباشرة للدفعات الصغيرة، ومن خيط عامل للدفعات الكبيرة.
    key_id=None تعني مكالمة موكَّلة من سوق (بلا مفتاح بوابة وبلا خصم).
    job_id إن وُجد يُحدَّث تقدّمه كل 10 ملفات وعند الانتهاء.
    """
    policy = load_policy()
    via_proxy = via is not None
    survivors, quarantine = [], []
    charged_total = 0
    scanned = 0
    for f in to_scan:
        if not via_proxy:
            try:
                info = billing.charge(key_id, endpoint="scan/batch")
            except billing.InsufficientBalance as e:
                raise HTTPException(
                    status_code=402,
                    detail=billing.payment_instructions(e.balance_cents,
                                                        e.free_scans_left))
            charged_total += info["charged_cents"]
        verdict, findings = _scan_one(f.path, f.content, policy)
        if verdict == "PASS":
            survivors.append({"path": f.path, "verdict": verdict})
        else:
            quarantine.append({"path": f.path, "verdict": verdict,
                               "findings": findings,
                               "fix_price_cents": fixer.CYCLE_PRICE_CENTS})
        scanned += 1
        if job_id and (scanned % 10 == 0 or scanned == len(to_scan)):
            jobs.update_progress(job_id, scanned, len(survivors),
                                 len(quarantine), len(skipped), charged_total)

    if not via_proxy:
        telemetry.record_batch_scan(key_id, len(to_scan),
                                    len(survivors), quarantine)

    fix_offer = {
        "price_per_file_cents": fixer.CYCLE_PRICE_CENTS,
        "quarantined_count": len(quarantine),
        "total_price_cents": len(quarantine) * fixer.CYCLE_PRICE_CENTS,
        "note": ("Fixing is optional and charged only per file that completes "
                 "a full assurance cycle (fix + double verification + "
                 "provenance record) — 25¢ per completed cycle. "
                 "Call POST /scan/batch/fix with confirm=true."),
    }
    result = {
        "total": total_files,
        "clean_count": len(survivors),
        "quarantined_count": len(quarantine),
        "skipped": skipped,
        "survivors": survivors,
        "quarantine": quarantine,
        "fix_offer": fix_offer,
        "summary_ar": _batch_summary_ar(len(to_scan), len(survivors),
                                        len(quarantine), len(skipped)),
        "summary_en": (f"Scanned {len(to_scan)} files: {len(survivors)} clean, "
                       f"{len(quarantine)} quarantined (not merged, for your protection)"
                       + (f", {len(skipped)} skipped (over 200KB, listed, not hidden)."
                          if skipped else ".")),
        "report_markdown": _batch_report_markdown(
            total_files, len(to_scan), len(survivors), len(quarantine),
            skipped, survivors, quarantine, fix_offer),
    }
    if via_proxy:
        result["billing"] = {"via": via, "charged_cents": charged_total,
                             "note": f"billed by {via}"}
    else:
        fresh = billing.get_key_by_id(key_id)
        info = billing.balance_info(fresh)
        info["charged_cents"] = charged_total
        result["billing"] = info
    return result


def _scan_job_worker(job_id: str, key_id: int, to_scan: list, skipped: list,
                     total_files: int) -> None:
    """خيط عامل دفعة كبيرة: ينفّذ الفحص ويختم المهمة done/failed."""
    try:
        result = _execute_scan_batch(key_id, to_scan, skipped, total_files,
                                     via=None, job_id=job_id)
        jobs.finish_job(job_id, "done", result)
    except Exception as e:  # noqa: BLE001 — المهمة يجب أن تنتهي بحالة لا أن تموت صامتة
        logger.exception("batch job %s failed", job_id)
        jobs.finish_job(job_id, "failed", None, error=str(e))


@app.post("/scan/batch")
def scan_batch(payload: BatchIn, request: Request,
               x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """فحص جماعي تلقائي بلا حد لعدد الملفات — يتطلب X-API-Key صالحاً
    (بدونه 401؛ لا تجربة مجانية). PASS → الناجون، WARN/FAIL → العزل
    (ظاهر دائماً مع النتائج). الملف الأكبر من 200KB يُتخطى بشفافية في
    قائمة `skipped` ولا يُخفى. يُخصم 5 سنت لكل ملف يُفحص (المجاني
    أولاً)؛ ويُتحقق من الرصيد مسبقاً فيرجع 402 ولا يفحص شيئاً عند عدم
    كفايته. الدفعة حتى 100 ملف تعمل مباشرة وتُرجع النتيجة فوراً (مع
    job_id للتتبع)؛ الأكبر تعمل كمهمة خلفية وتُرجع 202 مع job_id،
    وتُتابَع عبر GET /scan/batch/jobs/<id>."""
    to_scan = []
    skipped = []
    for f in payload.files:
        if len(f.content) > MAX_FILE_CHARS:
            skipped.append({"path": f.path,
                            "reason": f"file too large ({len(f.content)} chars > "
                                      f"{MAX_FILE_CHARS}) — skipped, not scanned, not hidden"})
        else:
            to_scan.append(f)

    via = _marketplace_via(request)
    via_proxy = via is not None
    if via_proxy:
        # المكالمات الموكَّلة بلا مفتاح بوابة: تعمل مباشرة كما قبل، بلا مهمة.
        return _execute_scan_batch(None, to_scan, skipped,
                                   len(payload.files), via)

    key_row = _require_key(x_api_key)
    # تحقق مسبق من الرصيد لكل الدفعة قبل فحص أي ملف
    free_left = billing.free_scans_left(key_row)
    payable = max(0, len(to_scan) - free_left)
    required = payable * billing.PRICE_PER_SCAN_CENTS
    if key_row["balance_cents"] < required:
        raise HTTPException(status_code=402, detail={
            "error": "insufficient_balance",
            "message": ("Batch not scanned: balance cannot cover the whole batch. "
                        "Top up $10 in USDC for 200 scans to continue — "
                        "see " + billing.PRICING_URL),
            "required_cents": required,
            "available_cents": key_row["balance_cents"],
            "free_scans_left": free_left,
            "files_to_scan": len(to_scan),
            "price_cents": billing.PRICE_PER_SCAN_CENTS,
            "pay": billing.payment_instructions(
                key_row["balance_cents"], free_left)["pay"],
            "upgrade": billing.upgrade_block(),
        })

    job_id = jobs.create_job(key_row["id"], "scan", len(to_scan))
    if len(to_scan) <= SYNC_BATCH_LIMIT:
        result = _execute_scan_batch(key_row["id"], to_scan, skipped,
                                     len(payload.files), via=None,
                                     job_id=job_id)
        jobs.finish_job(job_id, "done", result)
        result["job_id"] = job_id
        return result
    thread = threading.Thread(
        target=_scan_job_worker,
        args=(job_id, key_row["id"], to_scan, skipped, len(payload.files)),
        daemon=True)
    thread.start()
    return JSONResponse(status_code=202, content={
        "job_id": job_id,
        "kind": "scan",
        "status": "queued",
        "total_files": len(to_scan),
        "skipped_count": len(skipped),
        "status_url": f"/scan/batch/jobs/{job_id}",
        "message": ("Batch started as a background job — poll "
                    "GET /scan/batch/jobs/<job_id> for progress and the result."),
    })


@app.get("/scan/batch/jobs")
def list_batch_jobs(request: Request,
                    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
                    limit: int = Query(default=20, ge=1, le=100)):
    """أحدث مهام الدفعات الجماعية لمفتاحك، الأحدث أولاً (بحد أقصى 100)."""
    key_row = _require_key(x_api_key)
    return {"jobs": jobs.list_jobs(key_row["id"], limit=limit)}


@app.get("/scan/batch/jobs/{job_id}")
def get_batch_job(job_id: str, request: Request,
                  x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """حالة مهمة دفعة واحدة + تقدّمها الحي + نتيجتها الكاملة عند اكتمالها.

    status: queued / running / done / failed / interrupted. مهمة مفتاح
    آخر تبدو غير موجودة (404) — تماماً مثل الدمج.
    """
    key_row = _require_key(x_api_key)
    job = jobs.get_job(job_id)
    if job is None or job["key_id"] != key_row["id"]:
        raise HTTPException(status_code=404, detail="job not found")
    return job


class FixFileIn(BaseModel):
    path: str
    content: str
    findings: list[dict] | None = None


class BatchFixIn(BaseModel):
    files: list[FixFileIn] = []
    confirm: bool = False


@app.post("/scan/batch/fix")
def fix_batch(payload: BatchFixIn, request: Request,
              x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """دورة أمان مكتملة للملفات المعزولة (25 سنت لكل ملف يكمل الدورة فقط).
    الدورة = إصلاح بالذكاء الاصطناعي (Gemini) + إعادة فحص كاملة بالمحرك
    + تحقق مزدوج مستقل (gate/verify.py: AST أو أداة مختلفة مثل
    Bandit/Semgrep عند توفرها) + سجل إثبات مرتبط بالهاش. يتطلب X-API-Key.
    بلا confirm=true يرجع عرض السعر فقط دون خصم أو إصلاح. مع confirm=true:
    يُخصم 25 سنت فقط عما يكمل الدورة كاملة — ما يفشل في أي خطوة يبقى في
    العزل مجاناً. بلا حد لعدد الملفات: الدفعة حتى 100 ملف تعمل مباشرة،
    والأكبر تعمل كمهمة خلفية (202 + job_id) تُتابَع عبر
    GET /scan/batch/jobs/<id>."""
    via_proxy = _marketplace_via(request) is not None
    key_row = None if via_proxy else _require_key(x_api_key)
    price = fixer.CYCLE_PRICE_CENTS
    n = len(payload.files)
    if not payload.confirm:
        return {
            "status": "awaiting_confirmation",
            "files": [f.path for f in payload.files],
            "price_per_file_cents": price,
            "file_count": n,
            "total_price_cents": n * price,
            "cycle_includes": [
                "AI fix (Gemini)",
                "full engine re-scan",
                "independent double verification (AST-based, or "
                "Bandit/Semgrep when installed)",
                "hash-chained provenance record (append-only)",
            ],
            "end_to_end_per_file_cents": billing.PRICE_PER_SCAN_CENTS + price,
            "explanation_ar": (
                "دورة أمان مكتملة لكل ملف: إصلاح بالذكاء الاصطناعي، ثم إعادة "
                "فحص كاملة بالمحرك، ثم تحقق مستقل بأداة مختلفة (AST أو "
                "Bandit/Semgrep عند توفرها) يؤكد اختفاء كل قاعدة أصلية، ثم "
                "سجل إثبات مرتبط بالهاش لا يمكن تعديله. الخصم (25 سنت) يتم "
                "فقط عن الملف الذي يكمل الدورة كاملة؛ أما الملف الذي يفشل "
                "في أي خطوة فيبقى في العزل دون أي خصم. التكلفة الكاملة "
                "للملف من الفحص حتى الإصلاح المكتمل: 30 سنتاً (5 فحص + 25 "
                "دورة). أرسل نفس الطلب مع confirm=true للمتابعة."),
            "explanation_en": (
                "A complete assurance cycle per file: AI fix, then a full "
                "engine re-scan, then an independent verification with a "
                "different method (AST-based, or Bandit/Semgrep when "
                "installed) confirming every original rule is gone, then a "
                "hash-chained provenance record. You are charged 25¢ only "
                "for a file that completes the whole cycle; files that fail "
                "any step stay in quarantine at no charge. End-to-end cost "
                "per file from scan to completed fix: 30¢ (5¢ scan + 25¢ "
                "cycle). Send the same request with confirm=true to proceed."),
        }
    if not fixer.is_configured():
        raise HTTPException(
            status_code=503,
            detail="auto-fix unavailable: GEMINI_API_KEY is not configured on the server")
    required = n * price
    if not via_proxy:
        fresh = billing.verify_key(x_api_key)
        if fresh["balance_cents"] < required:
            raise HTTPException(status_code=402, detail={
                "error": "insufficient_balance",
                "message": "Fix not started: balance cannot cover the maximum cycle cost. "
                           "You are charged only for files that complete the full assurance "
                           "cycle, but the full amount must be available upfront.",
                "required_cents": required,
                "available_cents": fresh["balance_cents"],
                "price_per_file_cents": price,
                "file_count": n,
                "pay": billing.payment_instructions(fresh["balance_cents"], 0)["pay"],
                "upgrade": billing.upgrade_block(),
            })

    if via_proxy:
        # المكالمات الموكَّلة: تعمل مباشرة كما قبل، بلا مهمة.
        return _execute_fix_batch(None, payload.files, price, True)
    if n <= SYNC_BATCH_LIMIT:
        job_id = jobs.create_job(key_row["id"], "fix", n)
        result = _execute_fix_batch(key_row["id"], payload.files, price,
                                    False, job_id)
        jobs.finish_job(job_id, "done", result)
        result["job_id"] = job_id
        return result
    job_id = jobs.create_job(key_row["id"], "fix", n)
    thread = threading.Thread(
        target=_fix_job_worker,
        args=(job_id, key_row["id"], payload.files, price),
        daemon=True)
    thread.start()
    return JSONResponse(status_code=202, content={
        "job_id": job_id,
        "kind": "fix",
        "status": "queued",
        "total_files": n,
        "status_url": f"/scan/batch/jobs/{job_id}",
        "message": ("Fix batch started as a background job — poll "
                    "GET /scan/batch/jobs/<job_id> for progress and the result."),
    })


def _execute_fix_batch(key_id: int | None, files: list, price: int,
                       via_proxy: bool, job_id: str | None = None) -> dict:
    """نفّذ دورات إصلاح جماعية وأرجع نتيجة POST /scan/batch/fix نفسها.

    يُستدعى مباشرة للدفعات الصغيرة، ومن خيط عامل للدفعات الكبيرة.
    key_id=None تعني مكالمة موكَّلة من سوق (بلا مفتاح بوابة وبلا خصم).
    """
    policy = load_policy()
    n = len(files)
    fixed, still = [], []
    charged_total = 0
    files_charged = 0
    quota_hit = False

    def _fix_one(f):
        nonlocal charged_total, files_charged, quota_hit
        if quota_hit:
            still.append({"path": f.path, "verdict": "FAIL",
                          "findings": f.findings or _scan_text(f.path, f.content),
                          "note": "fixer quota exhausted — try again later, no charge"})
            return
        findings = f.findings if f.findings is not None else _scan_text(f.path, f.content)
        # الدورة المكتملة نفسها (gate/assurance.py) — يشاركها بوت GitHub.
        try:
            result = assurance.run_assurance_cycle(
                f.path, f.content, findings, policy,
                key_id=key_id, via_proxy=via_proxy)
        except fixer.FixerQuotaExhausted:
            quota_hit = True
            still.append({"path": f.path,
                          "verdict": decide(findings, policy)["verdict"],
                          "findings": findings,
                          "note": "fixer quota exhausted — try again later, no charge"})
            return
        if result["status"] == "clean":
            fixed.append({"path": f.path, "content": f.content,
                          "note": "already clean — no fix needed, no charge"})
            return
        if result["status"] == "still":
            entry = {"path": f.path, "verdict": result["verdict"],
                     "findings": result["findings"], "note": result["note"]}
            if "detected_by" in result:
                entry["detected_by"] = result["detected_by"]
            if "verified_by" in result:
                entry["verified_by"] = result["verified_by"]
            still.append(entry)
            return
        # الدورة مكتملة: الخصم وسجل الإثبات تمّا داخل run_assurance_cycle.
        charged_total += result["charged_cents"]
        files_charged += 1
        fixed.append({"path": f.path, "content": result["content"],
                      "detected_by": result["detected_by"],
                      "verified_by": result["verified_by"],
                      "cycle_price_cents": price,
                      "provenance_record_id": result["provenance_record_id"],
                      "provenance_record_hash": result["provenance_record_hash"]})
        if not via_proxy:
            telemetry.record_cycle_completed(key_id, f.path)

    for f in files:
        _fix_one(f)
        done = len(fixed) + len(still)
        if job_id and (done % 10 == 0 or done == n):
            jobs.update_progress(job_id, done, len(fixed), len(still), 0,
                                 charged_total)
    if via_proxy:
        balance = {"balance_cents": 0}
    else:
        balance = billing.balance_info(billing.get_key_by_id(key_id))
    return {
        "fixed": fixed,
        "still_quarantined": still,
        "charged_cents": charged_total,
        "files_charged": files_charged,
        "new_balance_cents": balance["balance_cents"],
        "summary_ar": (f"تم إكمال دورة الأمان لـ {len(fixed)} من أصل {n} ملفاً، وخصم "
                       f"{charged_total} سنت (25 سنت لكل دورة مكتملة). الملفات التي "
                       f"لم تكمل الدورة بقيت في العزل دون أي خصم."),
        "summary_en": (f"Completed assurance cycles for {len(fixed)} of {n} files, "
                       f"charged {charged_total} cents (25¢ per completed cycle). "
                       f"Files that did not complete the cycle stayed in quarantine "
                       f"at no charge."),
    }


def _fix_job_worker(job_id: str, key_id: int, files: list, price: int) -> None:
    """خيط عامل دفعة إصلاح كبيرة: ينفّذ الدورات ويختم المهمة done/failed."""
    try:
        result = _execute_fix_batch(key_id, files, price, False, job_id)
        jobs.finish_job(job_id, "done", result)
    except Exception as e:  # noqa: BLE001 — المهمة يجب أن تنتهي بحالة لا أن تموت صامتة
        logger.exception("fix job %s failed", job_id)
        jobs.finish_job(job_id, "failed", None, error=str(e))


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
        findings.extend(_scan_text(f.path, f.content))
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


# ---- بوت GitHub التلقائي: يفحص الـ PR، يعلّق، ويفتح PR إصلاح ----

class GitHubBotIn(BaseModel):
    repository: str | dict | None = None
    pull_number: int | None = None
    pull_request: dict | None = None
    installation: dict | None = None
    action: str | None = None
    head_sha: str | None = None
    base_ref: str | None = None
    auto_fix: bool = True
    dry_run: bool = False
    files: list[FileIn] = []
    api_key: str | None = None


@app.post("/webhook/github/bot")
async def github_bot_webhook(payload: GitHubBotIn, request: Request,
                             x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """بوت PR تلقائي — يجلب ملفات الـ PR من GitHub، يفحصها، ينشر تعليقاً
    بالحكم، وعند اكتمال أي دورة إصلاح يفتح PR إصلاح بالملفات المُصلحة.
    يقبل شكل حدث GitHub الحقيقي ({repository: {full_name}, pull_request:
    {number, head: {sha}, base: {ref}}}) أو الشكل المبسط ({repository:
    "owner/repo", pull_number, head_sha, base_ref}).
    المصادقة — وضعان:
    - GitHub App (عند ضبط GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY +
      GITHUB_APP_WEBHOOK_SECRET): يتحقق من توقيع X-Hub-Signature-256
      (401 عند غيابه أو خطئه)، ثم يستبدل JWT برمز تثبيت للطلب.
    - PAT (احتياطي): بلا متغيرات الـ App يرجع GITHUB_BOT_TOKEN كما كان.
    - بلا أي مصادقة على الخادم يرجع 503 مع تعليمات الإعداد.
    - فحص الـ PR نفسه مجاني (نقطة اعتراض مثل /webhook/github)؛ دورات
      الإصلاح تُخصم 25 سنت من مفتاح API (ترويسة X-API-Key أو حقل api_key).
      بلا مفتاح: التعليق يذكر أن الإصلاح متاح، ولا يُفتح PR إصلاح.
    - dry_run=true: يفحص الملفات المرسلة فقط، ويبني التعليق، بلا مكالمات
      GitHub وبلا خصم — ويقول ما الذي كان سيفعله."""
    # وضع الـ App: تحقق من توقيع الـ webhook على الجسم الخام قبل أي شيء.
    if github_bot.app_configured():
        raw_body = await request.body()
        signature = request.headers.get("X-Hub-Signature-256")
        secret = os.environ.get("GITHUB_APP_WEBHOOK_SECRET", "")
        if not github_bot.verify_webhook_signature(raw_body, signature,
                                                   secret):
            raise HTTPException(
                status_code=401,
                detail="invalid GitHub webhook signature")
    elif github_bot.app_partially_configured():
        logger.warning(
            "GitHub App is only partially configured (set GITHUB_APP_ID, "
            "GITHUB_APP_PRIVATE_KEY and GITHUB_APP_WEBHOOK_SECRET) — "
            "falling back to GITHUB_BOT_TOKEN")
    repo = payload.repository
    pr_number = payload.pull_number
    head_sha = payload.head_sha
    base_ref = payload.base_ref or "main"
    if isinstance(repo, dict):
        repo = repo.get("full_name")
    if payload.pull_request:
        pr = payload.pull_request
        pr_number = pr_number or pr.get("number")
        head = pr.get("head") or {}
        head_sha = head_sha or head.get("sha")
        base = pr.get("base") or {}
        base_ref = payload.base_ref or base.get("ref") or "main"
    if not repo or not pr_number:
        raise HTTPException(
            status_code=400,
            detail="repository and pull_number are required")
    if not github_bot._REPO_RE.match(repo):
        raise HTTPException(status_code=400,
                            detail=f"invalid repository name: {repo!r}")

    policy = load_policy()
    if payload.dry_run:
        findings: list[dict] = []
        for f in payload.files:
            findings.extend(_scan_text(f.path, f.content))
        decision = decide(findings, policy)
        verdict = decision["verdict"]
        would_fix = (verdict != "PASS" and payload.auto_fix
                     and fixer.is_configured())
        comment = github_bot.build_bot_comment(
            repo, pr_number, verdict, decision["counts"],
            decision["secrets"], findings, len(payload.files),
            {"fixed_count": 0,
             "note": "dry run — no fix PR opened"} if verdict != "PASS" else None)
        return {
            "dry_run": True,
            "verdict": verdict,
            "should_block": verdict == "FAIL",
            "counts": decision["counts"],
            "secrets": decision["secrets"],
            "files_scanned": len(payload.files),
            "findings": findings,
            "comment_markdown": comment,
            "would_post_comment": True,
            "would_open_fix_pr": would_fix,
            "note": "dry run — no GitHub calls, no charges",
        }

    # المصادقة: رمز تثبيت الـ App عند وجود installation.id، وإلا PAT.
    token = None
    if github_bot.app_configured():
        installation_id = (payload.installation or {}).get("id")
        if installation_id:
            try:
                token = github_bot.installation_token(installation_id)
            except github_bot.GitHubBotError as e:
                raise HTTPException(status_code=502, detail=str(e))
    if token is None:
        token = github_bot.bot_token()
    if token is None:
        detail = (github_bot.APP_SETUP_HINT if github_bot.app_configured()
                  else github_bot.SETUP_HINT)
        raise HTTPException(status_code=503, detail=detail)
    if payload.action and payload.action not in (
            "opened", "synchronize", "reopened", "ready_for_review"):
        return {"action_ignored": payload.action,
                "verdict": None, "repository": repo,
                "pull_number": pr_number,
                "note": "bot only acts on opened/synchronize/reopened events"}
    key = x_api_key or payload.api_key
    key_row = None
    if key:
        key_row = billing.verify_key(key)
        if key_row is None:
            raise HTTPException(status_code=401, detail="invalid API key")
    if not head_sha:
        try:
            pr_data = github_bot._gh(
                "GET", f"/repos/{repo}/pulls/{pr_number}", token) or {}
        except github_bot.GitHubBotError as e:
            raise HTTPException(status_code=502, detail=str(e))
        head_sha = ((pr_data.get("head") or {}).get("sha"))
        base_ref = ((pr_data.get("base") or {}).get("ref")) or base_ref
    if not head_sha:
        raise HTTPException(status_code=502,
                            detail="could not determine PR head sha")
    try:
        result = github_bot.process_pull_request(
            repo, pr_number, head_sha, base_ref, token,
            files=([{"path": f.path, "content": f.content}
                    for f in payload.files] if payload.files else None),
            key_row=key_row, auto_fix=payload.auto_fix)
    except github_bot.GitHubBotError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return result


# ---- MCP Shield: فحص تكوين MCP قبل اتصال الوكيل بأي خادم خارجي ----

class McpScanIn(BaseModel):
    name: str = "mcp.json"
    config: dict | str


@app.post("/scan/mcp")
def scan_mcp(payload: McpScanIn, request: Request,
             x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """درع MCP: افحص تكوين MCP (mcp.json) قبل أن يتصل وكيلك بأي خادم
    خارجي — تسميم أدوات، استدعاء Shell، أسرار في env، صلاحيات مفرطة.
    يتطلب X-API-Key صالحاً (بدونه 401؛ لا تجربة مجانية). يرجع حكماً
    وتوصية اتصال. هذا فحص صحّة ثابت (Static) قبل الاتصال فقط: لا يستطيع
    كشف خادم يتحوّل إلى خبيث أثناء التشغيل. طلبات أسواق الـ API الوكيلة
    (RapidAPI/Zyla، سر مشترك صحيح) تُقبل بلا مفتاح — السوق تحاسبها.
    يُخصم فحص واحد (5 سنت، من المجاني أولاً) قبل الفحص، تماماً مثل
    /scan — وعند نفاد الرصيد يرجع 402."""
    via = _marketplace_via(request)
    if via:
        billing_info = {"via": via, "charged_cents": 0,
                        "note": f"billed by {via}"}
    else:
        row = _require_key(x_api_key)
        try:
            billing_info = billing.charge(row["id"], endpoint="scan/mcp")
        except billing.InsufficientBalance as e:
            raise HTTPException(
                status_code=402,
                detail=billing.payment_instructions(e.balance_cents,
                                                    e.free_scans_left))
    if isinstance(payload.config, str):
        try:
            config = json.loads(payload.config)
        except ValueError:
            raise HTTPException(status_code=400,
                                detail="config must be valid JSON")
        raw_text = payload.config
    else:
        config = payload.config
        raw_text = json.dumps(config, indent=2, ensure_ascii=False)
    name = payload.name or "mcp.json"
    findings = mcp_shield.scan_mcp_config(name, raw_text)
    # أسرار في أي مكان آخر من التكوين (مثلاً في الوسائط) — بلا تكرار
    for f in detectors.scan_text(name, raw_text):
        if not any(x["rule_id"] == f["rule_id"] and x["line"] == f["line"]
                   for x in findings):
            f = dict(f)
            if f["rule_id"].startswith("SECRET_"):
                f["snippet"] = "[secret redacted]"
            findings.append(f)
    policy = load_policy()
    decision = decide(findings, policy)
    verdict = decision["verdict"]
    recommendation = {"PASS": "safe to connect",
                      "WARN": "connect with caution",
                      "FAIL": "do not connect"}[verdict]
    recommendation_ar = {"PASS": "آمن للاتصال",
                         "WARN": "اتصل بحذر",
                         "FAIL": "لا تتصل"}[verdict]
    return {
        "name": name,
        "verdict": verdict,
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
        "recommendation": recommendation,
        "recommendation_ar": recommendation_ar,
        "billing": billing_info,
        "note": ("Static pre-connection hygiene check only: it cannot detect "
                 "a server that behaves well at scan time and turns malicious "
                 "at runtime."),
        "note_ar": ("فحص صحّة ثابت قبل الاتصال فقط: لا يستطيع كشف خادم يتصرّف "
                    "بشكل سليم وقت الفحص ثم يتحوّل إلى خبيث أثناء التشغيل."),
    }


# ---- جدار MCP الحي: فحص لحظي أثناء التشغيل (Runtime) ----

class FirewallInspectIn(BaseModel):
    message: dict


@app.post("/mcp/firewall/inspect")
def firewall_inspect(payload: FirewallInspectIn, request: Request,
                     x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """افحص رسالة MCP واحدة لحظياً — طلب tools/call (وسائطه) أو رد
    tools/list / initialize (أوصاف الأدوات) أو رد tools/call (محتواه).
    الحكم PASS / WARN / FAIL بنفس سياسة البوابة؛ FAIL يعني "احظرها".
    السعر 5 سنت لكل رسالة مفحوصة (تُخصم سواء حُظرت أم مرّت — الفحص نفسه
    هو الخدمة). يتطلب X-API-Key (401 بدونه، 402 برصيد غير كافٍ)؛ طلبات
    الأسواق الوكيلة (RapidAPI/Zyla) بلا مفتاح وبلا خصم."""
    key_row, key_hash, via = _tool_caller(request, x_api_key)
    _charge_tool_call(key_row, key_hash, via, "mcp-firewall",
                      mcp_firewall.PRICE_PER_INSPECT_CENTS)
    result = mcp_firewall.inspect_message(payload.message)
    return {
        **result,
        "price_cents": mcp_firewall.PRICE_PER_INSPECT_CENTS,
        "billing": ({"via": via, "charged_cents": 0,
                     "note": f"billed by {via}"} if via else
                    {"charged_cents": mcp_firewall.PRICE_PER_INSPECT_CENTS}),
        "note": ("Live traffic inspection only: it checks messages as they "
                 "pass — it is NOT a sandbox. A malicious server can still "
                 "return content that passes text checks."),
        "note_ar": ("فحص لحظي للحركة فقط: يفحص الرسائل وهي تمر — وليس "
                    "Sandbox. خادم خبيث قد يرد بمحتوى يمر من الفحوصات "
                    "النصية."),
    }


class FirewallProxyIn(BaseModel):
    upstream_url: str
    message: dict


@app.post("/mcp/firewall/proxy")
def firewall_proxy(payload: FirewallProxyIn, request: Request,
                   x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """الوكيل الحي الكامل: افحص طلب MCP، أرسله إلى خادم المنبع، افحص
    الرد — FAIL في أي اتجاه يحظر الرسالة (الطلب لا يُرسَل، والرد المسموم
    لا يصل إلى الوكيل). السعر 5 سنت لكل مكالمة (يشمل فحص الطلب والرد).
    خطأ المنبع (تعذّر الوصول / رد غير JSON) يرجع 502. يتطلب X-API-Key؛
    طلبات الأسواق الوكيلة بلا مفتاح وبلا خصم."""
    key_row, key_hash, via = _tool_caller(request, x_api_key)
    _charge_tool_call(key_row, key_hash, via, "mcp-firewall",
                      mcp_firewall.PRICE_PER_INSPECT_CENTS)
    try:
        result = mcp_firewall.proxy_message(payload.upstream_url,
                                            payload.message)
    except mcp_firewall.FirewallUpstreamError as e:
        raise HTTPException(status_code=502, detail=str(e))
    result["price_cents"] = mcp_firewall.PRICE_PER_INSPECT_CENTS
    result["billing"] = ({"via": via, "charged_cents": 0,
                          "note": f"billed by {via}"} if via else
                         {"charged_cents": mcp_firewall.PRICE_PER_INSPECT_CENTS})
    result["note"] = ("Live traffic inspection only — NOT a sandbox.")
    result["note_ar"] = "فحص لحظي للحركة فقط — وليس Sandbox."
    return result


# ---- Provenance: سلسلة أدلة الكود المُصلح (إلحاق فقط، مرتبطة بالهاش) ----

@app.get("/provenance")
def list_provenance(limit: int = Query(default=50, ge=1, le=200),
                    x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """سجلات الإثبات الخاصة بمفتاحك — الأحدث أولاً. كل سجل يوثّق دورة
    أمان مكتملة واحدة: بصمتا الملف قبل الإصلاح وبعده، القواعد التي
    أُصلحت، من اكتشف ومن تحقّق، وسعر الدورة. بلا محتوى ملفات أبداً."""
    row = _require_key(x_api_key)
    records = provenance.list_records(row["id"], limit=limit)
    return {"records": records, "count": len(records)}


@app.get("/provenance/verify")
def verify_provenance(x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """أعد حساب سلسلة الإثبات الخاصة بمفتاحك من البداية — أي تعديل لاحق
    لأي سجل يكسر السلسلة ويظهر هنا."""
    row = _require_key(x_api_key)
    return provenance.verify_chain(row["id"])


# ---- ختم التوثيق — "Verified by the Gate" (HMAC) ----

class AttestMintIn(BaseModel):
    repository: str
    commit: str
    files: list[FileIn] = []


@app.post("/attest/mint")
def attest_mint(payload: AttestMintIn, request: Request,
                x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """أصدر ختم توثيق موقَّعاً (HMAC) لمستودع + commit بعد فحص PASS.
    يفحص الملفات المرسلة (5 سنت/ملف مثل /scan — الفحوصات المجانية تنطبق)،
    فإن لم يكن الحكم PASS يرجع 400 بلا إصدار. بلا ATTEST_SIGNING_KEY على
    الخادم يرجع 503 مع تعليمات الإعداد — قبل أي خصم. يرجع الرمز ورابطي
    التحقق والشارة وMarkdown جاهزاً للصق في README."""
    repository = (payload.repository or "").strip()
    commit = (payload.commit or "").strip()
    if not repository or not commit:
        raise HTTPException(status_code=400,
                            detail="repository and commit are required")
    if not payload.files:
        raise HTTPException(
            status_code=400,
            detail="files are required: the attestation attests a scan of these files")
    if not attest._signing_key():
        raise HTTPException(status_code=503, detail=attest.SETUP_HINT)
    via = _marketplace_via(request)
    key_row = None if via else _require_key(x_api_key)
    policy = load_policy()
    files_sha256: dict[str, str] = {}
    findings: list[dict] = []
    for f in payload.files:
        if len(f.content) > MAX_FILE_CHARS:
            raise HTTPException(
                status_code=400,
                detail=f"file too large ({len(f.content)} chars > "
                       f"{MAX_FILE_CHARS}): {f.path}")
        if not via:
            try:
                billing.charge(key_row["id"], endpoint="attest/mint")
            except billing.InsufficientBalance as e:
                raise HTTPException(
                    status_code=402,
                    detail=billing.payment_instructions(e.balance_cents,
                                                        e.free_scans_left))
        files_sha256[f.path] = hashlib.sha256(f.content.encode()).hexdigest()
        findings.extend(_scan_text(f.path, f.content))
    decision = decide(findings, policy)
    if decision["verdict"] != "PASS":
        raise HTTPException(status_code=400, detail={
            "error": "scan_not_pass",
            "message": "cannot attest a scan that is not PASS",
            "verdict": decision["verdict"],
            "counts": decision["counts"],
            "findings": findings,
        })
    try:
        record = attest.mint_attestation(
            key_row["id"] if key_row else 0, repository, commit, "PASS",
            files_sha256, decision["counts"])
    except attest.AttestNotConfigured as e:
        raise HTTPException(status_code=503, detail=str(e))
    base = str(request.base_url).rstrip("/")
    verify_url = f"{base}/attest/verify?token={record['token']}"
    badge_url = f"{base}/attest/badge?token={record['token']}"
    return {
        "token": record["token"],
        "repository": repository,
        "commit": commit,
        "verdict": "PASS",
        "issued_at": record["issued_at"],
        "files_sha256": files_sha256,
        "counts": decision["counts"],
        "verify_url": verify_url,
        "badge_url": badge_url,
        "badge_markdown": f"[![Verified by the Gate]({badge_url})]({verify_url})",
        "honest_note": ("This badge attests a scan result at a point in time "
                        "— it is not a guarantee of future safety."),
        "honest_note_ar": ("هذا الختم يوثّق نتيجة فحص في لحظة زمنية محددة — "
                           "وليس ضماناً لأمان مستقبلي."),
    }


@app.get("/attest/verify")
def attest_verify(token: str = Query(...)):
    """تحقق عام من رمز إثبات (بلا مفتاح): يتحقق من توقيع HMAC ووجود
    الإثبات في قاعدة البيانات — يرجع {valid, repository, commit,
    verdict, issued_at, files_sha256, counts} أو {valid: false, reason}."""
    return attest.verify_token(token)


@app.get("/attest/lookup")
def attest_lookup(repository: str = Query(...), commit: str = Query(...)):
    """أحدث إثبات لمستودع + commit (بلا مفتاح) — أو 404."""
    record = attest.lookup_attestation(repository, commit)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail="no attestation for this repository+commit")
    return record


@app.get("/attest/badge")
def attest_badge(token: str = Query(...)):
    """شارة SVG للتضمين في README (بلا مفتاح): خضراء PASS عند إثبات
    صالح، رمادية "not verified" عند غير ذلك."""
    result = attest.verify_token(token)
    svg = attest.badge_svg(result["valid"], result.get("verdict"))
    return Response(content=svg, media_type="image/svg+xml")


# ---- Agent Tools Suite: تسع أدوات للوكلاء (gate/tools.py) ----
# كل أداة تتطلب X-API-Key وتُخصم من الرصيد المجاني أولاً (كل فحص مجاني
# يساوي 5 سنت — الأدوات وخطوط الأنابيب والدمج كلها تُصرف منه)، ثم من
# الرصيد المدفوع. بلا مفتاح أو بمفتاح غير صالح 401؛ وبرصيد غير كافٍ 402
# مع تعليمات الدفع بـ USDC. دورات الإصلاح وحدها مدفوعة دائماً ولا
# تستهلك المجاني. الاستثناء: طلبات الأسواق الوكيلة (RapidAPI/Zyla، سر
# مشترك صحيح في الترويسة) تُقبل بلا مفتاح وبلا خصم — السوق تحاسب
# مشتركها، وتُسجَّل المكالمة في tool_usage بهوية المتصل وبسعر 0¢.
# الاستثناء: طلبات الأسواق الوكيلة (RapidAPI/Zyla، سر مشترك صحيح في
# الترويسة) تُقبل بلا مفتاح وبلا خصم — السوق تحاسب مشتركها، وتُسجَّل
# المكالمة في tool_usage بهوية المتصل وبسعر 0¢. هوية المتصل مشتقة لكل
# مشترك على حدة (_marketplace_identity): مشترك RapidAPI بهوية
# rapidapi:<هاش مفتاح اشتراكه>، ومشتركو Zyla بعلامة marketplace:zyla
# واحدة (Zyla لا ترسل ترويسة تعرّف المشترك)، والوكيل بلا مفتاح مشترك
# بعلامة marketplace:<السوق>. ولهذا يقبل POST /tools/budget
# وPOST /tools/brand-palette الطلبات الوكيلة أيضاً — كلٌّ في نطاق هوية
# متصله هو فقط. أما GET /tools/usage فيبقى بمفتاح مباشر فقط (سجل خاص
# بالمفتاح، بلا معنى خلف مفتاح سوق).

def _charge_tool(key_row: dict, tool_name: str, price_cents: int) -> dict:
    """اخصم أداة من الرصيد المجاني أولاً ثم المدفوع (راجع
    billing.charge_tool)، وسجّلها في tool_usage. يرفع 402 عند عدم
    كفاية الاثنين معاً."""
    try:
        info = billing.charge_tool(key_row["id"], price_cents,
                                   endpoint=f"tools/{tool_name}")
    except billing.InsufficientBalance as e:
        # رسالة 402 الخاصة بالأدوات — تسمّي الأداة وسعرها والرصيدين
        # (راجع billing.tool_payment_instructions).
        detail = billing.tool_payment_instructions(
            tool_name, price_cents, e.balance_cents,
            billing.free_left_cents(key_row))
        raise HTTPException(status_code=402, detail=detail)
    tools.record_usage(key_row["key_hash"], tool_name, price_cents)
    return info


# Owner refinement 2026-12-15: public tools work WITHOUT an API key
# on the site; only premium/private tools require a key (paid).
# Keyless calls are rate-limited per IP hash (same pattern as the
# /scan/try limiter; raw IP never stored).
FREE_TOOL_DAILY_PER_IP = 200
_free_tool_ip_day: dict = {"day": "", "ips": {}}


def _free_tool_rate_limit(request: Request) -> str:
    """Return the keyless identity (per-IP hash) or raise 429."""
    day = datetime.now(timezone.utc).date().isoformat()
    if _free_tool_ip_day["day"] != day:
        _free_tool_ip_day["day"] = day
        _free_tool_ip_day["ips"] = {}
    ip_hash = _try_client_ip_hash(request)
    used = _free_tool_ip_day["ips"].get(ip_hash, 0)
    if used >= FREE_TOOL_DAILY_PER_IP:
        raise HTTPException(
            status_code=429,
            detail=("daily free-tool limit reached for this IP — "
                    "use a gate API key to keep calling"))
    _free_tool_ip_day["ips"][ip_hash] = used + 1
    return f"keyless:{ip_hash[:32]}"


def _tool_caller(request: Request, x_api_key: str | None,
                 tool_id: str | None = None,
                 allow_keyless: bool = False):
    """من ينادي الأداة: سوق وكيلة (RapidAPI/Zyla) أو حامل مفتاح مباشر.
    يرجع (key_row, key_hash, via). الطلبات الوكيلة تُنسب لهوية متصل
    خاصة بها عبر _marketplace_identity — مشترك RapidAPI له نطاق
    معزول مشتق من مفتاح اشتراكه، ومشتركو Zyla يشتركون في علامة
    marketplace:zyla واحدة (بلا ترويسة تعرّفهم)، والطلب الوكيل بلا
    ترويسة مفتاح مشترك يرجع للعلامة المشتركة. السوق تحاسب مشتركها،
    فلا يُخصم من البوابة أي رصيد للطلبات الوكيلة. سر وكيل خاطئ يعني
    via=None فيسقط الطلب على _require_key ويرجع 401."""
    via = _marketplace_via(request)
    if via:
        return None, _marketplace_identity(request, via), via
    if request.headers.get("X-RapidAPI-Proxy-Secret") or \
            request.headers.get("X-Origin-Key"):
        # A presented-but-wrong marketplace secret is rejected, never
        # silently downgraded to keyless/direct.
        raise HTTPException(status_code=401,
                            detail="invalid marketplace secret")
    if x_api_key:
        row = _require_key(x_api_key)
        return row, row["key_hash"], None
    if allow_keyless and not suite_common.is_premium_tool(tool_id or ""):
        return None, _free_tool_rate_limit(request), "keyless"
    row = _require_key(x_api_key)
    return row, row["key_hash"], None


def _charge_tool_call(key_row, key_hash, via, tool_name, price_cents):
    """فوترة استدعاء أداة واحد. المباشر يُخصم من الرصيد المجاني أولاً
    ثم المدفوع (402 عند عدم كفاية الاثنين) ويُسجَّل في tool_usage؛
    الوكيل تُسجَّل مكالمته بـ 0¢ ويرجع كتلة فوترة تقول إن السوق هي من
    تحاسبه — ولا تدّعي أبداً أنه خُصم من رصيد."""
    if via == "keyless":
        tools.record_usage(key_hash, tool_name, 0)
        return {"via": "keyless", "charged_cents": 0,
                "note": "free public tool — no key required"}
    if via:
        tools.record_usage(key_hash, tool_name, 0)
        return {"via": via, "charged_cents": 0,
                "note": f"billed by {via}"}
    # Owner decision 2026-12-15: public tools/pipelines free on-site;
    # premium + paid-always (scan/fix/firewall/merge) keep their price.
    return _charge_tool(
        key_row, tool_name,
        suite_common.onsite_charge_cents(tool_name, price_cents))


def _tool_billing_block(via):
    """كتلة الفوترة لاستدعاء بلا رسم (إنشاء ضمان أو تحريره — العمولة
    تُسجَّل ولا تُخصم): مباشر 0¢، ووكيل يذكر السوق التي تحاسبه."""
    if via == "keyless":
        return {"via": "keyless", "charged_cents": 0,
                "note": "free public tool — no key required"}
    if via:
        return {"via": via, "charged_cents": 0,
                "note": f"billed by {via}"}
    return {"charged_cents": 0}


@app.get("/tools")
def list_tools(request: Request):
    """دليل الأدوات العام — بلا مفتاح: الأسماء والأسعار والمسارات.
    المتصفح (Accept: text/html) يرى صفحة المتجر التفاعلية (بطاقات +
    نوافذ تفاصيل + نسخ كود تثبيت MCP)؛ عميل API (JSON أو بلا Accept)
    يأخذ نفس JSON كما كان تماماً. الكتالوج الموحّد: 41 أداة + 5 خطوط
    أنابيب (راجع gate/store.py — العدد 41 لا 40 لأن مخطط التوسعة عدّ
    المجموعة A عشراً بينما هي إحدى عشرة وحدة قابلة للاستدعاء حيّة)."""
    if "text/html" in request.headers.get("accept", ""):
        return HTMLResponse(store.render_store_page())
    return {"tools": store.UNIFIED_CATALOG,
            "pipelines": pipelines.PIPELINE_CATALOG,
            "currency": "USDC on Base",
            "auth": ("Public tools/pipelines: no key needed (rate-"
                     "limited per IP). Premium tools and scan/fix: "
                     "X-API-Key required. Marketplace (RapidAPI/Zyla) "
                     "subscribers are billed by their marketplace."),
            "pricing_note": ("Public tools and pipelines are FREE for "
                             "direct calls with a gate key (free: true, "
                             "onsite_price_cents: 0); price_cents is the "
                             "marketplace/reference price. Premium tools, "
                             "the core scan (5¢) and fix cycles (25¢/file) "
                             "stay paid. Marketplace (RapidAPI/Zyla) calls "
                             "are billed by the marketplace, not the gate."),
            "usage_endpoint": "GET /tools/usage"}


@app.get("/tools/usage")
def list_tool_usage(limit: int = Query(default=50, ge=1, le=200),
                    x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """سجل استدعاءات الأدوات الخاصة بمفتاحك — الأحدث أولاً، بلا رسم."""
    row = _require_key(x_api_key)
    rows = tools.list_usage(row["key_hash"], limit=limit)
    return {"usage": rows, "count": len(rows)}


class PromptGateIn(BaseModel):
    text: str

@app.post("/tools/prompt-gate")
def tool_prompt_gate(payload: PromptGateIn, request: Request,
                     x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """بوابة حماية الأوامر (1¢): تنقية البريد والهاتف والبطاقات والأسرار
    من النص، وحظر عبارات حقن الأوامر. طلب وكيل (RapidAPI/Zyla) يُقبل
    بلا مفتاح وبلا خصم."""
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="text must not be empty")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    # الخصم والتسجيل يحدثان كالمعتاد، لكن الرد نفسه بلا كتلة billing:
    # Zyla (القائمة 16215) تشترط ذلك — المشترك يُحاسَب عبر السوق لا عبر
    # الرد، والرصيد يبقى قابلاً للاستعلام عبر /billing/balance و/tools/usage.
    _charge_tool_call(key_row, key_hash, via, "prompt-gate",
                      tools.PRICE_PROMPT_GATE_CENTS)
    return tools.sanitize_prompt(payload.text)


class MemoryIn(BaseModel):
    project_id: str
    action: str  # store | retrieve
    memory_content: str | None = None
    query: str | None = None

@app.post("/tools/memory")
def tool_memory(payload: MemoryIn, request: Request,
                x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """الذاكرة المؤسسية (2¢ لكل عملية): store يحفظ نصاً لمشروع، وretrieve
    يرجع ذكريات المشروع (فلتر كلمات اختياري عبر query). الذكريات معزولة
    بين المفاتيح — مفتاح لا يرى ذكريات مفتاح آخر أبداً. طلب وكيل
    (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم، وذاكرته معزولة بهوية
    المتصل (مشترك RapidAPI له نطاقه الخاص، ومشتركو Zyla يشتركون في
    نطاق واحد)."""
    if not payload.project_id.strip():
        raise HTTPException(status_code=400, detail="project_id must not be empty")
    if payload.action not in ("store", "retrieve"):
        raise HTTPException(status_code=400,
                            detail="action must be 'store' or 'retrieve'")
    if payload.action == "store" and not (payload.memory_content or "").strip():
        raise HTTPException(status_code=400,
                            detail="memory_content is required for store")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    info = _charge_tool_call(key_row, key_hash, via, "memory",
                             tools.PRICE_MEMORY_CENTS)
    if payload.action == "store":
        saved = tools.memory_store(key_hash, payload.project_id,
                                   payload.memory_content)
        return {"status": "saved", "memory_id": saved["id"],
                "project_id": payload.project_id, "billing": info}
    memories = tools.memory_retrieve(key_hash, payload.project_id,
                                     query=payload.query)
    return {"memories": memories, "count": len(memories),
            "project_id": payload.project_id, "billing": info}


class EscrowIn(BaseModel):
    agent_id: str
    amount_cents: int | None = None
    action: str  # create | release
    escrow_id: int | None = None

@app.post("/tools/escrow")
def tool_escrow(payload: EscrowIn, request: Request,
                x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """بروتوكول الثقة والسمعة (محاكاة — لا أموال حقيقية): create يقفل
    مبلغاً (Pending) بلا رسم؛ release يحرّره ويسجّل عمولة 1% على المبلغ
    المحرر (هي السعر) + نقطة سمعة إيجابية للوكيل. المبالغ بالسنت دائماً.
    طلب وكيل (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم — العمولة تُسجَّل
    كما هي ولا تُخصم من أي رصيد."""
    if not payload.agent_id.strip():
        raise HTTPException(status_code=400, detail="agent_id must not be empty")
    if payload.action not in ("create", "release"):
        raise HTTPException(status_code=400,
                            detail="action must be 'create' or 'release'")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    if payload.action == "create":
        if payload.amount_cents is None or payload.amount_cents <= 0:
            raise HTTPException(
                status_code=400,
                detail="amount_cents must be a positive integer (cents)")
        created = tools.escrow_create(key_hash, payload.agent_id,
                                      payload.amount_cents)
        tools.record_usage(key_hash, "escrow", 0)
        return {**created, "price_cents": 0,
                "billing": _tool_billing_block(via)}
    if payload.escrow_id is None:
        raise HTTPException(status_code=400,
                            detail="escrow_id is required for release")
    try:
        released = tools.escrow_release(key_hash, payload.escrow_id)
    except LookupError:
        raise HTTPException(status_code=404, detail="escrow not found for this key")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    tools.record_usage(key_hash, "escrow", released["commission_cents"])
    return {**released, "price_cents": released["commission_cents"],
            "billing": _tool_billing_block(via)}


class MediaCheckIn(BaseModel):
    file_url: str

@app.post("/tools/media-check")
def tool_media_check(payload: MediaCheckIn, request: Request,
                     x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """كاشف المحتوى المزيف (5¢): يفحص رابط صورة بحثاً عن بصمة C2PA/JUMBF.
    «أصيل» تعني وجود C2PA فقط — بيانات EXIF وحدها لا تكفي أبداً. يُخصم
    فقط عند نجاح الجلب؛ رابط لا يُجلب يرجع 502 بلا خصم. طلب وكيل
    (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم."""
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    data, error = tools.fetch_url_bytes(payload.file_url)
    if error:
        raise HTTPException(status_code=502, detail=error)
    info = _charge_tool_call(key_row, key_hash, via, "media-check",
                             tools.PRICE_MEDIA_CHECK_CENTS)
    result = tools.check_media_bytes(data)
    result["billing"] = info
    return result


class LockIn(BaseModel):
    file_path: str
    agent_id: str
    action: str  # acquire | release
    ttl_seconds: int = tools.LOCK_DEFAULT_TTL_S

@app.post("/tools/locks")
def tool_locks(payload: LockIn, request: Request,
               x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """أقفال السياق المشترك (1¢ لكل محاولة): acquire يقفل مسار ملف
    (TTL افتراضي 300 ثانية، حد أقصى 3600)؛ release يحرّره — فقط للوكيل
    الذي يملكه. القفل مدعوم بجدول في قاعدة البيانات (لا Redis على
    الخطة المجانية). طلب وكيل (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم."""
    if not payload.file_path.strip():
        raise HTTPException(status_code=400, detail="file_path must not be empty")
    if not payload.agent_id.strip():
        raise HTTPException(status_code=400, detail="agent_id must not be empty")
    if payload.action not in ("acquire", "release"):
        raise HTTPException(status_code=400,
                            detail="action must be 'acquire' or 'release'")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    info = _charge_tool_call(key_row, key_hash, via, "locks",
                             tools.PRICE_LOCK_CENTS)
    if payload.action == "acquire":
        result = tools.acquire_lock(key_hash, payload.file_path,
                                    payload.agent_id, payload.ttl_seconds)
    else:
        result = tools.release_lock(key_hash, payload.file_path,
                                    payload.agent_id)
    result["billing"] = info
    return result


class ProofIn(BaseModel):
    action_details: str

@app.post("/tools/proof")
def tool_proof(payload: ProofIn, request: Request,
               x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """إثبات السلوك (2¢): بصمة SHA-256 للإجراء + وقت UTC + nonce عشوائي،
    مرتبطة بهاش الإثبات السابق لنفس المفتاح (سلسلة مثل provenance).
    طلب وكيل (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم."""
    if not payload.action_details.strip():
        raise HTTPException(status_code=400,
                            detail="action_details must not be empty")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    info = _charge_tool_call(key_row, key_hash, via, "proof",
                             tools.PRICE_PROOF_CENTS)
    result = tools.append_proof(key_hash, payload.action_details)
    result["billing"] = info
    return result


class BudgetIn(BaseModel):
    agent_id: str
    max_limit_cents: int

@app.post("/tools/budget")
def tool_set_budget(payload: BudgetIn, request: Request,
                    x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """ضبط ميزانية وكيل — مجاناً (إعداد لا استدعاء): يحدّد أو يحدّث
    الحد الأقصى بالسنت، ويحافظ على ما أُنفق حتى الآن. يقبل الطلبات
    الوكيلة أيضاً — الميزانية تُسجَّل في نطاق هوية المتصل فقط (مشترك
    RapidAPI له ميزانياته هو، ومشتركو Zyla يشتركون في نطاق واحد)."""
    if not payload.agent_id.strip():
        raise HTTPException(status_code=400, detail="agent_id must not be empty")
    if payload.max_limit_cents < 0:
        raise HTTPException(status_code=400,
                            detail="max_limit_cents must be >= 0")
    _, key_hash, _ = _tool_caller(request, x_api_key, allow_keyless=True)
    return tools.set_budget(key_hash, payload.agent_id,
                            payload.max_limit_cents)


class SpendIn(BaseModel):
    agent_id: str
    amount_cents: int
    reason: str = ""
    action: str = "check"  # check | spend

@app.post("/tools/spend")
def tool_spend(payload: SpendIn, request: Request,
               x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """بوابة الإنفاق (1¢ لكل محاولة): check يتحقق فقط، وspend يتحقق
    ويسجّل الإنفاق. مسموح iff current_spent + amount <= max_limit.
    بلا ميزانية مضبوطة يرجع authorized=false (اضبطها عبر /tools/budget
    — وهي تقبل الطلبات الوكيلة أيضاً، في نطاق هوية المتصل). طلب وكيل
    (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم."""
    if not payload.agent_id.strip():
        raise HTTPException(status_code=400, detail="agent_id must not be empty")
    if payload.amount_cents <= 0:
        raise HTTPException(status_code=400,
                            detail="amount_cents must be a positive integer (cents)")
    if payload.action not in ("check", "spend"):
        raise HTTPException(status_code=400,
                            detail="action must be 'check' or 'spend'")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    info = _charge_tool_call(key_row, key_hash, via, "spend",
                             tools.PRICE_SPEND_CENTS)
    result = tools.authorize_spend(key_hash, payload.agent_id,
                                   payload.amount_cents,
                                   record=(payload.action == "spend"))
    result["billing"] = info
    return result


class ShadowIn(BaseModel):
    log_text: str | None = None
    file_url: str | None = None

@app.post("/tools/shadow")
def tool_shadow(payload: ShadowIn, request: Request,
                x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """اكتشاف الوكلاء غير المرئيين (10¢): يفحص سجلاً نصياً (حتى 500KB)
    أو رابط ملف سجل، بحثاً عن مفاتيح API غير مسجلة واتصالات بنماذج
    لغوية ومضيفات خارجية غير معروفة. الدليل يُقتص لـ 120 حرفاً،
    والأسرار تُخفى في الدليل نفسه. طلب وكيل (RapidAPI/Zyla) يُقبل
    بلا مفتاح وبلا خصم."""
    if bool(payload.log_text) == bool(payload.file_url):
        raise HTTPException(
            status_code=400,
            detail="provide exactly one of log_text or file_url")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    if payload.file_url:
        data, error = tools.fetch_url_bytes(payload.file_url)
        if error:
            raise HTTPException(status_code=502, detail=error)
        log_text = data.decode("utf-8", errors="ignore")
    else:
        log_text = payload.log_text
    if len(log_text) > tools.MAX_LOG_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"log too large: max {tools.MAX_LOG_CHARS // 1024}KB")
    info = _charge_tool_call(key_row, key_hash, via, "shadow",
                             tools.PRICE_SHADOW_CENTS)
    findings = tools.scan_log_text(log_text)
    return {"findings": findings, "findings_count": len(findings),
            "billing": info}


class BrandPaletteIn(BaseModel):
    colors: list[str]

@app.post("/tools/brand-palette")
def tool_set_brand_palette(payload: BrandPaletteIn, request: Request,
                           x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """تسجيل لوحة ألوان الشركة — مجاناً (إعداد): مصفوفة ألوان hex
    (#RRGGBB). خاصة بالمفتاح — كل مفتاح لوحته هو. يقبل الطلبات الوكيلة
    أيضاً — اللوحة تُسجَّل في نطاق هوية المتصل فقط (مشترك RapidAPI له
    لوحته هو، ومشتركو Zyla يشتركون في لوحة واحدة)."""
    if not payload.colors:
        raise HTTPException(status_code=400,
                            detail="colors must be a non-empty array of hex colors")
    _, key_hash, _ = _tool_caller(request, x_api_key, allow_keyless=True)
    try:
        return tools.set_palette(key_hash, payload.colors)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


class BrandIn(BaseModel):
    extracted_colors: list[str]

@app.post("/tools/brand")
def tool_brand(payload: BrandIn, request: Request,
               x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """حارس العلامة التجارية (2¢): يقارن الألوان المستخرجة بلوحة
    الشركة المسجلة (مسافة إقليدية في RGB ‏<= 30 تعني مطابقة) ويرجع
    نسبة توافق 0–100. بلا لوحة مسجلة يرجع 400 — سجّل لوحتك أولاً عبر
    POST /tools/brand-palette (وهي تقبل الطلبات الوكيلة أيضاً، في نطاق
    هوية المتصل). طلب وكيل (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم."""
    if not payload.extracted_colors:
        raise HTTPException(
            status_code=400,
            detail="extracted_colors must be a non-empty array of hex colors")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    palette = tools.get_palette(key_hash)
    if palette is None:
        raise HTTPException(
            status_code=400,
            detail="no brand palette registered for this key — call "
                   "POST /tools/brand-palette first to register your "
                   "company colors")
    try:
        for color in payload.extracted_colors:
            tools.parse_hex(color)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    info = _charge_tool_call(key_row, key_hash, via, "brand",
                             tools.PRICE_BRAND_CENTS)
    result = tools.brand_check(payload.extracted_colors, palette)
    result["billing"] = info
    return result


# ---- Agent Tools Suite v1: الأدوات الثلاثون الجديدة + خطوط الأنابيب الخمسة ----
# نفس فوترة الأدوات التسع تماماً (_tool_caller ثم _charge_tool_call ثم
# التنفيذ): بلا مفتاح أو بمفتاح غير صالح 401، وبرصيد غير كافٍ 402،
# وطلب وكيل (RapidAPI/Zyla) يُقبل بلا مفتاح وبلا خصم من البوابة.
# الأسعار تُقرأ من TOOL_SPECS / PIPELINE_SPECS عند الاستيراد — لا سعر
# مكتوب يدوياً هنا أبداً حتى لا ينحرف عن الكتالوج الحقيقي.

_V1_TOOL_RUNNERS: dict[str, object] = {}
_V1_TOOL_PRICES: dict[str, int] = {}
_V1_TOOL_SPECS: dict[str, dict] = {}
for _suite_mod in (suite_b, suite_c, suite_d, suite_e, suite_f):
    for _spec in _suite_mod.TOOL_SPECS:
        _V1_TOOL_RUNNERS[_spec["id"]] = _suite_mod.run_tool
        _V1_TOOL_PRICES[_spec["id"]] = _spec["price_cents"]
        _V1_TOOL_SPECS[_spec["id"]] = _spec


def _register_premium_v1() -> None:
    """Merge premium tools (if the private package is installed) into
    the v1 maps, with the premium module's run_tool as runner — so a
    premium tool is called, validated and charged exactly like a public
    one. Idempotent: re-running it (e.g. in tests) never duplicates a
    tool. When the package is absent this is a no-op."""
    premium = suite_common.load_premium_tools()
    if premium is None:
        return
    for _spec in premium.TOOL_SPECS:
        if _spec["id"] in _V1_TOOL_SPECS:
            continue
        _V1_TOOL_RUNNERS[_spec["id"]] = premium.run_tool
        _V1_TOOL_PRICES[_spec["id"]] = _spec["price_cents"]
        _V1_TOOL_SPECS[_spec["id"]] = _spec


_register_premium_v1()
_V1_PIPELINE_PRICES: dict[str, int] = {
    spec["id"]: spec["price_cents"] for spec in pipelines.PIPELINE_SPECS}
_V1_PIPELINE_SPECS: dict[str, dict] = {
    spec["id"]: spec for spec in pipelines.PIPELINE_SPECS}


def _validate_v1_payload(params: list, payload: dict) -> None:
    """تحقق من حمولة v1 قبل أي خصم: معامل مطلوب مفقود أو بنوع خاطئ
    يرجع 400 بلا خصم — لا يُخصم سنت واحد على طلب لم يُنفَّذ أصلاً.
    الأنواع من TOOL_SPECS: string/integer/boolean/list*/object."""
    for param in params:
        name = param["name"]
        if name not in payload:
            if param.get("required"):
                raise HTTPException(
                    status_code=400, detail=f"missing required parameter: {name}")
            continue
        base = param["type"].split("[", 1)[0]
        value = payload[name]
        ok = (isinstance(value, str) if base == "string"
              else (isinstance(value, int) and not isinstance(value, bool))
              if base == "integer"
              else isinstance(value, bool) if base == "boolean"
              else isinstance(value, list) if base == "list"
              else isinstance(value, dict) if base == "object"
              else True)
        if not ok:
            raise HTTPException(
                status_code=400,
                detail=f"parameter {name} must be of type {param['type']}")


@app.post("/api/v1/tools/{tool_id}")
def api_v1_tool(tool_id: str, request: Request,
                payload: dict = Body(default={}),
                x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """أداة من أدوات التوسعة (30 أداة): نفس تدفق الأدوات التسع — المتصل
    ثم الخصم ثم التنفيذ. معرّف غير معروف 404؛ خطأ تحقق من الأداة 400."""
    if tool_id not in _V1_TOOL_RUNNERS:
        raise HTTPException(status_code=404,
                            detail=f"unknown tool: {tool_id}")
    key_row, key_hash, via = _tool_caller(request, x_api_key, tool_id=tool_id, allow_keyless=True)
    _validate_v1_payload(_V1_TOOL_SPECS[tool_id]["params"], payload)
    info = _charge_tool_call(key_row, key_hash, via, tool_id,
                             _V1_TOOL_PRICES[tool_id])
    try:
        result = _V1_TOOL_RUNNERS[tool_id](tool_id, key_hash, payload)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    result["billing"] = info
    return result


@app.post("/api/v1/pipelines/{pipeline_id}")
def api_v1_pipeline(pipeline_id: str, request: Request,
                    payload: dict = Body(default={}),
                    x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """خط أنابيب (5 خطوط): يشغّل أدواته الأعضاء بالترتيب على مفتاحك
    نفسه، بخصم واحد هو مجموع أسعارها. fail_fast=true (الافتراضي)
    يوقف الخط عند أول خطوة FAIL؛ وfail_fast=false يشغّل كل الخطوات.
    معرّف غير معروف 404؛ fail_fast غير منطقي أو خطأ تحقق 400."""
    if pipeline_id not in _V1_PIPELINE_PRICES:
        raise HTTPException(status_code=404,
                            detail=f"unknown pipeline: {pipeline_id}")
    key_row, key_hash, via = _tool_caller(request, x_api_key, allow_keyless=True)
    fail_fast = payload.get("fail_fast", True)
    if not isinstance(fail_fast, bool):
        raise HTTPException(status_code=400,
                            detail="fail_fast must be a boolean")
    pipeline_payload = {k: v for k, v in payload.items() if k != "fail_fast"}
    _validate_v1_payload(
        [p for p in _V1_PIPELINE_SPECS[pipeline_id]["params"]
         if p["name"] != "fail_fast"], pipeline_payload)
    info = _charge_tool_call(key_row, key_hash, via, pipeline_id,
                             _V1_PIPELINE_PRICES[pipeline_id])
    try:
        result = run_pipeline(pipeline_id, key_hash, pipeline_payload,
                              fail_fast)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    result["billing"] = info
    return result


@app.get("/api/v1/tools")
def api_v1_list_tools():
    """الكتالوج الموحّد بلا مفتاح: 41 أداة + 5 خطوط أنابيب."""
    return {"tools": store.UNIFIED_CATALOG,
            "pipelines": pipelines.PIPELINE_CATALOG,
            "currency": "USDC on Base",
            "auth": ("Public tools/pipelines: no key needed (rate-"
                     "limited per IP). Premium tools and scan/fix: "
                     "X-API-Key required. Marketplace (RapidAPI/Zyla) "
                     "subscribers are billed by their marketplace."),
            "pricing_note": ("Public tools and pipelines are FREE for "
                             "direct calls with a gate key (free: true, "
                             "onsite_price_cents: 0); price_cents is the "
                             "marketplace/reference price. Premium tools, "
                             "the core scan (5¢) and fix cycles (25¢/file) "
                             "stay paid.")}


@app.get("/api/v1/pipelines")
def api_v1_list_pipelines():
    """خطوط الأنابيب الخمسة بلا مفتاح."""
    return {"pipelines": pipelines.PIPELINE_CATALOG,
            "currency": "USDC on Base"}


# ---- دمج الأدوات الخاص بكل عميل (gate/merges.py) ----
# كل مجموعة ملك لمفتاح واحد فقط: الإنشاء والقائمة والتشغيل وفك الربط
# كلها تتطلب مفتاحاً مباشراً (X-API-Key) وتُنطاق بمعرّف المفتاح — مفتاح
# لا يرى مجموعات مفتاح آخر أبداً. طلب وكيل (RapidAPI/Zyla) بلا مفتاح
# مباشر يرجع 401، تماماً مثل GET /tools/usage. التشغيل يُخصم مرة
# واحدة بمجموع أسعار أعضاء المجموعة، ثم ينفذ الأدوات بالترتيب.
# الدمج REST فقط — ليس أداة MCP (حالة خاصة بكل عميل، لا أداة كتالوج).

@app.post("/api/v1/merges")
def api_v1_create_merge(payload: dict = Body(default={}),
                        x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """أنشئ مجموعة دمج لمفتاحك: {name, tool_ids} — tool_ids قائمة من
    معرّفات الأدوات الـ 41. مدخلات غير صالحة 400؛ بلا مفتاح 401."""
    key_row = _require_key(x_api_key)
    try:
        merge = merges.create_merge(key_row["id"], payload.get("name"),
                                    payload.get("tool_ids"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return merge


@app.get("/api/v1/merges")
def api_v1_list_merges(
        x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """مجموعات مفتاحك أنت فقط — الأحدث أولاً."""
    key_row = _require_key(x_api_key)
    return {"merges": merges.list_merges(key_row["id"])}


@app.get("/api/v1/merges/{merge_id}")
def api_v1_get_merge(
        merge_id: int,
        x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """مجموعة واحدة لمفتاحك — 404 إن لم توجد أو كانت لمفتاح آخر."""
    key_row = _require_key(x_api_key)
    merge = merges.get_merge(key_row["id"], merge_id)
    if merge is None:
        raise HTTPException(status_code=404, detail="merge not found")
    return merge


@app.delete("/api/v1/merges/{merge_id}")
def api_v1_delete_merge(
        merge_id: int,
        x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """فك ربط مجموعة يدوياً (حذفها) — 404 إن لم توجد أو كانت لمفتاح
    آخر. الحذف يخص مفتاحك فقط ولا يمس مجموعات أي عميل آخر."""
    key_row = _require_key(x_api_key)
    if not merges.delete_merge(key_row["id"], merge_id):
        raise HTTPException(status_code=404, detail="merge not found")
    return {"deleted": True, "id": merge_id}


@app.post("/api/v1/merges/{merge_id}/run")
def api_v1_run_merge(merge_id: int, request: Request,
                     payload: dict = Body(default={}),
                     x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """شغّل مجموعة لمفتاحك باستدعاء واحد: {inputs: {tool_id: {...}},
    fail_fast: true}. المدخلات لكل أداة على حدة ({} عند غيابها).
    يُخصم مجموع أسعار الأعضاء مرة واحدة قبل التنفيذ (402 عند عدم
    الكفاية). خطوة ترفع خطأ تصبح خطوة FAIL وتحترم fail_fast مثل
    خطوط الأنابيب. المجموعة غير الموجودة أو المملوكة لمفتاح آخر 404."""
    key_row = _require_key(x_api_key)
    merge = merges.get_merge(key_row["id"], merge_id)
    if merge is None:
        raise HTTPException(status_code=404, detail="merge not found")
    fail_fast = payload.get("fail_fast", True)
    if not isinstance(fail_fast, bool):
        raise HTTPException(status_code=400,
                            detail="fail_fast must be a boolean")
    if not isinstance(payload.get("inputs", {}), dict):
        raise HTTPException(
            status_code=400,
            detail="inputs must be an object keyed by tool id")
    info = _charge_tool(key_row, "merge",
                        merges.merge_price(merge["tool_ids"]))
    try:
        result = merges.run_merge(merge, key_row["key_hash"], payload,
                                  fail_fast)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    result["billing"] = info
    return result


# ---- صناديق تجربة الصفحة الرئيسية للأدوات الـ 30 + خطوط الأنابيب ----
# الصفحة الرئيسية كانت تعرض صناديق الأدوات التسع المكتوبة يدوياً فقط،
# بينما عنوانها يقول 41 أداة. هذه المولّدات تبني صناديق تجربة حقيقية
# للأدوات الثلاثين الجديدة + خطوط الأنابيب الخمسة + الفحص والإصلاح، من
# الكتالوج الحي نفسه (store.UNIFIED_CATALOG + TOOL_SPECS) — فلا تنحرف
# الصناديق أبداً عن الأدوات الحقيقية وأسعارها. تُبنى مرة واحدة وتُحفظ
# (الكتالوج لا يتغير أثناء التشغيل).

_ORIGINAL_NINE_IDS = {"prompt-gate", "memory", "escrow", "media-check",
                      "locks", "proof", "spend", "shadow", "brand"}

_TEXTAREA_PARAMS = ("text", "log_text", "content", "description",
                    "action_details", "code", "prompt", "query",
                    "target_description")


def _esc(s) -> str:
    return _html.escape(str(s), quote=True)


def _desc_span(desc: str) -> str:
    """وصف معامل/أداة بلغتين: النص العربي افتراضياً، والإنجليزي في
    data-desc-en — يبدّلهما applyLang() مع لغة الصفحة."""
    desc_ar = catalog_i18n.PARAM_DESCRIPTION_AR.get(desc, desc)
    return (f'<span data-desc-ar="{_esc(desc_ar)}" '
            f'data-desc-en="{_esc(desc)}">{_esc(desc_ar)}</span>')


def _generic_param_field(param: dict) -> str:
    """حقل إدخال واحد لمعامل أداة، من نوعه في TOOL_SPECS."""
    name = param["name"]
    ptype = param["type"]
    desc = param["description"]
    req = bool(param.get("required"))
    base = ptype.split("[", 1)[0]
    req_mark = " *" if req else ""
    req_attr = ' data-required="1"' if req else ""
    label = (f"<label>{_esc(name)}{req_mark} — {_desc_span(desc)}</label>")
    if base == "boolean":
        return (f'<label><input type="checkbox" data-param="{_esc(name)}" '
                f'data-type="boolean"{req_attr}> {_esc(name)}{req_mark} — '
                f'{_desc_span(desc)}</label>')
    if base == "integer":
        return (label + f'<input type="number" data-param="{_esc(name)}" '
                f'data-type="integer"{req_attr}>')
    if base == "list":
        ph = ('[{"k": "v"}]' if "object" in ptype else "a, b, c")
        return (label + f'<input type="text" data-param="{_esc(name)}" '
                f'data-type="{_esc(ptype)}"{req_attr} '
                f'placeholder="{_esc(ph)}">')
    if base == "object":
        return (label + f'<textarea data-param="{_esc(name)}" '
                f'data-type="object"{req_attr} '
                f'placeholder=\'{{"key": "value"}}\'></textarea>')
    if name in _TEXTAREA_PARAMS:
        return (label + f'<textarea data-param="{_esc(name)}" '
                f'data-type="string"{req_attr}></textarea>')
    return (label + f'<input type="text" data-param="{_esc(name)}" '
            f'data-type="string"{req_attr}>')


def _generic_tool_box(entry: dict, params: list) -> str:
    """صندوق تجربة كامل لأداة واحدة (أو خط أنابيب) من الكتالوج.
    العنوان والوصف بلغتين (العربية افتراضياً) — يبدّلهما applyLang()."""
    tool_id = entry["id"]
    endpoint = entry["endpoint"][5:]  # "POST /api/v1/..." -> "/api/v1/..."
    name_span = (f'<span data-name-ar="{_esc(entry["name_ar"])}" '
                 f'data-name-en="{_esc(entry["name_en"])}">'
                 f'{_esc(entry["name_ar"])}</span>')
    desc_ar = entry.get("description_ar") or entry["description"]
    desc_span = (f'<span data-desc-ar="{_esc(desc_ar)}" '
                 f'data-desc-en="{_esc(entry["description"])}">'
                 f'{_esc(desc_ar)}</span>')
    fields = "".join(_generic_param_field(p) for p in params)
    return (
        f'<div class="tool-box" id="tool-{_esc(tool_id)}">\n'
        f"<h3>{name_span} — "
        f"{'مجاني / Free' if entry.get('free') else str(entry['price_cents']) + '¢'}</h3>\n"
        f"<p>{desc_span}</p>\n"
        f"{fields}\n"
        f'<button onclick="tryGenericBox(\'{_esc(tool_id)}\', '
        f'\'{_esc(endpoint)}\', \'tool-{_esc(tool_id)}\', '
        f'\'genOut-{_esc(tool_id)}\')" data-i18n="toolsTry">جرّب الأداة</button>\n'
        f'<pre id="genOut-{_esc(tool_id)}" data-i18n="toolsResultHere">'
        f"النتيجة ستظهر هنا…</pre>\n"
        f'<button id="genOut-{_esc(tool_id)}PdfBtn" class="copy" '
        f'style="display:none;margin-top:8px" '
        f'onclick="saveToolPdf(\'{_esc(tool_id)}\')" '
        f'data-i18n="savePdf">حفظ كـ PDF</button>\n'
        f'<label data-i18n="toolBatchLabel">ملفات للفحص الجماعي — 5¢ لكل ملف '
        f'(تُخصم من فحوصاتك المجانية أولاً)</label>\n'
        f'<input type="file" id="batchFiles-{_esc(tool_id)}" multiple '
        f'style="width:100%;box-sizing:border-box;padding:10px">\n'
        f'<button onclick="runToolBatch(\'batchFiles-{_esc(tool_id)}\','
        f'\'batchProg-{_esc(tool_id)}\',\'batchOut-{_esc(tool_id)}\')" '
        f'data-i18n="toolBatchBtn">افحص هذه الملفات جماعياً</button>\n'
        f'<p id="batchProg-{_esc(tool_id)}" class="badge"></p>\n'
        f'<pre id="batchOut-{_esc(tool_id)}" data-i18n="toolsResultHere">'
        f"النتيجة ستظهر هنا…</pre>\n"
        "</div>\n")


def _scan_box() -> str:
    return (
        '<div class="tool-box" id="tool-scan">\n'
        '<h3 data-i18n="scanBoxTitle">فحص أمان الكود — 5¢</h3>\n'
        '<p data-i18n="scanBoxDesc">افحص ملف كود واحد بمفتاحك (يُخصم 5 سنت '
        "بعد فحوصاتك المجانية العشرين) — نفس الفحص في صندوق التجربة أعلاه، "
        "لكن بمفتاحك وبلا حد الخمس فحوصات.</p>\n"
        '<label data-i18n="scanBoxPath">مسار الملف</label>\n'
        '<input id="scanBoxPath" placeholder="app.py" '
        'style="direction:ltr;text-align:left">\n'
        '<label data-i18n="scanBoxCode">الكود</label>\n'
        '<textarea id="scanBoxCode" placeholder="API_KEY = ..."></textarea>\n'
        '<button onclick="tryScanBox()" data-i18n="toolsTry">جرّب الأداة</button>\n'
        '<pre id="scanBoxOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>\n'
        '<button id="scanBoxOutPdfBtn" class="copy" '
        'style="display:none;margin-top:8px" onclick="saveToolPdf(\'scan\')" '
        'data-i18n="savePdf">حفظ كـ PDF</button>\n'
        "</div>\n")


def _fix_box() -> str:
    return (
        '<div class="tool-box" id="tool-fix">\n'
        '<h3 data-i18n="fixBoxTitle">دورة الإصلاح الآمن — 25¢</h3>\n'
        '<p data-i18n="fixBoxDesc">أصلح ملفاً معزولاً بدورة أمان مكتملة '
        "(إصلاح + إعادة فحص + تحقق مزدوج + سجل إثبات) — 25 سنت لكل ملف "
        "يكمل الدورة فقط. بدون تأكيد، يعرض السعر فقط بلا خصم.</p>\n"
        '<label data-i18n="scanBoxPath">مسار الملف</label>\n'
        '<input id="fixBoxPath" placeholder="app.py" '
        'style="direction:ltr;text-align:left">\n'
        '<label data-i18n="scanBoxCode">الكود</label>\n'
        '<textarea id="fixBoxCode"></textarea>\n'
        '<label><input type="checkbox" id="fixBoxConfirm"> <span '
        'data-i18n="fixBoxConfirm">تأكيد التشغيل والخصم (confirm)</span></label>\n'
        '<button onclick="tryFixBox()" data-i18n="toolsTry">جرّب الأداة</button>\n'
        '<pre id="fixBoxOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>\n'
        '<button id="fixBoxOutPdfBtn" class="copy" '
        'style="display:none;margin-top:8px" onclick="saveToolPdf(\'fix\')" '
        'data-i18n="savePdf">حفظ كـ PDF</button>\n'
        "</div>\n")


_EXTRA_TOOLS_HTML = None


def _landing_extra_tools_html() -> str:
    """صناديق الأدوات الـ 30 + خطوط الأنابيب الـ 5 + الفحص والإصلاح."""
    global _EXTRA_TOOLS_HTML
    if _EXTRA_TOOLS_HTML is not None:
        return _EXTRA_TOOLS_HTML
    parts = [
        '<h2 data-i18n="extraToolsTitle">باقي أدوات الوكلاء — 30 أداة '
        "جديدة + 5 حزم عمل</h2>",
        '<p data-i18n="extraToolsIntro">كل أداة أدناه صندوق تجربة حقيقي '
        "بمفتاحك — املأ الحقول واضغط «جرّب الأداة». الفحص والإصلاح لهما "
        "صندوقاهما الخاصان أدناه أيضاً.</p>"]
    names: dict[str, str] = {}
    for entry in store.UNIFIED_CATALOG:
        tool_id = entry["id"]
        if tool_id in _ORIGINAL_NINE_IDS or tool_id in ("scan", "fix"):
            continue
        spec = _V1_TOOL_SPECS[tool_id]
        parts.append(_generic_tool_box(entry, spec["params"]))
        names[tool_id] = entry["name_en"]
    for entry in pipelines.PIPELINE_CATALOG:
        spec = _V1_PIPELINE_SPECS[entry["id"]]
        parts.append(_generic_tool_box(entry, spec["params"]))
        names[entry["id"]] = entry["name_en"]
    parts.append(_scan_box())
    parts.append(_fix_box())
    names["scan"] = "Code Security Scan"
    names["fix"] = "Auto-Fix Assurance Cycle"
    names["merge"] = "Merged Tools"
    names_json = json.dumps(names, ensure_ascii=False).replace(
        "<", "\\u003c")
    parts.append("<script>var GENERIC_TOOL_NAMES = "
                 + names_json + ";</script>")
    _EXTRA_TOOLS_HTML = "\n".join(parts)
    return _EXTRA_TOOLS_HTML


_MERGE_HTML = None


def _landing_merge_html() -> str:
    """قسم دمج الأدوات في أعلى الصفحة الرئيسية، تحت الترويسة مباشرة:
    زر بسهم منسدل يفتح قائمة منسدلة (checkboxes) بكل الأدوات الـ 41 — يختار العميل أدواته
    ويسمّي المجموعة ويدمجها. الدمج خاص بمفتاحه فقط (جدول merges
    منطاق بـ key_id) ويفك الربط يدوياً بزر Unlink لكل مجموعة."""
    global _MERGE_HTML
    if _MERGE_HTML is not None:
        return _MERGE_HTML
    checklist = "".join(
        f'<label><input type="checkbox" data-merge-tool="{_esc(t["id"])}"> '
        f'<span data-name-ar="{_esc(t["name_ar"])}" '
        f'data-name-en="{_esc(t["name_en"])}">{_esc(t["name_ar"])}</span> — '
        f'{"مجاني / Free" if t.get("free") else str(t["price_cents"]) + "¢"}</label>'
        for t in store.UNIFIED_CATALOG)
    _MERGE_HTML = f'''<h2 id="mergeSection" data-i18n="mergeTitle">دمج الأدوات — مجموعتك الخاصة</h2>
<p data-i18n="mergeIntro">اختر أدوات وادمجها في مجموعة واحدة تشتغل باستدعاء واحد — الدمج خاص بمفتاحك أنت فقط، ولا يؤثر على أي عميل آخر، وتستطيع فك الربط يدوياً في أي وقت.</p>
<button id="mergeToggleBtn" onclick="toggleMergePanel()"><span data-i18n="mergeToggle">دمج الأدوات</span> <span id="mergeChevron">▾</span></button>
<div id="mergePanel" style="display:none">
<div class="tool-box">
<label for="mergeKey" data-i18n="mergeKeyLabel">مفتاحك (X-API-Key) — يُستخدم للدمج</label>
<input id="mergeKey" type="password" data-i18n-ph="toolsKeyPh" placeholder="sk-gate-…" oninput="saveMergeKey()" style="font-family:monospace;direction:ltr;text-align:left">
<p class="hint" data-i18n="toolsKeyHint">يُحفظ في متصفحك فقط (localStorage) ولا يُرسل إلا إلى هذا الموقع كترويسة X-API-Key — لا يُسجَّل ولا يُشارك مع أي طرف.</p>
<label for="mergeName" data-i18n="mergeNameLabel">اسم المجموعة</label>
<input id="mergeName" data-i18n-ph="mergeNamePh" placeholder="مثال: فحص أمني كامل">
<p data-i18n="mergePickTools">اختر الأدوات المراد دمجها:</p>
<div id="mergeChecklist">{checklist}</div>
<button onclick="createMerge()" data-i18n="mergeCreate">ادمج المجموعة</button>
<p id="mergeMsg"></p>
<h3 data-i18n="mergeMyMerges">مجموعاتي</h3>
<div id="mergeList"></div>
<label for="mergeInputs" data-i18n="mergeInputsLabel">مدخلات كل أداة (JSON — اختياري)</label>
<textarea id="mergeInputs" data-i18n-ph="mergeInputsPh" placeholder='{{"delegation-chain": {{"chain": ["a", "b"], "action": "read"}}}}'></textarea>
<label><input type="checkbox" id="mergeFailFast" checked> <span data-i18n="mergeFailFast">أوقف عند أول خطأ (fail_fast)</span></label>
<pre id="mergeOut" data-i18n="toolsResultHere">النتيجة ستظهر هنا…</pre>
<button id="mergeOutPdfBtn" class="copy" style="display:none;margin-top:8px" onclick="saveToolPdf('merge')" data-i18n="savePdf">حفظ كـ PDF</button>
</div>
</div>
<script>
function toggleMergePanel(){{
  const p = document.getElementById('mergePanel');
  const open = p.style.display === 'none';
  p.style.display = open ? 'block' : 'none';
  document.getElementById('mergeChevron').textContent = open ? '▴' : '▾';
  if (open) loadMerges();
}}
function mergeKey(){{
  // مفتاح قسم الدمج أولاً، ثم حقل مفتاح الأدوات أدناه، ثم التخزين المحلي —
  // الدمج كان يقرأ حقل الأدوات البعيد فقط، فكان يفشل بصمت بلا مفتاح.
  var m = document.getElementById('mergeKey');
  if (m && m.value.trim()) return m.value.trim();
  var t = document.getElementById('toolKey');
  if (t && t.value.trim()) return t.value.trim();
  try {{ return localStorage.getItem('gate-api-key') || ''; }} catch (e) {{ return ''; }}
}}
function saveMergeKey(){{
  var k = mergeKey();
  try {{ localStorage.setItem('gate-api-key', k); }} catch (e) {{}}
  var t = document.getElementById('toolKey');
  if (t) t.value = k;
}}
async function loadMerges(){{
  const list = document.getElementById('mergeList');
  const msg = document.getElementById('mergeMsg');
  const key = mergeKey();
  if (!key) {{ list.innerHTML = ''; if (msg) msg.textContent = I18N[lang].toolsNeedKey; return; }}
  try {{
    const r = await fetch('/api/v1/merges', {{headers: {{'X-API-Key': key}}}});
    if (!r.ok) {{ if (msg) msg.textContent = I18N[lang].mergeLoadError; return; }}
    const d = await r.json();
    renderMerges(d.merges || []);
  }} catch (e) {{ if (msg) msg.textContent = I18N[lang].mergeLoadError; }}
}}
function renderMerges(items){{
  const list = document.getElementById('mergeList');
  if (!items.length) {{ list.innerHTML = '<p>' + escHtml(I18N[lang].mergeNoMerges) + '</p>'; return; }}
  list.innerHTML = items.map(function(m){{
    return '<div class="merge-row"><b>' + escHtml(m.name) + '</b> — ' + m.tool_ids.length + ' ' + escHtml(I18N[lang].mergeToolsWord) + ' — ' + m.price_cents + '¢'
      + ' <button onclick="runMerge(' + m.id + ')">' + escHtml(I18N[lang].mergeRun) + '</button>'
      + ' <button class="copy" onclick="unlinkMerge(' + m.id + ')">' + escHtml(I18N[lang].mergeUnlink) + '</button></div>';
  }}).join('');
}}
async function createMerge(){{
  const msg = document.getElementById('mergeMsg');
  const key = mergeKey();
  if (!key) {{ msg.textContent = I18N[lang].toolsNeedKey; return; }}
  const name = val('mergeName');
  const ids = Array.from(document.querySelectorAll('#mergeChecklist input[data-merge-tool]:checked')).map(function(el){{ return el.getAttribute('data-merge-tool'); }});
  if (!name) {{ msg.textContent = I18N[lang].toolsEmpty; return; }}
  if (!ids.length) {{ msg.textContent = I18N[lang].mergeNeedTools; return; }}
  msg.textContent = I18N[lang].toolsWorking;
  try {{
    const r = await fetch('/api/v1/merges', {{method:'POST', headers:{{'Content-Type':'application/json','X-API-Key':key}}, body: JSON.stringify({{name: name, tool_ids: ids}})}});
    let d = {{}};
    try {{ d = await r.json(); }} catch (e) {{}}
    if (!r.ok) {{ msg.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2); return; }}
    msg.textContent = I18N[lang].mergeCreated;
    document.getElementById('mergeName').value = '';
    document.querySelectorAll('#mergeChecklist input[data-merge-tool]:checked').forEach(function(el){{ el.checked = false; }});
    loadMerges();
  }} catch (e) {{ msg.textContent = I18N[lang].tryError; }}
}}
async function runMerge(id){{
  const out = document.getElementById('mergeOut');
  const key = mergeKey();
  if (!key) {{ out.textContent = I18N[lang].toolsNeedKey; return; }}
  let inputs = {{}};
  const raw = val('mergeInputs');
  if (raw) {{ try {{ inputs = JSON.parse(raw); }} catch (e) {{ out.textContent = I18N[lang].toolsEmpty; return; }} }}
  const failFast = document.getElementById('mergeFailFast').checked;
  out.textContent = I18N[lang].toolsWorking;
  try {{
    const r = await fetch('/api/v1/merges/' + id + '/run', {{method:'POST', headers:{{'Content-Type':'application/json','X-API-Key':key}}, body: JSON.stringify({{inputs: inputs, fail_fast: failFast}})}});
    let d = {{}};
    try {{ d = await r.json(); }} catch (e) {{}}
    if (r.status === 401) {{ out.textContent = I18N[lang].toolsNoKey; return; }}
    if (r.status === 402 && d.detail && d.detail.message) {{ out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2); return; }}
    if (!r.ok) {{ out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2); return; }}
    out.textContent = JSON.stringify(d, null, 2);
    noteResult('merge', 'mergeOut', d);
  }} catch (e) {{ out.textContent = I18N[lang].tryError; }}
}}
async function unlinkMerge(id){{
  const key = mergeKey();
  if (!key) return;
  try {{
    const r = await fetch('/api/v1/merges/' + id, {{method:'DELETE', headers:{{'X-API-Key':key}}}});
    if (r.ok) {{ document.getElementById('mergeMsg').textContent = I18N[lang].mergeDeleted; loadMerges(); }}
  }} catch (e) {{}}
}}
// التهيئة (applyLang و loadMerges) تتم في السكربت الرئيسي في نهاية
// الصفحة — هذا القسم الآن في أعلى الصفحة، قبل تعريفها.
</script>'''
    return _MERGE_HTML


# ---- Billing: الدفع لكل استدعاء (5 سنت/فحص، USDC على Base) ----

class KeyCreateIn(BaseModel):
    name: str

class TopupIn(BaseModel):
    api_key: str
    tx_hash: str
    ref: str | None = None
    link_token: str | None = None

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
            "free_scans": billing.new_key_free_scans(),
            "warning": "Save this key now — it will not be shown again."}

class CreditIn(BaseModel):
    key_id: int
    cents: int

@app.post("/billing/credit")
def credit_api_key(payload: CreditIn,
                   x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """يضيف رصيداً لمفتاح — للمالك فقط (X-Admin-Token = ADMIN_TOKEN).
    للمنح (مفاتيح الهدايا ومفاتيح الشهر) بدون تحويل USDC على السلسلة.
    الحد الأقصى 10,000 سنت ($100) لكل استدعاء."""
    if not ADMIN_TOKEN:
        raise HTTPException(status_code=503,
                            detail="key credit is disabled: ADMIN_TOKEN is not configured")
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="invalid admin token")
    if payload.cents <= 0 or payload.cents > 10_000:
        raise HTTPException(status_code=400,
                            detail="cents must be between 1 and 10000")
    try:
        info = billing.credit(payload.key_id, payload.cents)
    except billing.InvalidKey:
        raise HTTPException(status_code=404, detail="unknown key_id")
    return {"key_id": payload.key_id, "credited_cents": payload.cents, **info}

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
    if row.get("is_shared"):
        raise HTTPException(
            status_code=400,
            detail="shared free keys cannot be topped up — "
                   "buy a personal key to add paid balance")
    result = billing.apply_topup(row["id"], payload.tx_hash)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    if payload.ref or payload.link_token:
        code, tag, token = _resolve_referral_link(payload.ref,
                                                 payload.link_token)
        if code:
            event = _record_referral(code, row["key_hash"], "topup",
                                     result["credited_cents"],
                                     payload.tx_hash)
            _record_attribution_safe(
                code, token, tag, row["id"], "paid",
                result["credited_cents"],
                event["commission_cents"] if event else 0, "converted")
    return result


@app.get("/billing/shared-keys")
def shared_keys():
    """المفاتيح المجانية المشتركة — عامة للجميع: 5 مفاتيح ثابتة، كل واحد
    200 فحص تتجدد كل 24 ساعة، بلا تراكم. بلا مصادقة — القيم معروضة
    على الصفحة الرئيسية أصلاً، فإخفاؤها هنا بلا معنى."""
    by_name = dict(zip(billing.SHARED_FREE_NAMES, billing.SHARED_FREE_KEYS))
    rows = billing.list_shared_keys()
    keys = []
    for row in rows:
        keys.append({
            "n": int(row["name"].split("-")[1]),
            "label": row["name"],
            "key": by_name[row["name"]],
            "free_scans_left": billing.free_scans_left(row),
            "free_scans_total": billing.SHARED_FREE_SCANS,
            "resets_at": billing.shared_resets_at(row),
        })
    return {"keys": keys}


# ---- MemoryWard: تجربة مستضافة برصيد مشترك ----
# فحص سلامة ذاكرة الوكيل (تسميم/تناقض/قدم/أسرار/تكرار/تلوث ذاتي).
# التجربة المجانية: فحصان مستضافان باليوم لكل مستخدم (IP hash)
# كحد أقصى، ضمن سقف رصيد مشترك 500 فحص يومياً للجميع معاً،
# يتجدد عند منتصف الليل UTC، الأسبقية لمن يأتي أولاً. بعد
# الفحصين: مدفوع فقط (RapidAPI أو مفتاح API بـ$2/فحص). الحمولة تُفحص في الذاكرة فقط ولا تُحفظ أبداً (لا حمولات ولا
# نتائج — عدّاد اليوم فقط). المسار المدفوع: X-API-Key صالح برصيد
# مدفوع كافٍ يُخصم منه 200 سنت ($2) ويتجاوز الرصيد المشترك؛ مفتاح
# غير صالح 401 ورصيد غير كافٍ 402 — لا سقوط صامت على الرصيد المجاني.
MEMORY_WARD_MAX_ENTRIES = 5000
MEMORY_WARD_MAX_BYTES = 2_000_000
MEMORY_WARD_IP_DAILY = 2  # owner decision 2026-12-15: 2 free hosted scans/day per user
_mw_ip_day: dict = {"day": "", "ips": {}}


def _mw_ip_used(ip_hash: str, day: str) -> int:
    if _mw_ip_day["day"] != day:
        _mw_ip_day["day"] = day
        _mw_ip_day["ips"] = {}
    return _mw_ip_day["ips"].get(ip_hash, 0)


def _mw_ip_bump(ip_hash: str, day: str) -> None:
    if _mw_ip_day["day"] != day:
        _mw_ip_day["day"] = day
        _mw_ip_day["ips"] = {}
    _mw_ip_day["ips"][ip_hash] = _mw_ip_day["ips"].get(ip_hash, 0) + 1


@app.get("/memory-ward/pool")
def memory_ward_pool():
    """حالة رصيد MemoryWard التجريبي المشترك اليوم — عامة، بلا مصادقة:
    حجم الرصيد، المستخدَم اليوم، المتبقي، وموعد التجديد (منتصف الليل
    UTC)."""
    status = billing.memory_ward_pool_status()
    status["price_cents"] = billing.MEMORY_WARD_PRICE_CENTS
    status["free_scans_per_user_per_day"] = MEMORY_WARD_IP_DAILY
    status["note"] = (
        "Free hosted trial: 2 scans per day per user, within a shared "
        "500/day ceiling for everyone combined, renews daily at UTC "
        "midnight. Beyond that it is paid: subscribe on RapidAPI "
        "(https://rapidapi.com/MohammedAnuAhmadEdwan/api/memoryward-agent-memory-integrity-monitor) or pay $2/scan with an X-API-Key (top up via "
        "POST /billing/topup). The open local CLI "
        "(github.com/mohedwa1234-rgb/memory-ward) still works free. "
        "Scan payloads are processed in memory only and never stored.")
    return status


@app.post("/memory-ward/scan")
async def memory_ward_scan(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key")):
    """افحص ذاكرة وكيل مستضافاً: الجسم JSON — مصفوفة مدخلات، أو
    {"entries": [...]}، أو {"results": [...]} بصيغة Mem0، مع
    stale_days اختياري. طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla،
    سر مشترك صحيح) تُقبل بلا مفتاح وبلا خصم وتتجاوز الرصيد المشترك
    وحد الـ IP — السوق تحاسب مشتركها، تماماً كباقي أدوات البوابة.
    بلا مفتاح: فحصان مجانيان باليوم لكل مستخدم ضمن سقف مشترك
    500 للجميع معاً؛ عند تجاوز الحد
    429). بمفتاح X-API-Key: خصم $2 من الرصيد المدفوع وتجاوز الرصيد
    المشترك (401/402 عند الخلل). حدود الحمولة (5000 مدخل/2MB) تسري
    على الجميع. الحمولة تُعالج في الذاكرة فقط ولا تُحفظ أبداً."""
    raw = await request.body()
    if len(raw) > MEMORY_WARD_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"payload too large: max {MEMORY_WARD_MAX_BYTES} bytes — "
                   "split the memory store or run the open local CLI")
    try:
        data = json.loads(raw) if raw.strip() else None
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="body must be JSON")
    stale_days = 180
    items = None
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("entries", "results", "memories"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        raw_stale = data.get("stale_days")
        if isinstance(raw_stale, int) and not isinstance(raw_stale, bool):
            stale_days = max(1, min(3650, raw_stale))
    if items is None:
        raise HTTPException(
            status_code=400,
            detail='send a JSON array of memory entries, or '
                   '{"entries": [...]}, or Mem0-style {"results": [...]}')
    if not items:
        raise HTTPException(status_code=400,
                            detail="no memory entries to scan")
    if len(items) > MEMORY_WARD_MAX_ENTRIES:
        raise HTTPException(
            status_code=413,
            detail=f"too many entries: max {MEMORY_WARD_MAX_ENTRIES} per "
                   "hosted scan — split the store or run the open local CLI")
    entries = memory_ward.entries_from_data(items, source="hosted-api")

    # السوق الوكيلة أولاً (كباقي الأدوات): سر وكيل صحيح يعني أن السوق
    # تحاسب المشترك، فلا خصم من البوابة ولا سحب من الرصيد المشترك
    # ولا حد IP — وإلا استنزف مشتركو السوق الرصيد المجاني واصطدموا
    # بحد الـ IP لأن طلباتهم الموكَّلة بلا مفتاح بوابة. سر خاطئ يعني
    # via=None فيسقط الطلب على المسارين العاديين كما كان.
    via = _marketplace_via(request)
    if via:
        billing_block = {"via": f"marketplace:{via}",
                         "charged_cents": 0,
                         "note": f"billed by {via}"}
        pool = billing.memory_ward_pool_status()
    elif x_api_key:
        row = _require_key(x_api_key)
        try:
            info = billing.charge_cents(
                row["id"], billing.MEMORY_WARD_PRICE_CENTS,
                endpoint="memory-ward/scan")
        except billing.InsufficientBalance as e:
            raise HTTPException(status_code=402, detail={
                "error": "insufficient paid balance for a hosted "
                         "MemoryWard scan",
                "price_cents": billing.MEMORY_WARD_PRICE_CENTS,
                "balance_cents": e.balance_cents,
                "note": "Hosted scans charge the paid balance only ($2); "
                        "free scans do not cover them. Top up with USDC "
                        "on Base via POST /billing/topup, or omit the "
                        "X-API-Key to use the shared free daily pool.",
            })
        billing_block = {"via": "paid", **info}
        pool = billing.memory_ward_pool_status()
    else:
        day = datetime.now(timezone.utc).date().isoformat()
        ip_hash = _try_client_ip_hash(request)
        if _mw_ip_used(ip_hash, day) >= MEMORY_WARD_IP_DAILY:
            raise HTTPException(status_code=429, detail={
                "error": "free hosted scans exhausted: 2 per day per "
                         "user",
                "limit_per_ip_per_day": MEMORY_WARD_IP_DAILY,
                "paid_options": {
                    "rapidapi": "https://rapidapi.com/MohammedAnuAhmadEdwan/api/memoryward-agent-memory-integrity-monitor",
                    "api_key": "pay $2/scan with an X-API-Key; top "
                               "up via POST /billing/topup",
                },
                "note": "You used your 2 free hosted scans for today. "
                        "Subscribe on RapidAPI or pay $2/scan with an "
                        "X-API-Key (top up via POST /billing/topup). "
                        "The open local CLI still works free "
                        "(github.com/mohedwa1234-rgb/memory-ward).",
            })
        pool = billing.claim_memory_ward_scan()
        if pool is None:
            status = billing.memory_ward_pool_status()
            raise HTTPException(status_code=429, detail={
                "error": "the shared free daily pool is exhausted",
                "pool_size": status["pool_size"],
                "used_today": status["used_today"],
                "remaining": 0,
                "resets_at": status["resets_at"],
                "paid_options": {
                    "rapidapi": "https://rapidapi.com/MohammedAnuAhmadEdwan/api/memoryward-agent-memory-integrity-monitor",
                    "api_key": "pay $2/scan with an X-API-Key; top "
                               "up via POST /billing/topup",
                },
                "note": "The shared daily pool is exhausted and "
                        "renews at UTC midnight. Subscribe on RapidAPI "
                        "or pay $2/scan with an X-API-Key (top up via "
                        "POST /billing/topup). The open local CLI "
                        "still works free "
                        "(github.com/mohedwa1234-rgb/memory-ward).",
            })
        _mw_ip_bump(ip_hash, day)
        billing_block = {"via": "shared-pool", "charged_cents": 0}

    result = memory_ward.scan_entries(entries, source="hosted-api",
                                      stale_days=stale_days)
    out = result.to_dict()
    out["pool"] = pool
    out["billing"] = billing_block
    out["privacy"] = ("Processed in memory only — payload and findings "
                      "are never stored; only the daily pool counter is "
                      "kept.")
    return out


@app.post("/billing/key/free")
def free_key(request: Request):
    """متقاعد: المفاتيح المجانية بالبريد أُلغيت — التجربة المجانية الآن
    5 مفاتيح مشتركة ظاهرة للجميع (GET /billing/shared-keys). أي POST
    هنا يرجع 410 مهما كان جسم الطلب."""
    raise HTTPException(
        status_code=410,
        detail="Free keys by email are retired — try the 5 shared free keys: "
               "GET /billing/shared-keys (each 200 scans, renewing every 24h).")


class BuyIn(BaseModel):
    tx_hash: str
    name: str | None = None
    ref: str | None = None
    link_token: str | None = None

@app.post("/billing/buy")
def buy_key(payload: BuyIn):
    """اشترِ مفتاحاً بالدفع — بدون مفتاح مسبق وبدون رمز أدمن: أرسل USDC
    على Base إلى محفظة المالك أولاً، ثم أرسل هنا {tx_hash, name?} —
    نتحقق من التحويل على السلسلة وننشئ لك مفتاحاً مشحوناً فوراً.
    الدفع نفسه هو البوابة. المفتاح الكامل يظهر مرة واحدة في الرد."""
    if not billing.receiving_wallet():
        raise HTTPException(
            status_code=503,
            detail="buying is not available yet: receiving wallet is not configured")
    tx = (payload.tx_hash or "").strip()
    if not (tx.startswith("0x") and len(tx) == 66):
        raise HTTPException(status_code=400, detail="invalid tx_hash format")
    result = billing.apply_purchase(tx, payload.name)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    if payload.ref or payload.link_token:
        code, tag, token = _resolve_referral_link(payload.ref,
                                                 payload.link_token)
        if code:
            key_hash = billing._hash_key(result["api_key"])
            _record_attribution_safe(code, token, tag, result["key_id"],
                                     "key_created", 0, 0, "pending")
            event = _record_referral(code, key_hash, "buy",
                                     result["amount_cents"], tx)
            _record_attribution_safe(
                code, token, tag, result["key_id"], "paid",
                result["amount_cents"],
                event["commission_cents"] if event else 0, "converted")
    return {"api_key": result["api_key"], "key_id": result["key_id"],
            "name": result["name"], "amount_cents": result["amount_cents"],
            "credited_cents": result["credited_cents"],
            "balance_cents": result["balance_cents"],
            "balance_usd": result["balance_usd"],
            "free_scans_left": result["free_scans_left"],
            "price_cents": result["price_cents"],
            "warning": "Save this key now — it will not be shown again."}


@app.get("/billing/admin/summary")
def admin_usage_summary(x_admin_token: str | None = Header(default=None)):
    """ملخص استخدام إجمالي للمالك فقط (X-Admin-Token): أرقام بلا مفاتيح
    ولا إيميلات ولا قيم سرية — لمراقبة الاستخدام اليومي."""
    _require_admin(x_admin_token)
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    with billing._connect() as conn:
        total_keys = billing._execute(
            conn, "SELECT COUNT(*) AS c FROM api_keys").fetchone()["c"]
        keys_24h = billing._execute(
            conn, "SELECT COUNT(*) AS c FROM api_keys WHERE created_at >= ?",
            (since,)).fetchone()["c"]
        usage_total = billing._execute(
            conn, "SELECT COUNT(*) AS c FROM usage_log").fetchone()["c"]
        last_activity = billing._execute(
            conn, "SELECT MAX(created_at) AS m FROM usage_log").fetchone()["m"]
        rows = billing._execute(
            conn,
            "SELECT endpoint, COUNT(*) AS calls, "
            "COALESCE(SUM(charged_cents), 0) AS charged_cents "
            "FROM usage_log WHERE created_at >= ? "
            "GROUP BY endpoint ORDER BY calls DESC",
            (since,)).fetchall()
        topups = billing._execute(
            conn,
            "SELECT COUNT(*) AS c, COALESCE(SUM(amount_cents), 0) AS s "
            "FROM topups WHERE created_at >= ?",
            (since,)).fetchone()
        sums = billing._execute(
            conn,
            "SELECT COALESCE(SUM(free_scans_used), 0) AS free_used, "
            "COALESCE(SUM(balance_cents), 0) AS paid_balance "
            "FROM api_keys").fetchone()
        per_key = billing._execute(
            conn,
            "SELECT k.id AS id, k.created_at AS created_at, "
            "COUNT(u.id) AS calls, MIN(u.created_at) AS first_use, "
            "MAX(u.created_at) AS last_use "
            "FROM api_keys k LEFT JOIN usage_log u ON u.key_id = k.id "
            "GROUP BY k.id, k.created_at ORDER BY k.id").fetchall()
    return {
        "checked_at": billing._now(),
        "total_keys": total_keys,
        "keys_last_24h": keys_24h,
        "usage_total": usage_total,
        "last_activity_at": last_activity,
        "per_key": [dict(r) for r in per_key],
        "usage_last_24h": {
            "total": sum(r["calls"] for r in rows),
            "charged_cents": sum(r["charged_cents"] for r in rows),
            "by_endpoint": [dict(r) for r in rows],
        },
        "free_scans_used_total": sums["free_used"],
        "paid_balance_cents_total": sums["paid_balance"],
        "topups_last_24h": {"count": topups["c"], "amount_cents": topups["s"]},
    }


# ---- Referrals: برنامج الإحالة — عمولة 30% لمدة 12 شهراً ----

def _record_referral(ref: str, key_hash: str, kind: str, amount_cents: int,
                     tx_hash: str) -> dict | None:
    """سجّل عمولة إحالة بعد دفعة ناجحة — لا تفشل الشراء أبداً إن تعذّر
    التسجيل؛ رمز غير معروف يُتجاهل بصمت. يرجع حدث العمولة أو None."""
    try:
        return referrals.record_payment(tx_hash, ref, key_hash, kind,
                                        amount_cents)
    except Exception:
        logger.warning("referral recording failed for ref=%s kind=%s",
                       ref, kind, exc_info=True)
        return None


def _resolve_referral_link(ref: str | None,
                           link_token: str | None) -> tuple:
    """حلّل الإحالة إلى (رمز الشريك، الوسم، رمز الرابط) — الرابط الموسوم
    (?l=TOKEN) أقوى من ?ref= لأنه غير قابل للتخمين؛ ورمز غير معروف
    يُتجاهل بصمت فيعود إلى ?ref=، وإن كان مجهولاً أيضاً يرجع None."""
    token = (link_token or "").strip() or None
    if token:
        try:
            link = referrals.get_link(token)
        except Exception:
            link = None
        if link:
            return link["affiliate_code"], link["tag"], token
    if ref:
        aff = referrals.get_affiliate(ref)
        if aff:
            return aff["code"], None, None
    return None, None, None


def _record_attribution_safe(code: str, token: str | None, tag: str | None,
                             key_id: int, event: str, amount_cents: int,
                             commission_cents: int, status: str) -> None:
    """سجّل حدث إحالة — لا يفشل الشراء أبداً إن تعذّر التسجيل."""
    try:
        referrals.record_attribution(code, token, tag, key_id, event,
                                     amount_cents, commission_cents, status)
    except Exception:
        logger.warning("referral attribution failed code=%s event=%s",
                       code, event, exc_info=True)


def _require_admin(x_admin_token: str | None) -> None:
    if not ADMIN_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="admin is not configured: ADMIN_TOKEN is not set")
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="invalid admin token")


class AffiliateCreateIn(BaseModel):
    code: str
    name: str
    wallet: str | None = None

@app.post("/affiliate/create")
def create_affiliate(payload: AffiliateCreateIn,
                     x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """أنشئ شريك إحالة — للمالك فقط (X-Admin-Token). الرمز أحرف صغيرة
    وأرقام وشرطة/شرطة سفلية فقط. يرجع رابط الإحالة الخاص بالشريك."""
    _require_admin(x_admin_token)
    try:
        aff = referrals.create_affiliate(payload.code, payload.name,
                                         payload.wallet)
    except referrals.DuplicateCodeError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except referrals.InvalidCodeError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, **aff,
            "referral_link": referrals.referral_link(aff["code"]),
            "commission_rate_percent": referrals.COMMISSION_RATE_PERCENT,
            "commission_window_months": referrals.COMMISSION_WINDOW_MONTHS}


class AffiliateBulkItem(BaseModel):
    code: str | None = None
    name: str | None = None
    wallet: str | None = None

class AffiliateBulkIn(BaseModel):
    affiliates: list[AffiliateBulkItem]

@app.post("/affiliate/bulk")
def bulk_create_affiliates(payload: AffiliateBulkIn,
                           x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """أنشئ عدة شركاء دفعة واحدة — للمالك فقط (X-Admin-Token). ذرّي لكل
    عنصر لا للكل: عنصر سيئ (مكرر أو رمز غير صالح) لا يمنع بقية العناصر.
    يرجع نتيجة كل عنصر: created / skipped-duplicate / invalid (مع السبب)."""
    _require_admin(x_admin_token)
    return referrals.bulk_create(
        [{"code": i.code, "name": i.name, "wallet": i.wallet}
         for i in payload.affiliates])


@app.get("/affiliate/stats")
def get_affiliate_stats(code: str = Query(...)):
    """إحصاءات شريك برمزه (عامة بالرمز): عملاء محالون، مدفوعات، عمولة
    مكتسبة/مدفوعة/مستحقة. 404 إن لم يكن الرمز معروفاً."""
    stats = referrals.affiliate_stats(code)
    if stats is None:
        raise HTTPException(status_code=404, detail="unknown affiliate code")
    return stats


class AffiliateLinkIn(BaseModel):
    code: str
    tag: str

@app.post("/affiliate/link")
def mint_affiliate_link(payload: AffiliateLinkIn,
                        x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """استخرج رابط إحالة موسوماً جديداً — للمالك فقط (X-Admin-Token).
    كل استدعاء يولّد رمز رابط (token) فريداً مختلفاً، حتى لنفس الرمز
    والوسم؛ المتصل لا يزوّد الرمز أبداً. 404 إن لم يكن رمز الشريك
    معروفاً، و400 لوسم فارغ أو أطول من 64 حرفاً."""
    _require_admin(x_admin_token)
    try:
        link = referrals.mint_link(payload.code, payload.tag)
    except LookupError:
        raise HTTPException(status_code=404, detail="unknown affiliate code")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, **link,
            "commission_rate_percent": referrals.COMMISSION_RATE_PERCENT,
            "commission_window_months": referrals.COMMISSION_WINDOW_MONTHS}


@app.get("/affiliate/links")
def get_affiliate_links(code: str = Query(...)):
    """روابط شريك برمزه: الرابط الأساسي أولاً ثم الموسومة، كل منها
    بملخص (مفاتيح، مدفوعات، عمولة مكتسبة/مدفوعة/مستحقة).
    404 إن لم يكن الرمز معروفاً."""
    result = referrals.list_links(code)
    if result is None:
        raise HTTPException(status_code=404, detail="unknown affiliate code")
    return result


class AffiliatePayoutIn(BaseModel):
    code: str
    amount_cents: int
    tx_hash: str

@app.post("/affiliate/payout")
def create_affiliate_payout(payload: AffiliatePayoutIn,
                            x_admin_token: str | None = Header(default=None, alias="X-Admin-Token")):
    """سجّل دفعة عمولة لشريك بعد تحويل USDC له — للمالك فقط
    (X-Admin-Token). يرفض مبلغاً يتجاوز المستحق أو رقم عملية مسجلاً من قبل."""
    _require_admin(x_admin_token)
    try:
        payout = referrals.record_payout(payload.code, payload.amount_cents,
                                         payload.tx_hash)
    except LookupError:
        raise HTTPException(status_code=404, detail="unknown affiliate code")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, **payout}


# ---- MCP over HTTP on the same service: الوكلاء يتصلون بـ /mcp ----
# نفس كائن MCP في mcp_server.py، ونفس قاعدة الفوترة — خدمة واحدة،
# فلا حاجة لخدمة ثانية على Render.
# ملاحظة: http_app() ينشئ مساراً على /mcp داخل التطبيق المركَّب، لذلك
# يُركَّب على الجذر "/" (فيصير /mcp)، لا على "/mcp" (كان سيصير /mcp/mcp).
# يُضاف في النهاية حتى تبقى مسارات FastAPI (/scan وغيرها) لها الأولوية.
# لا يُركَّب التطبيقان على "/" معاً: أول Mount على الجذر يبتلع كل طلب
# ويرجع 404 بدل تمريره للثاني (كسر /mcp عند إضافة MemoryWard).
# موزّع واحد يوجّه حسب المسار.
async def _mcp_dispatcher(scope, receive, send):
    if scope.get("path", "").startswith("/memory-ward/mcp"):
        await _mw_mcp_app(scope, receive, send)
    else:
        await _mcp_app(scope, receive, send)


app.mount("/", _mcp_dispatcher)
