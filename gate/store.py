"""Store page for GET /tools — the interactive catalog (HTML only).

No API behavior lives here: tool names, prices and endpoints are read from
tools.CATALOG, so the store can never drift from the real catalog. The JSON
catalog is untouched — this module only renders the browser (Accept:
text/html) variant.

MCP honesty note (verified 2026-12-04 with a local MCP probe): the HTTP MCP
server at /mcp reads the key from the `api_key` tool argument (or the
server-side GATE_API_KEY env var) — it does NOT read an X-API-Key header.
The "Copy MCP Config" snippet therefore uses the standard remote-server
shape (url + X-API-Key header, which is how Claude/Cursor send the key),
and the modal says plainly that each tool call also needs the key as the
`api_key` argument. Do not "fix" the snippet by inventing a header the
server reads — that would need a server-side auth change in mcp_server.py.
"""

import html
import json

from . import tools

MCP_URL = "https://ai-code-security-gate.onrender.com/mcp"

# Per-tool store copy: icon, the one-line problem, exactly 3 steps
# (input -> processing -> output), pricing line, MCP tool names.
# All of it mirrors the real behavior in gate/tools.py / mcp_server.py.
STORE_CONTENT = {
    "prompt-gate": {
        "icon": "\U0001f6e1\ufe0f",
        "problem": "وكلاء الذكاء الاصطناعي يسرّبون بيانات العملاء (إيميلات، أرقام "
                   "هواتف، بطاقات) أو ينفذون أوامر خبيثة محقونة في النص.",
        "steps": [
            "يرسل الوكيل النص إلى البوابة قبل إرساله إلى النموذج.",
            "يمسح النظام النص: يخفي البريد والهاتف والبطاقات والأسرار إلى "
            "[REDACTED]، ويكشف عبارات حقن الأوامر.",
            "يعيد النص الآمن للوكيل ليكمل عمله — أو blocked: true مع العبارة "
            "المطابقة عند وجود خطر.",
        ],
        "mcp": ["prompt_gate"],
        "price_line": "1 سنت (0.01 USDC) لكل عملية فحص.",
    },
    "memory": {
        "icon": "\U0001f9e0",
        "problem": "الوكيل ينسى كل شيء بين الجلسات — تفضيلات المشروع وقراراته "
                   "تضيع، فيعيد نفس الأخطاء ويسأل نفس الأسئلة.",
        "steps": [
            "خزّن أي نص مع project_id (مثال: «يفضل التوثيق بالعربية»).",
            "عند الحاجة، استرجع ذاكرة المشروع — كلها أو ببحث بكلمة مفتاحية.",
            "تصلك الذكريات مرتبة بالأحدث (حتى 20)، معزولة تماماً عن مفاتيح غيرك.",
        ],
        "mcp": ["memory_store", "memory_retrieve"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية حفظ أو استرجاع.",
    },
    "escrow": {
        "icon": "\U0001f91d",
        "problem": "كيف تدفع لوكيل مستقل قبل أن ينجز العمل، دون أن تخسر مالك إن "
                   "اختفى، ودون أن يعمل مجاناً إن لم تدفع؟",
        "steps": [
            "أنشئ ضماناً (escrow) بمبلغ الوكيل — الحالة Pending.",
            "ينفذ الوكيل العمل، وعند تأكيدك تُحرَّر الأموال (Released).",
            "يُسجَّل التحرير في سجل السمعة بنقطة إيجابية للوكيل، مع عمولة 1% فقط.",
        ],
        "mcp": ["escrow_create", "escrow_release"],
        "price_line": "بلا رسم استدعاء — عمولة 1% على المبلغ المحرر فقط. "
                      "محاكاة: لا تتحرك أموال حقيقية.",
    },
    "media-check": {
        "icon": "\U0001f5bc\ufe0f",
        "problem": "صور مولّدة بالذكاء الاصطناعي تُقدَّم على أنها حقيقية، ولا "
                   "طريقة سريعة للتحقق من مصدرها.",
        "steps": [
            "أرسل رابط الصورة (حتى 5MB، ومهلة 10 ثوانٍ).",
            "يفحص النظام بيانات C2PA/JUMBF المضمّنة في الملف.",
            "النتيجة: authentic مع الجهة المصدِرة، أو unverified — وبيانات EXIF "
            "تُعرض للمعلومة فقط ولا تكفي أبداً لإثبات الأصالة.",
        ],
        "mcp": ["media_check"],
        "price_line": "5 سنت (0.05 USDC) لكل صورة. رابط غير reachable يرجع 502 "
                      "بلا خصم.",
    },
    "locks": {
        "icon": "\U0001f512",
        "problem": "وكيلان يعدّلان الملف نفسه في وقت واحد فيفسدان عمل بعضهما.",
        "steps": [
            "يطلب الوكيل قفل مسار الملف (مع TTL — افتراضياً 300 ثانية).",
            "إذا كان المسار حراً، يُمنح القفل ويُسجَّل اسم الحامل ووقت انتهائه.",
            "أي وكيل آخر يُرفض طلبه حتى ينتهي القفل أو يحرّره حامله — وحده "
            "الحامل يستطيع التحرير.",
        ],
        "mcp": ["acquire_lock", "release_lock"],
        "price_line": "1 سنت (0.01 USDC) لكل طلب قفل أو تحرير.",
    },
    "proof": {
        "icon": "\u26d3\ufe0f",
        "problem": "«الوكيل قال إنه فعل كذا» — بلا دليل قابل للتحقق.",
        "steps": [
            "أرسل تفاصيل الإجراء (مثال: «قرأ ملف src/app.py»).",
            "يولّد النظام بصمة SHA-256 من الإجراء والوقت ورقم عشوائي، مربوطة "
            "ببصمة الإثبات السابقة (سلسلة).",
            "احفظ البصمة — أي تعديل لاحق في السجل يكسر السلسلة وينكشف فوراً.",
        ],
        "mcp": ["create_proof"],
        "price_line": "2 سنت (0.02 USDC) لكل إثبات.",
    },
    "spend": {
        "icon": "\U0001f4b3",
        "problem": "وكيل مستقل ينفق بلا سقف — فاتورة نموذج واحدة قد تخرج عن السيطرة.",
        "steps": [
            "حدّد ميزانية لكل وكيل (POST /tools/budget — مجاناً).",
            "قبل كل إنفاق، يتحقق النظام: المصروف الحالي + المبلغ ≤ الحد الأقصى؟",
            "إن نجح، يُصرَّح بالإنفاق ويُسجَّل ويُخصم من الميزانية، ويرجع الرصيد "
            "المتبقي.",
        ],
        "mcp": ["spend_check", "spend_record", "set_budget"],
        "price_line": "1 سنت (0.01 USDC) لكل محاولة إنفاق — تحديد الميزانية مجاني.",
    },
    "shadow": {
        "icon": "\U0001f575\ufe0f",
        "problem": "وكلاء يعملون في الظل — مفاتيح API غير مسجلة واتصالات بنماذج "
                   "لا يعرف عنها أحد.",
        "steps": [
            "أرسل سجلاتك (نصاً حتى 500KB، أو رابط ملف).",
            "يمسح النظام الأنماط: مفاتيح API غير مسجلة، واتصالات بنقاط "
            "OpenAI/Anthropic وغيرها، ومضيفين خارجيين غير معروفين.",
            "تصلك قائمة نتائج بخطورتها — والأسرار المطابقة تظهر مقنّعة (أول 4 "
            "وآخر 4 أحرف فقط)، فلا يُعاد إرسال مفتاح حي أبداً.",
        ],
        "mcp": ["shadow_scan"],
        "price_line": "10 سنت (0.10 USDC) لكل فحص سجلات.",
    },
    "brand": {
        "icon": "\U0001f3a8",
        "problem": "الوكلاء يولّدون صوراً بألوان لا تطابق هوية شركتك، فتخرج "
                   "موادك بمظهر غير متسق.",
        "steps": [
            "سجّل لوحة ألوان شركتك (POST /tools/brand-palette — مجاناً).",
            "أرسل الألوان المستخرجة من الصورة.",
            "يقارن النظام كل لون بلوحتك (مسافة إقليدية ≤ 30 تعني تطابقاً) "
            "ويرجع نسبة توافق 0–100% والألوان المطابقة.",
        ],
        "mcp": ["brand_check", "set_brand_palette"],
        "price_line": "2 سنت (0.02 USDC) لكل فحص — تسجيل اللوحة مجاني.",
    },
}


def _price_badge(t: dict) -> str:
    if t["price_cents"] == 0:
        return "عمولة 1% عند التحرير"
    return "%d¢ / استدعاء" % t["price_cents"]


def _card(t: dict) -> str:
    c = STORE_CONTENT[t["id"]]
    search = " ".join([t["name_ar"], t["name_en"], t["endpoint"],
                       c["problem"]])
    return (
        '<article class="card" data-tool="' + t["id"] + '" data-search="'
        + html.escape(search, quote=True) + '">'
        + '<div class="card-top"><span class="icon">' + c["icon"] + "</span>"
        + '<span class="price">' + _price_badge(t) + "</span></div>"
        + "<h3>" + html.escape(t["name_ar"]) + "</h3>"
        + '<p class="en">' + html.escape(t["name_en"]) + "</p>"
        + '<p class="problem">' + html.escape(c["problem"]) + "</p>"
        + '<div class="card-actions">'
        + '<button onclick="openModal(\'' + t["id"] + '\')">التفاصيل والتجربة</button>'
        + '<a class="try" href="/#tool-' + t["id"] + '">جرّبها الآن ←</a>'
        + "</div></article>"
    )


def _modal(t: dict) -> str:
    c = STORE_CONTENT[t["id"]]
    steps = "".join("<li>" + html.escape(s) + "</li>" for s in c["steps"])
    mcp_tools = "، ".join("<code>" + m + "</code>" for m in c["mcp"])
    return (
        '<div class="modal" id="modal-' + t["id"] + '" onclick="if(event.target===this)closeModal(\''
        + t["id"] + '\')">'
        + '<div class="modal-box">'
        + '<button class="close" onclick="closeModal(\'' + t["id"] + '\')">✕</button>'
        + "<h3>" + c["icon"] + " " + html.escape(t["name_ar"]) + "</h3>"
        + '<p class="en">' + html.escape(t["name_en"]) + " — <code>"
        + html.escape(t["endpoint"]) + "</code></p>"
        + "<h4>المشكلة</h4><p>" + html.escape(c["problem"]) + "</p>"
        + "<h4>كيف يعمل؟</h4><ol>" + steps + "</ol>"
        + "<h4>التسعير</h4><p>" + html.escape(c["price_line"]) + "</p>"
        + "<h4>مثال للـ MCP</h4>"
        + "<p>أداة MCP: " + mcp_tools + "</p>"
        + '<pre class="mcp-config"></pre>'
        + '<button class="copy-config" onclick="copyMcpConfig(this)">'
        + "نسخ كود التثبيت</button>"
        + '<p class="hint">الصق هذا في إعدادات MCP لعميلك (Claude / Cursor) — '
        + "المفتاح يُرسل كترويسة X-API-Key. ملاحظة: خادم MCP يطلب المفتاح "
        + "أيضاً كمعامل api_key عند استدعاء الأداة، فمرّره لوكيلك عند أول "
        + "استخدام إن طُلب منك.</p>"
        + '<p><a href="/#tool-' + t["id"] + '">جرّبها في صندوق التجربة ←</a></p>'
        + "</div></div>"
    )


_PAGE_TEMPLATE = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>متجر أدوات الوكلاء — AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 16px;line-height:1.7;overflow-x:hidden}
h1{font-size:clamp(22px,6vw,28px);margin:0}h2{font-size:20px;margin-top:28px}
h3{font-size:18px;margin:0 0 4px}h4{margin:16px 0 6px;font-size:16px}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
button.copy{background:#fff;color:#111;border:1px solid #111;padding:6px 12px;font-size:13px}
a{color:#111}
pre{background:#f4f4f4;padding:14px;white-space:pre-wrap;border-radius:8px;direction:ltr;text-align:left;overflow-x:auto;word-break:break-word}
code{word-break:break-all}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
.keybox{margin:16px 0}
.keybox label{display:block;font-size:14px}
.keybox input{width:100%;box-sizing:border-box;padding:10px;font-family:monospace;direction:ltr;text-align:left;margin-top:4px}
.hint{font-size:13px;color:#555;margin-top:4px}
.search{margin:16px 0}
.search input{width:100%;box-sizing:border-box;padding:12px;font-size:16px;border:1px solid #bbb;border-radius:8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));gap:14px}
.card{border:1px solid #ddd;border-radius:10px;padding:14px;display:flex;flex-direction:column}
.card-top{display:flex;justify-content:space-between;align-items:center}
.icon{font-size:26px}
.price{background:#111;color:#fff;border-radius:20px;padding:2px 10px;font-size:13px;white-space:nowrap}
.card .en{color:#555;font-size:13px;margin:2px 0 8px}
.card .problem{font-size:14px;flex:1}
.card-actions{display:flex;gap:10px;align-items:center;margin-top:10px;flex-wrap:wrap}
.card-actions button{padding:9px 16px;font-size:14px}
.card-actions a.try{font-size:14px}
.modal{display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:50;overflow-y:auto}
.modal-box{background:#fff;max-width:640px;margin:60px auto;padding:22px;border-radius:12px;position:relative}
.modal-box .close{position:absolute;top:10px;left:10px;background:#fff;color:#111;border:1px solid #111;padding:4px 10px;font-size:14px}
.modal-box .en{color:#555;font-size:13px}
.modal-box ol{padding-right:20px}
.modal-box .copy-config{padding:10px 18px;font-size:15px}
.keystrip{border:1px solid #ddd;border-radius:10px;padding:16px;margin:28px 0}
.keystrip ol{margin:8px 0}
#noResults{display:none;text-align:center;color:#555;padding:24px 0}</style></head><body>
<div class="top"><h1>🛠️ متجر أدوات الوكلاء</h1><a href="/">← الصفحة الرئيسية</a></div>
<p>9 أدوات للوكلاء على البوابة نفسها — كل أداة مسار مستقل (POST /tools/...) وتُخصم من رصيد مفتاحك بالسنت. الفحوصات المجانية العشرون خاصة بالفحص فقط ولا تنطبق على الأدوات. طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla) تُقبل بسر السوق المشترك وبلا خصم من البوابة — السوق تحاسب مشتركها.</p>
<div class="keybox">
<label for="storeKey">مفتاحك (X-API-Key) — يُستخدم في صناديق التجربة وكود تثبيت MCP</label>
<input id="storeKey" type="password" placeholder="sk-gate-…" oninput="saveStoreKey()">
<p class="hint">يُحفظ في متصفحك فقط (localStorage — نفس المفتاح الذي تستخدمه الصفحة الرئيسية) ولا يُرسل إلا إلى هذا الموقع — لا يُسجَّل ولا يُشارك مع أي طرف. بلا مفتاح، يظهر YOUR_API_KEY في كود التثبيت.</p>
</div>
<div class="search"><input id="storeSearch" type="search" placeholder="ابحث عن أداة… (مثال: ذاكرة، ألوان، قفل)" oninput="filterCards()"></div>
<div class="grid">__CARDS__</div>
<p id="noResults">لا توجد أداة تطابق بحثك — جرّب كلمة أخرى.</p>
__MODALS__
<div class="keystrip">
<h2>كيف تحصل على مفتاح؟</h2>
<ol>
<li>أرسل USDC على شبكة Base إلى عنوان الدفع (الحد الأدنى 1 دولار).</li>
<li>الصق رقم العملية في قسم الشراء.</li>
<li>احصل على مفتاحك ورصيدك فوراً — بدون انتظار وبدون مراسلة أحد.</li>
</ol>
<p><a href="/#buyForm">اشترِ مفتاحك من الصفحة الرئيسية ←</a></p>
</div>
<p><a href="/">← الصفحة الرئيسية (صناديق التجربة)</a></p>
<script>
var KEY = 'gate-api-key';
var MCP_URL = 'https://ai-code-security-gate.onrender.com/mcp';
function storeKey(){ var el = document.getElementById('storeKey'); return el ? (el.value || '').trim() : ''; }
function saveStoreKey(){ try { localStorage.setItem(KEY, storeKey()); } catch (e) {} refreshConfigs(); }
function loadStoreKey(){ try { var k = localStorage.getItem(KEY) || ''; var el = document.getElementById('storeKey'); if (el && k) el.value = k; } catch (e) {} refreshConfigs(); }
function mcpConfigText(){ var k = storeKey() || 'YOUR_API_KEY'; return JSON.stringify({mcpServers: {'ai-code-security-gate': {url: MCP_URL, headers: {'X-API-Key': k}}}}, null, 2); }
function refreshConfigs(){ var t = mcpConfigText(); var pres = document.querySelectorAll('pre.mcp-config'); for (var i = 0; i < pres.length; i++) { pres[i].textContent = t; } }
function fallbackCopy(text){ var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (e) {} document.body.removeChild(ta); }
function copyMcpConfig(btn){ var text = mcpConfigText(); function done(){ var old = btn.textContent; btn.textContent = 'تم النسخ ✓'; setTimeout(function(){ btn.textContent = old; }, 2000); } if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function(){ fallbackCopy(text); done(); }); } else { fallbackCopy(text); done(); } }
function openModal(id){ var m = document.getElementById('modal-' + id); if (m) m.style.display = 'block'; }
function closeModal(id){ var m = document.getElementById('modal-' + id); if (m) m.style.display = 'none'; }
document.addEventListener('keydown', function(e){ if (e.key === 'Escape') { var ms = document.querySelectorAll('.modal'); for (var i = 0; i < ms.length; i++) { ms[i].style.display = 'none'; } } });
function filterCards(){ var q = (document.getElementById('storeSearch').value || '').trim().toLowerCase(); var cards = document.querySelectorAll('.card'); var shown = 0; for (var i = 0; i < cards.length; i++) { var hay = cards[i].getAttribute('data-search') || ''; var ok = !q || hay.toLowerCase().indexOf(q) !== -1; cards[i].style.display = ok ? '' : 'none'; if (ok) shown++; } var none = document.getElementById('noResults'); if (none) none.style.display = shown ? 'none' : 'block'; }
loadStoreKey();
</script>
</body></html>"""


def render_store_page() -> str:
    """Render the store page from the live catalog (single source of truth)."""
    cards = "".join(_card(t) for t in tools.CATALOG)
    modals = "".join(_modal(t) for t in tools.CATALOG)
    return (_PAGE_TEMPLATE
            .replace("__CARDS__", cards)
            .replace("__MODALS__", modals))
