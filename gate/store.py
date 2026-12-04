"""Store page for GET /tools — the interactive catalog (HTML only).

No API behavior lives here: tool names, prices and endpoints are read from
tools.CATALOG, so the store can never drift from the real catalog. The JSON
catalog is untouched — this module only renders the browser (Accept:
text/html) variant.

MCP note: the HTTP MCP server at /mcp accepts the key as an X-API-Key
header (fallback: api_key argument, then GATE_API_KEY env — fixed in
commit 70b700f). The "Copy MCP Config" snippet therefore uses the standard
remote-server shape (url + X-API-Key header, which is how Claude/Cursor
send the key), and it genuinely works.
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
        "problem_en": "AI agents leak customer data (emails, phone numbers, "
                      "cards) or execute malicious instructions injected into "
                      "the text.",
        "steps_en": [
            "The agent sends the text to the gate before sending it to the model.",
            "The system scans the text: it hides emails, phones, cards and "
            "secrets as [REDACTED], and detects prompt-injection phrases.",
            "It returns the safe text to the agent — or blocked: true with the "
            "matched phrase when a risk is found.",
        ],
        "price_line_en": "1 cent (0.01 USDC) per check.",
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
        "problem_en": "The agent forgets everything between sessions — project "
                      "preferences and decisions are lost, so it repeats the "
                      "same mistakes and asks the same questions.",
        "steps_en": [
            "Store any text with a project_id (e.g. “prefers Arabic docs”).",
            "When needed, retrieve the project memory — all of it, or filtered "
            "by a keyword search.",
            "You get the memories newest first (up to 20), fully isolated "
            "from other keys.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per store or retrieve operation.",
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
        "problem_en": "How do you pay an independent agent before the work is "
                      "done, without losing your money if they disappear — and "
                      "without them working for free if you don't pay?",
        "steps_en": [
            "Create an escrow for the agent's amount — status Pending.",
            "The agent does the work; once you confirm, the funds are released "
            "(Released).",
            "The release is recorded in the reputation ledger with a positive "
            "point for the agent, for a 1% commission only.",
        ],
        "price_line_en": "No per-call fee — a 1% commission on the released "
                         "amount only. Simulated: no real money moves.",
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
        "problem_en": "AI-generated images are presented as real, with no quick "
                      "way to verify their origin.",
        "steps_en": [
            "Send the image URL (up to 5MB, 10-second timeout).",
            "The system checks the embedded C2PA/JUMBF data in the file.",
            "Result: authentic with the issuing authority, or unverified — "
            "EXIF data is shown for information only and never proves "
            "authenticity.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per image. An unreachable URL "
                         "returns 502 with no charge.",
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
        "problem_en": "Two agents editing the same file at the same time corrupt "
                      "each other's work.",
        "steps_en": [
            "An agent requests a lock on the file path (with a TTL — 300 "
            "seconds by default).",
            "If the path is free, the lock is granted and the holder's name and "
            "expiry time are recorded.",
            "Any other agent's request is refused until the lock expires or its "
            "holder releases it — only the holder can release.",
        ],
        "price_line_en": "1 cent (0.01 USDC) per lock or release request.",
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
        "problem_en": "“The agent says it did it” — with no verifiable evidence.",
        "steps_en": [
            "Send the action details (e.g. “read file src/app.py”).",
            "The system generates a SHA-256 fingerprint from the action, the "
            "time and a random nonce, chained to the previous proof's "
            "fingerprint.",
            "Keep the fingerprint — any later tampering with the log breaks the "
            "chain and is exposed instantly.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per proof.",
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
        "problem_en": "An independent agent spending with no cap — a single "
                      "model bill can spiral out of control.",
        "steps_en": [
            "Set a budget per agent (POST /tools/budget — free).",
            "Before each spend, the system checks: current spent + amount "
            "≤ max limit?",
            "If it passes, the spend is authorized, recorded and deducted from "
            "the budget, and the remaining balance is returned.",
        ],
        "price_line_en": "1 cent (0.01 USDC) per spend attempt — setting a "
                         "budget is free.",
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
        "problem_en": "Agents working in the shadows — unregistered API keys and "
                      "calls to models nobody knows about.",
        "steps_en": [
            "Send your logs (as text up to 500KB, or a file URL).",
            "The system scans for patterns: unregistered API keys, calls to "
            "OpenAI/Anthropic and other LLM endpoints, and unknown external "
            "hosts.",
            "You get a findings list with severities — matched secrets appear "
            "masked (first 4 and last 4 characters only), so a live key is "
            "never sent back.",
        ],
        "price_line_en": "10 cents (0.10 USDC) per log scan.",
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
        "problem_en": "Agents generate images in colors that don't match your "
                      "company's identity, so your materials look inconsistent.",
        "steps_en": [
            "Register your company's color palette (POST /tools/brand-palette "
            "— free).",
            "Send the colors extracted from the image.",
            "The system compares each color with your palette (Euclidean "
            "distance ≤ 30 means a match) and returns a 0–100% compliance "
            "score and the matching colors.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per check — registering the "
                         "palette is free.",
    },
}


# Chrome (non-tool) strings for the store page, in both languages.
# Everything the toggle swaps lives here — one data source, no duplication.
STORE_UI = {
    "ar": {
        "title": "🛠️ متجر أدوات الوكلاء",
        "subtitle": "9 أدوات للوكلاء على البوابة نفسها — كل أداة مسار مستقل "
                    "(POST /tools/...) وتُخصم من رصيد مفتاحك بالسنت. الفحوصات "
                    "المجانية العشرون خاصة بالفحص فقط ولا تنطبق على الأدوات. "
                    "طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla) تُقبل بسر "
                    "السوق المشترك وبلا خصم من البوابة — السوق تحاسب مشتركها.",
        "homeLink": "← الصفحة الرئيسية",
        "keyLabel": "مفتاحك (X-API-Key) — يُستخدم في صناديق التجربة وكود تثبيت MCP",
        "keyHint": "يُحفظ في متصفحك فقط (localStorage — نفس المفتاح الذي "
                   "تستخدمه الصفحة الرئيسية) ولا يُرسل إلا إلى هذا الموقع — لا "
                   "يُسجَّل ولا يُشارك مع أي طرف. بلا مفتاح، يظهر YOUR_API_KEY "
                   "في كود التثبيت.",
        "searchPh": "ابحث عن أداة… (مثال: ذاكرة، ألوان، قفل)",
        "noResults": "لا توجد أداة تطابق بحثك — جرّب كلمة أخرى.",
        "detailsBtn": "التفاصيل والتجربة",
        "tryNow": "جرّبها الآن ←",
        "problemH": "المشكلة",
        "howH": "كيف يعمل؟",
        "pricingH": "التسعير",
        "mcpH": "مثال للـ MCP",
        "mcpToolsLabel": "أداة MCP:",
        "copyBtn": "نسخ كود التثبيت",
        "copied": "تم النسخ ✓",
        "mcpHint": "الصق هذا في إعدادات MCP لعميلك (Claude / Cursor) — "
                   "المفتاح يُرسل كترويسة X-API-Key.",
        "playLink": "جرّبها في صندوق التجربة ←",
        "buyTitle": "كيف تحصل على مفتاح؟",
        "buyStep1": "أرسل USDC على شبكة Base إلى عنوان الدفع (الحد الأدنى 1 دولار).",
        "buyStep2": "الصق رقم العملية في قسم الشراء.",
        "buyStep3": "احصل على مفتاحك ورصيدك فوراً — بدون انتظار وبدون مراسلة أحد.",
        "buyLink": "اشترِ مفتاحك من الصفحة الرئيسية ←",
        "backHome": "← الصفحة الرئيسية (صناديق التجربة)",
    },
    "en": {
        "title": "🛠️ Agent Tools Store",
        "subtitle": "9 agent tools on the same gate — each tool is an independent "
                    "route (POST /tools/...) charged from your key balance in "
                    "cents. The 20 free checks are for scanning only and do not "
                    "apply to tools. Marketplace requests (RapidAPI/Zyla) are "
                    "accepted with the marketplace's shared secret and no charge "
                    "from the gate — the marketplace bills its subscriber.",
        "homeLink": "← Home page",
        "keyLabel": "Your key (X-API-Key) — used in the try-it boxes and the MCP install code",
        "keyHint": "Stored in your browser only (localStorage — the same key "
                   "the home page uses) and sent only to this site — never "
                   "logged or shared with anyone. Without a key, YOUR_API_KEY "
                   "appears in the install code.",
        "searchPh": "Search for a tool… (e.g. memory, colors, lock)",
        "noResults": "No tool matches your search — try another word.",
        "detailsBtn": "Details & try it",
        "tryNow": "Try it now →",
        "problemH": "The problem",
        "howH": "How it works",
        "pricingH": "Pricing",
        "mcpH": "MCP example",
        "mcpToolsLabel": "MCP tools:",
        "copyBtn": "Copy install code",
        "copied": "Copied ✓",
        "mcpHint": "Paste this into your MCP client's settings (Claude / "
                   "Cursor) — the key is sent as an X-API-Key header.",
        "playLink": "Try it in the playground →",
        "buyTitle": "How do I get a key?",
        "buyStep1": "Send USDC on the Base network to the payment address (minimum $1).",
        "buyStep2": "Paste the transaction hash in the buy section.",
        "buyStep3": "Get your key and balance instantly — no waiting, no messaging anyone.",
        "buyLink": "Buy your key from the home page →",
        "backHome": "← Home page (try-it boxes)",
    },
}


def _price_badge(t: dict, lang: str = "ar") -> str:
    if t["price_cents"] == 0:
        return ("عمولة 1% عند التحرير" if lang == "ar"
                else "1% commission on release")
    return "%d¢ / %s" % (t["price_cents"],
                         "استدعاء" if lang == "ar" else "call")


def _card(t: dict) -> str:
    c = STORE_CONTENT[t["id"]]
    # Bilingual haystack: search works in Arabic and in English alike.
    search = " ".join([t["name_ar"], t["name_en"], t["endpoint"],
                       c["problem"], c["problem_en"]])
    return (
        '<article class="card" data-tool="' + t["id"] + '" data-search="'
        + html.escape(search, quote=True) + '">'
        + '<div class="card-top"><span class="icon">' + c["icon"] + "</span>"
        + '<span class="price" data-tool-badge>' + _price_badge(t) + "</span></div>"
        + "<h3 data-tool-name>" + html.escape(t["name_ar"]) + "</h3>"
        + '<p class="en" data-tool-name-alt>' + html.escape(t["name_en"]) + "</p>"
        + '<p class="problem" data-tool-problem>' + html.escape(c["problem"]) + "</p>"
        + '<div class="card-actions">'
        + '<button data-i18n="detailsBtn" onclick="openModal(\'' + t["id"] + '\')">التفاصيل والتجربة</button>'
        + '<a class="try" data-i18n="tryNow" href="/#tool-' + t["id"] + '">جرّبها الآن ←</a>'
        + "</div></article>"
    )


def _modal(t: dict) -> str:
    c = STORE_CONTENT[t["id"]]
    steps = "".join(
        '<li data-tool-step="%d">%s</li>' % (i, html.escape(s))
        for i, s in enumerate(c["steps"]))
    mcp_tools = "، ".join("<code>" + m + "</code>" for m in c["mcp"])
    return (
        '<div class="modal" id="modal-' + t["id"] + '" onclick="if(event.target===this)closeModal(\''
        + t["id"] + '\')">'
        + '<div class="modal-box">'
        + '<button class="close" onclick="closeModal(\'' + t["id"] + '\')">✕</button>'
        + "<h3 data-tool-name>" + c["icon"] + " " + html.escape(t["name_ar"]) + "</h3>"
        + '<p class="en" data-tool-endpoint>' + html.escape(t["name_en"]) + " — <code>"
        + html.escape(t["endpoint"]) + "</code></p>"
        + "<h4 data-i18n=\"problemH\">المشكلة</h4>"
        + "<p data-tool-problem>" + html.escape(c["problem"]) + "</p>"
        + "<h4 data-i18n=\"howH\">كيف يعمل؟</h4><ol>" + steps + "</ol>"
        + "<h4 data-i18n=\"pricingH\">التسعير</h4>"
        + "<p data-tool-price>" + html.escape(c["price_line"]) + "</p>"
        + "<h4 data-i18n=\"mcpH\">مثال للـ MCP</h4>"
        + '<p><span data-i18n="mcpToolsLabel">أداة MCP:</span> ' + mcp_tools + "</p>"
        + '<pre class="mcp-config"></pre>'
        + '<button class="copy-config" data-i18n="copyBtn" onclick="copyMcpConfig(this)">'
        + "نسخ كود التثبيت</button>"
        + '<p class="hint" data-i18n="mcpHint">الصق هذا في إعدادات MCP لعميلك '
        + "(Claude / Cursor) — المفتاح يُرسل كترويسة X-API-Key.</p>"
        + '<p><a data-i18n="playLink" href="/#tool-' + t["id"] + '">جرّبها في صندوق التجربة ←</a></p>'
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
.top .lang{padding:8px 14px;font-size:14px}
html[dir="ltr"] .modal-box ol{padding-right:0;padding-left:20px}
html[dir="ltr"] .modal-box .close{left:auto;right:10px}
#noResults{display:none;text-align:center;color:#555;padding:24px 0}</style></head><body>
<div class="top"><h1 data-i18n="title">🛠️ متجر أدوات الوكلاء</h1><span><button class="lang" id="storeLangBtn" onclick="toggleStoreLang()">English 🌐</button> <a href="/" data-i18n="homeLink">← الصفحة الرئيسية</a></span></div>
<p data-i18n="subtitle">9 أدوات للوكلاء على البوابة نفسها — كل أداة مسار مستقل (POST /tools/...) وتُخصم من رصيد مفتاحك بالسنت. الفحوصات المجانية العشرون خاصة بالفحص فقط ولا تنطبق على الأدوات. طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla) تُقبل بسر السوق المشترك وبلا خصم من البوابة — السوق تحاسب مشتركها.</p>
<div class="keybox">
<label for="storeKey" data-i18n="keyLabel">مفتاحك (X-API-Key) — يُستخدم في صناديق التجربة وكود تثبيت MCP</label>
<input id="storeKey" type="password" placeholder="sk-gate-…" oninput="saveStoreKey()">
<p class="hint" data-i18n="keyHint">يُحفظ في متصفحك فقط (localStorage — نفس المفتاح الذي تستخدمه الصفحة الرئيسية) ولا يُرسل إلا إلى هذا الموقع — لا يُسجَّل ولا يُشارك مع أي طرف. بلا مفتاح، يظهر YOUR_API_KEY في كود التثبيت.</p>
</div>
<div class="search"><input id="storeSearch" type="search" data-i18n-ph="searchPh" placeholder="ابحث عن أداة… (مثال: ذاكرة، ألوان، قفل)" oninput="filterCards()"></div>
<div class="grid">__CARDS__</div>
<p id="noResults" data-i18n="noResults">لا توجد أداة تطابق بحثك — جرّب كلمة أخرى.</p>
__MODALS__
<div class="keystrip">
<h2 data-i18n="buyTitle">كيف تحصل على مفتاح؟</h2>
<ol>
<li data-i18n="buyStep1">أرسل USDC على شبكة Base إلى عنوان الدفع (الحد الأدنى 1 دولار).</li>
<li data-i18n="buyStep2">الصق رقم العملية في قسم الشراء.</li>
<li data-i18n="buyStep3">احصل على مفتاحك ورصيدك فوراً — بدون انتظار وبدون مراسلة أحد.</li>
</ol>
<p><a href="/#buyForm" data-i18n="buyLink">اشترِ مفتاحك من الصفحة الرئيسية ←</a></p>
</div>
<p><a href="/" data-i18n="backHome">← الصفحة الرئيسية (صناديق التجربة)</a></p>
<script>
var STORE_DATA = __STORE_DATA__;
var STORE_UI = __STORE_UI__;
var storeLang = 'ar';
try { storeLang = localStorage.getItem('store-lang') || 'ar'; } catch (e) {}
if (storeLang !== 'ar' && storeLang !== 'en') storeLang = 'ar';
function esc(s){ return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }
function applyStoreLang(){
  var t = STORE_UI[storeLang];
  var other = storeLang === 'ar' ? 'en' : 'ar';
  document.documentElement.lang = storeLang;
  document.documentElement.dir = storeLang === 'ar' ? 'rtl' : 'ltr';
  document.title = t.title;
  document.querySelectorAll('[data-i18n]').forEach(function(el){ var k = el.getAttribute('data-i18n'); if (t[k] !== undefined) el.textContent = t[k]; });
  document.querySelectorAll('[data-i18n-ph]').forEach(function(el){ var k = el.getAttribute('data-i18n-ph'); if (t[k] !== undefined) el.placeholder = t[k]; });
  var btn = document.getElementById('storeLangBtn'); if (btn) btn.textContent = storeLang === 'ar' ? 'English 🌐' : 'عربي 🌐';
  Object.keys(STORE_DATA).forEach(function(id){
    var d = STORE_DATA[id];
    var card = document.querySelector('.card[data-tool="' + id + '"]');
    var modal = document.getElementById('modal-' + id);
    function set(scope, sel, val){ if (!scope) return; var el = scope.querySelector(sel); if (el) el.textContent = val; }
    set(card, '[data-tool-name]', d['name_' + storeLang]);
    set(card, '[data-tool-name-alt]', d['name_' + other]);
    set(card, '[data-tool-problem]', d['problem_' + storeLang]);
    set(card, '[data-tool-badge]', d['badge_' + storeLang]);
    set(modal, '[data-tool-name]', d.icon + ' ' + d['name_' + storeLang]);
    var ep = modal ? modal.querySelector('[data-tool-endpoint]') : null;
    if (ep) ep.innerHTML = esc(d['name_' + other]) + ' — <code>' + esc(d.endpoint) + '</code>';
    set(modal, '[data-tool-problem]', d['problem_' + storeLang]);
    set(modal, '[data-tool-price]', d['price_' + storeLang]);
    if (modal) { var steps = modal.querySelectorAll('[data-tool-step]'); for (var i = 0; i < steps.length; i++) { steps[i].textContent = d['steps_' + storeLang][i]; } }
  });
  try { localStorage.setItem('store-lang', storeLang); } catch (e) {}
  filterCards();
}
function toggleStoreLang(){ storeLang = storeLang === 'ar' ? 'en' : 'ar'; applyStoreLang(); }
var KEY = 'gate-api-key';
var MCP_URL = 'https://ai-code-security-gate.onrender.com/mcp';
function storeKey(){ var el = document.getElementById('storeKey'); return el ? (el.value || '').trim() : ''; }
function saveStoreKey(){ try { localStorage.setItem(KEY, storeKey()); } catch (e) {} refreshConfigs(); }
function loadStoreKey(){ try { var k = localStorage.getItem(KEY) || ''; var el = document.getElementById('storeKey'); if (el && k) el.value = k; } catch (e) {} refreshConfigs(); }
function mcpConfigText(){ var k = storeKey() || 'YOUR_API_KEY'; return JSON.stringify({mcpServers: {'ai-code-security-gate': {url: MCP_URL, headers: {'X-API-Key': k}}}}, null, 2); }
function refreshConfigs(){ var t = mcpConfigText(); var pres = document.querySelectorAll('pre.mcp-config'); for (var i = 0; i < pres.length; i++) { pres[i].textContent = t; } }
function fallbackCopy(text){ var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (e) {} document.body.removeChild(ta); }
function copyMcpConfig(btn){ var text = mcpConfigText(); function done(){ btn.textContent = STORE_UI[storeLang].copied; setTimeout(function(){ btn.textContent = STORE_UI[storeLang].copyBtn; }, 2000); } if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function(){ fallbackCopy(text); done(); }); } else { fallbackCopy(text); done(); } }
function openModal(id){ var m = document.getElementById('modal-' + id); if (m) m.style.display = 'block'; }
function closeModal(id){ var m = document.getElementById('modal-' + id); if (m) m.style.display = 'none'; }
document.addEventListener('keydown', function(e){ if (e.key === 'Escape') { var ms = document.querySelectorAll('.modal'); for (var i = 0; i < ms.length; i++) { ms[i].style.display = 'none'; } } });
function filterCards(){ var q = (document.getElementById('storeSearch').value || '').trim().toLowerCase(); var cards = document.querySelectorAll('.card'); var shown = 0; for (var i = 0; i < cards.length; i++) { var hay = cards[i].getAttribute('data-search') || ''; var ok = !q || hay.toLowerCase().indexOf(q) !== -1; cards[i].style.display = ok ? '' : 'none'; if (ok) shown++; } var none = document.getElementById('noResults'); if (none) none.style.display = shown ? 'none' : 'block'; }
applyStoreLang();
loadStoreKey();
</script>
</body></html>"""


def _json_for_js(value) -> str:
    """JSON for inline <script>: '<' escaped so no '</script>' can occur."""
    return json.dumps(value, ensure_ascii=False).replace("<", "\\u003c")


def _store_data() -> dict:
    """Per-tool ar/en content — the single source applyStoreLang() reads."""
    data = {}
    for t in tools.CATALOG:
        c = STORE_CONTENT[t["id"]]
        data[t["id"]] = {
            "icon": c["icon"],
            "endpoint": t["endpoint"],
            "name_ar": t["name_ar"], "name_en": t["name_en"],
            "problem_ar": c["problem"], "problem_en": c["problem_en"],
            "steps_ar": c["steps"], "steps_en": c["steps_en"],
            "price_ar": c["price_line"], "price_en": c["price_line_en"],
            "badge_ar": _price_badge(t, "ar"),
            "badge_en": _price_badge(t, "en"),
        }
    return data


def render_store_page() -> str:
    """Render the store page from the live catalog (single source of truth)."""
    cards = "".join(_card(t) for t in tools.CATALOG)
    modals = "".join(_modal(t) for t in tools.CATALOG)
    return (_PAGE_TEMPLATE
            .replace("__CARDS__", cards)
            .replace("__MODALS__", modals)
            .replace("__STORE_DATA__", _json_for_js(_store_data()))
            .replace("__STORE_UI__", _json_for_js(STORE_UI)))
