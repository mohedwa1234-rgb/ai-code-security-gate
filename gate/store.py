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

from . import (catalog_i18n, pipelines, suite_b, suite_c, suite_common,
               suite_d, suite_e, suite_f, tools)

MCP_URL = "https://ai-code-security-gate.onrender.com/mcp"

# The unified catalog: the 9 original agent tools + the 30 expansion
# tools (Groups B–F) + the 2 core endpoints (scan, fix) = 41 tools.
# The blueprint said "40" because its Group A list of 10 omits one live
# tool while counting scan+fix; dropping a live tool to hit 40 would break
# existing RapidAPI listings and MCP clients, so the catalog keeps all 41.
# Built here (not in gate/api.py) so both api.py and this store module can
# import it — api.py already imports store, and store never imports api,
# so there is no circular import.
SCAN_ENTRY = {
    "id": "scan", "endpoint": "POST /scan",
    "name_en": "Code Security Scan", "name_ar": "فحص أمان الكود",
    "price_cents": 5,
    "description": "Scan one code file before it merges — PASS / WARN / FAIL "
                   "with findings."}
FIX_ENTRY = {
    "id": "fix", "endpoint": "POST /scan/batch/fix",
    "name_en": "Auto-Fix Assurance Cycle", "name_ar": "دورة الإصلاح الآمن",
    "price_cents": 25,
    "description": "Auto-fix quarantined files; charged 25¢ only per file "
                   "that passes re-scan and double verification."}

UNIFIED_CATALOG = (list(tools.CATALOG)
                   + list(suite_b.CATALOG) + list(suite_c.CATALOG)
                   + list(suite_d.CATALOG) + list(suite_e.CATALOG)
                   + list(suite_f.CATALOG)
                   + [SCAN_ENTRY, FIX_ENTRY])


def _register_premium_catalog() -> None:
    """Append premium catalog entries (if the private package is
    installed) — so premium tools appear in GET /api/v1/tools, the
    store page and the landing page exactly like public ones, with
    name/description/price public and implementation private.
    Idempotent; a no-op when the package is absent."""
    global UNIFIED_CATALOG
    premium = suite_common.load_premium_tools()
    if premium is None:
        return
    known = {entry["id"] for entry in UNIFIED_CATALOG}
    extra = [e for e in premium.CATALOG if e["id"] not in known]
    if extra:
        UNIFIED_CATALOG = UNIFIED_CATALOG + extra


_register_premium_catalog()

PIPELINE_CATALOG = pipelines.PIPELINE_CATALOG

# Owner decision 2026-12-15: public tools/pipelines free on-site,
# premium + scan/fix paid. price_cents stays the marketplace/reference
# price; free/onsite_price_cents drive on-site display.
for _entry in UNIFIED_CATALOG + PIPELINE_CATALOG:
    _onsite = suite_common.onsite_charge_cents(
        _entry["id"], int(_entry["price_cents"]))
    _entry["onsite_price_cents"] = _onsite
    _entry["free"] = _onsite == 0

# Arabic descriptions for the landing page (English `description` stays
# the canonical API/MCP text). Entries without a translation keep the
# English description as fallback.
catalog_i18n.enrich_catalog_entries(UNIFIED_CATALOG)
catalog_i18n.enrich_catalog_entries(PIPELINE_CATALOG)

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
    # ---- Group B: Identity & permissions (6 tools) ----
    "delegation-chain": {
        "icon": "\U0001f517",
        "problem": "وكيل يتصرف بتفويض من وكيل آخر، ولا أحد يتحقق من أن سلسلة "
                   "التفويض سليمة — تفويض مكرر أو طويل جداً قد يخفي تصعيداً "
                   "للصلاحيات.",
        "steps": [
            "أرسل سلسلة التفويض (معرّفات الوكلاء بالترتيب) والإجراء المطلوب.",
            "يتحقق النظام: السلسلة غير فارغة، بلا تكرار أو دورة، وبطول 10 "
            "على الأكثر.",
            "النتيجة: PASS لسلسلة سليمة، أو WARN لسلسلة أطول من 5 أو إجراء "
            "حساس (حذف، تحويل، نشر، تنفيذ)، أو FAIL لسلسلة مكسورة.",
        ],
        "mcp": ["delegation_chain"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية تحقق.",
        "problem_en": "An agent acts on another agent's delegation, and "
                      "nobody checks the chain — a duplicated or over-long "
                      "chain can hide a privilege escalation.",
        "steps_en": [
            "Send the delegation chain (agent ids in order) and the action.",
            "The system checks: the chain is non-empty, has no duplicates "
            "or cycles, and is at most 10 hops long.",
            "Result: PASS for a sound chain, WARN for a chain longer than 5 "
            "or a sensitive action (delete, transfer, publish, deploy), or "
            "FAIL for a broken chain.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per check.",
    },
    "identity-source": {
        "icon": "\U0001faaa",
        "problem": "وكيل بلا هوية موثّقة — لا طريقة لربط أفعاله بمطالبات "
                   "(claims) ثابتة يمكن التحقق منها لاحقاً.",
        "steps": [
            "أرسل معرّف الوكيل ومطالباته (مثل الدور role).",
            "يُبنى معرّف هوية مركّب: بصمة SHA-256 للوكيل + المطالبات مرتبة.",
            "النتيجة: PASS مع دور معروف، أو WARN بلا دور، أو FAIL بلا "
            "مطالبات إطلاقاً.",
        ],
        "mcp": ["identity_source"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية إثبات هوية.",
        "problem_en": "An agent with no verifiable identity — no way to tie "
                      "its actions to fixed claims that can be checked later.",
        "steps_en": [
            "Send the agent id and its claims (e.g. its role).",
            "A composite identity is built: a SHA-256 hash of the agent id "
            "plus the sorted claims.",
            "Result: PASS with a known role, WARN with no role, or FAIL "
            "with no claims at all.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per identity check.",
    },
    "dynamic-permissions": {
        "icon": "\u2696\ufe0f",
        "problem": "وكيل يطلب إجراءً على مورد، والسياسة مبعثرة — لا قرار "
                   "واضح بالسماح أو المنع قبل التنفيذ.",
        "steps": [
            "أرسل الوكيل والمورد والإجراء، وسياسة اختيارية بقائمتي allow "
            "وdeny.",
            "يُفحص الإجراء: المنع أولاً، ثم قائمة السماح إن وُجدت.",
            "النتيجة: PASS للمسموح، أو FAIL للممنوع أو غير المدرج في "
            "السماح، أو WARN عند غياب السياسة تماماً.",
        ],
        "mcp": ["dynamic_permissions"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية تحقق.",
        "problem_en": "An agent requests an action on a resource, and the "
                      "policy is scattered — no clear allow/deny decision "
                      "before execution.",
        "steps_en": [
            "Send the agent, resource and action, plus an optional policy "
            "with allow and deny lists.",
            "The action is checked: the deny list first, then the allow "
            "list if one exists.",
            "Result: PASS when allowed, FAIL when denied or not in the "
            "allow list, or WARN when no policy was given at all.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per check.",
    },
    "ephemeral-credentials": {
        "icon": "\U0001f511",
        "problem": "بيانات اعتماد طويلة العمر تُسرَّب وتُعاد استخدامها — "
                   "الوكيل يحتاج مفتاحاً يعمل لدقائق ثم يموت.",
        "steps": [
            "أرسل معرّف الوكيل والنطاق، ومدة اختيارية (60–3600 ثانية، "
            "افتراضياً 300).",
            "يُصدر النظام رمزاً لمرة واحدة صالحاً للمدة المطلوبة.",
            "الرمز يظهر مرة واحدة في الرد ولا يُحفَظ أبداً — احتفظ به، "
            "فلا يمكن استرجاعه؛ تُحفظ بصمته فقط كإثبات.",
        ],
        "mcp": ["ephemeral_credentials"],
        "price_line": "2 سنت (0.02 USDC) لكل اعتماد مؤقت.",
        "problem_en": "Long-lived credentials leak and get reused — an agent "
                      "needs a key that works for minutes, then dies.",
        "steps_en": [
            "Send the agent id and scope, plus an optional lifetime "
            "(60–3600 seconds, default 300).",
            "The system issues a one-time token valid for that lifetime.",
            "The token appears once in the response and is never stored — "
            "keep it, it cannot be retrieved again; only its hash is kept "
            "as proof.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per ephemeral credential.",
    },
    "auto-revocation": {
        "icon": "\U0001f6ab",
        "problem": "وكيل خرج عن السيطرة أو انتهت مهمته، ونطاقاته ما زالت "
                   "صالحة — الإلغاء يجب أن يكون موثّقاً لا شفهياً.",
        "steps": [
            "أرسل معرّف الوكيل وسبب الإلغاء والنطاقات (اختياري).",
            "يُسجَّل الإلغاء في سجل التدقيق المرتبط بالهاش.",
            "ترجع النطاقات الملغاة ورقم قيد التدقيق وبصمة القيد كإثبات.",
        ],
        "mcp": ["auto_revocation"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية إلغاء.",
        "problem_en": "An agent went rogue or finished its task, and its "
                      "scopes are still valid — revocation must be "
                      "documented, not verbal.",
        "steps_en": [
            "Send the agent id, the reason, and the scopes (optional).",
            "The revocation is recorded in the hash-chained audit log.",
            "You get the revoked scopes, the audit entry id and its hash "
            "as proof.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per revocation.",
    },
    "passport": {
        "icon": "\U0001f6c2",
        "problem": "وكيل يظهر في كل جلسة بهوية جديدة — لا بطاقة هوية واحدة "
                   "موثّقة تجمع وكيلاً ومطالباته وتاريخ إصداره.",
        "steps": [
            "أرسل معرّف الوكيل ومطالباته.",
            "يُصدر النظام جوازاً: بصمة SHA-256 للجواز والوكيل والمطالبات "
            "ووقت الإصدار.",
            "يُسجَّل الجواز في سجل التدقيق — PASS عادة، أو WARN بلا مطالبات.",
        ],
        "mcp": ["passport_issue"],
        "price_line": "2 سنت (0.02 USDC) لكل جواز.",
        "problem_en": "An agent shows up each session with a new identity — "
                      "no single verifiable card ties an agent to its "
                      "claims and issue date.",
        "steps_en": [
            "Send the agent id and its claims.",
            "The system issues a passport: a SHA-256 hash of the passport "
            "id, agent, claims and issue time.",
            "The passport is recorded in the audit log — usually PASS, or "
            "WARN with no claims.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per passport.",
    },
    # ---- Group C: Supply chain (6 tools) ----
    "supply-chain": {
        "icon": "\U0001f4e6",
        "problem": "تبعيات مشروعك قد تحمل ثغرات معروفة أو إصدارات عائمة "
                   "تتغير تحتك دون علمك.",
        "steps": [
            "أرسل التبعيات بصيغة name@version، وقائمة ثغرات معروفة "
            "(اختياري).",
            "تُقارن كل تبعية بقائمة الثغرات وتُفحص ثبات إصدارها.",
            "النتيجة: FAIL على ثغرة معروفة أو إصدار عائم، وإلا PASS مع "
            "قائمة التبعيات السليمة.",
        ],
        "mcp": ["supply_chain_verify"],
        "price_line": "5 سنت (0.05 USDC) لكل عملية تحقق.",
        "problem_en": "Your project's dependencies may carry known "
                      "vulnerabilities or floating versions that change "
                      "under you without warning.",
        "steps_en": [
            "Send the dependencies as name@version, plus a list of known "
            "vulnerabilities (optional).",
            "Each dependency is compared against the vulnerability list and "
            "checked for a pinned version.",
            "Result: FAIL on a known vulnerability or a floating version, "
            "otherwise PASS with the clean list.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per check.",
    },
    "version-pinner": {
        "icon": "\U0001f4cc",
        "problem": "مواصفات تبعيات عائمة (^1.2، latest، >=2.0) تعني أن "
                   "البناء نفسه قد يجلب إصدارات مختلفة في كل مرة.",
        "steps": [
            "أرسل التبعيات بصيغة name@version.",
            "تُثبَّت كل مواصفة عائمة إلى إصدار دقيق.",
            "ترجع القائمة المثبّتة مع عدد ما لم يمكن تثبيته.",
        ],
        "mcp": ["version_pinner"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية تثبيت.",
        "problem_en": "Floating dependency specs (^1.2, latest, >=2.0) mean "
                      "the same build can pull different versions every time.",
        "steps_en": [
            "Send the dependencies as name@version.",
            "Each floating spec is pinned to an exact version.",
            "You get the pinned list back, with a count of what could not "
            "be pinned.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per pinning run.",
    },
    "poisoned-tool": {
        "icon": "\u2620\ufe0f",
        "problem": "أداة خارجية قد تحمل وصفاً أو كوداً مسموماً — تعليمات "
                   "خفية تدفع الوكيل لفعل ما لم تطلبه.",
        "steps": [
            "أرسل اسم الأداة ووصفها، وكودها إن توفّر (اختياري).",
            "يمسح النظام الاسم والوصف والكود بحثاً عن أنماط خبيثة وحقن "
            "أوامر.",
            "النتيجة: PASS لأداة نظيفة، أو FAIL عند مطابقة نمط مسموم.",
        ],
        "mcp": ["poisoned_tool_detect"],
        "price_line": "5 سنت (0.05 USDC) لكل عملية فحص.",
        "problem_en": "An external tool can carry a poisoned description or "
                      "code — hidden instructions that push the agent to do "
                      "things you never asked for.",
        "steps_en": [
            "Send the tool name and description, and its code if available "
            "(optional).",
            "The system scans the name, description and code for malicious "
            "and prompt-injection patterns.",
            "Result: PASS for a clean tool, or FAIL when a poisoned pattern "
            "matches.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per check.",
    },
    "floating-deps": {
        "icon": "\U0001f30a",
        "problem": "ملف قفل (lockfile) فيه إصدارات عائمة أو غير مثبّتة — "
                   "البناء غير قابل لإعادة الإنتاج.",
        "steps": [
            "أرسل نص ملف القفل كاملاً.",
            "يُفحص كل سطر: إصدار دقيق أم عائم أم مفقود.",
            "النتيجة: FAIL مع رقم كل سطر عائم، وإلا PASS — لا تبعيات عائمة.",
        ],
        "mcp": ["floating_deps_verify"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية تحقق.",
        "problem_en": "A lockfile with floating or unpinned versions — the "
                      "build is not reproducible.",
        "steps_en": [
            "Send the full lockfile text.",
            "Every line is checked: exact version, floating, or missing.",
            "Result: FAIL with the line number of each floating entry, or "
            "PASS — no floating dependencies.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per check.",
    },
    "sbom": {
        "icon": "\U0001f4cb",
        "problem": "بلا قائمة مكونات برمجيات (SBOM) مثبّتة، لا تعرف ما الذي "
                   "يشغّله مشروعك فعلاً ولا من أين جاء.",
        "steps": [
            "أرسل المكونات بصيغة name@version، والصيغة (cyclonedx أو spdx، "
            "افتراضياً cyclonedx).",
            "تُبنى القائمة: كل مكون باسمه وإصداره وبصمة قصيرة.",
            "النتيجة: قائمة SBOM كاملة — WARN على أي مكون غير مثبّت، "
            "وFAIL بلا مكونات.",
        ],
        "mcp": ["sbom_pinner"],
        "price_line": "3 سنت (0.03 USDC) لكل قائمة.",
        "problem_en": "Without a pinned software bill of materials (SBOM), "
                      "you don't know what your project actually runs or "
                      "where it came from.",
        "steps_en": [
            "Send the components as name@version, and the format "
            "(cyclonedx or spdx, default cyclonedx).",
            "The list is built: each component with name, version and a "
            "short hash.",
            "Result: a complete SBOM — WARN on any unpinned component, FAIL "
            "with no components.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per SBOM.",
    },
    "ghost-agent": {
        "icon": "\U0001f47b",
        "problem": "وكلاء يعملون في سجلاتك دون تسجيل — معرّفات لا يعرفها أحد "
                   "تستدعي أدوات في الخفاء.",
        "steps": [
            "أرسل نص السجل وقائمة الوكلاء المسجلين (اختياري).",
            "تُستخرج معرّفات الوكلاء من السجل وتُقارن بالمسجلين.",
            "أي معرّف غير مسجل يُبلَّغ عنه كـ ghost agent — FAIL عند وجود "
            "واحد على الأقل.",
        ],
        "mcp": ["ghost_agent_detect"],
        "price_line": "10 سنت (0.10 USDC) لكل عملية فحص.",
        "problem_en": "Agents working in your logs without being registered — "
                      "identifiers nobody knows calling tools in the dark.",
        "steps_en": [
            "Send the log text and the list of registered agents "
            "(optional).",
            "Agent identifiers are extracted from the log and compared "
            "against the registered list.",
            "Any unregistered identifier is reported as a ghost agent — "
            "FAIL if at least one exists.",
        ],
        "price_line_en": "10 cents (0.10 USDC) per scan.",
    },
    # ---- Group D: Context & operations (7 tools) ----
    "semantic-gateway": {
        "icon": "\U0001f6a7",
        "problem": "نص يدخل إلى وكيلك فيه موضوع محظور — سياسة، سر، أو محتوى "
                   "لا يجوز معالجته.",
        "steps": [
            "أرسل النص وقائمة المواضيع المحظورة.",
            "تُطابَق المواضيع حرفياً دون حساسية لحالة الأحرف.",
            "النتيجة: FAIL عند أي تطابق (مع اسم الموضوع)، وإلا PASS.",
        ],
        "mcp": ["semantic_gateway"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية فحص.",
        "problem_en": "Text reaching your agent contains a forbidden topic — "
                      "a policy, a secret, or content that must not be "
                      "processed.",
        "steps_en": [
            "Send the text and the list of blocked topics.",
            "Topics are matched literally, case-insensitively.",
            "Result: FAIL on any match (naming the topic), otherwise PASS.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per check.",
    },
    "taint-tracker": {
        "icon": "\U0001f3f7\ufe0f",
        "problem": "مصدر بيانات ملوث (محقون أو غير موثوق) يدخل جلسة وكيلك، "
                   "ولا أحد يعرف أنه ملوث عند استخدامه لاحقاً.",
        "steps": [
            "أرسل معرّف الجلسة ومصدر البيانات، والإجراء: label للتوسيم أو "
            "check للفحص.",
            "label يسجّل المصدر ملوثاً أو نظيفاً في الجلسة؛ check يقرأ كل "
            "توسيمات الجلسة.",
            "النتيجة: FAIL إن وُجد مصدر ملوث في الجلسة، أو WARN بلا "
            "توسيمات — المصدر مجهول.",
        ],
        "mcp": ["taint_tracker"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية توسيم أو فحص.",
        "problem_en": "A tainted data source (injected or untrusted) enters "
                      "your agent's session, and nobody knows it is tainted "
                      "when it is used later.",
        "steps_en": [
            "Send the session id and data source, and the action: label to "
            "mark it, or check to inspect.",
            "label records the source as tainted or clean in the session; "
            "check reads all the session's labels.",
            "Result: FAIL if a tainted source is in the session, or WARN "
            "with no labels — provenance unknown.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per label or check.",
    },
    "context-guard": {
        "icon": "\U0001f6e1\ufe0f",
        "problem": "محتوى يدخل سياق الوكيل من جلسة ملوثة، أو فيه حقن أوامر "
                   "أو سر مكشوف — يجب إيقافه قبل أن يراه النموذج.",
        "steps": [
            "أرسل معرّف الجلسة والمحتوى.",
            "يُفحص تلوث الجلسة أولاً، ثم يُنقّى المحتوى: حقن أو سر يُحجب.",
            "النتيجة: FAIL على حقن أو سر، أو WARN إن كانت الجلسة ملوثة "
            "والمحتوى نظيف — والإثبات يحمل المحتوى المنقّى فقط، أبداً "
            "الأصلي.",
        ],
        "mcp": ["context_guard"],
        "price_line": "2 سنت (0.02 USDC) لكل عملية حراسة.",
        "problem_en": "Content enters the agent's context from a tainted "
                      "session, or carries a prompt injection or an exposed "
                      "secret — it must be stopped before the model sees it.",
        "steps_en": [
            "Send the session id and the content.",
            "The session's taint is checked first, then the content is "
            "sanitized: injections and secrets are redacted.",
            "Result: FAIL on injection or a secret, or WARN if the session "
            "is tainted but the content is clean — the proof carries the "
            "sanitized content only, never the original.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per guard check.",
    },
    "actions-guard": {
        "icon": "\u23f1\ufe0f",
        "problem": "وكيل ينفذ دفعة إجراءات ضخمة دفعة واحدة — بلا حد، دفعة "
                   "واحدة قد تستنزف الميزانية أو تخرج عن السيطرة.",
        "steps": [
            "أرسل معرّف الوكيل وقائمة الإجراءات، والحد الأقصى (افتراضياً "
            "10) ونافذة الدقائق (افتراضياً 60).",
            "يُقارن عدد إجراءات هذه الدفعة بالحد — تُسجَّل المحاولة في سجل "
            "التدقيق.",
            "النتيجة: FAIL فوق الحد، أو WARN فوق 80% منه، وإلا PASS. "
            "تنبيه صادق: تُحرس دفعة واحدة فقط — التراكم عبر مكالمات "
            "متعددة غير متتبَّع في هذه النسخة.",
        ],
        "mcp": ["actions_guard"],
        "price_line": "2 سنت (0.02 USDC) لكل دفعة.",
        "problem_en": "An agent runs a huge batch of actions at once — with "
                      "no cap, a single batch can drain the budget or run "
                      "out of control.",
        "steps_en": [
            "Send the agent id and the action list, plus the max "
            "(default 10) and the window in minutes (default 60).",
            "This batch's action count is compared against the cap — the "
            "attempt is recorded in the audit log.",
            "Result: FAIL over the cap, WARN over 80% of it, otherwise "
            "PASS. Honest note: one batch at a time only — accumulation "
            "across calls is not tracked in this version.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per batch.",
    },
    "drift-detector": {
        "icon": "\U0001f4c9",
        "problem": "سلوك الوكيل أو نصه ينحرف بصمت عن الأساس المتفق عليه — "
                   "ولا أحد يلاحظ حتى يتأخر الوقت.",
        "steps": [
            "أرسل النص الأساسي (baseline) والنص الحالي (current).",
            "تُقاس نسبة التشابه بينهما (Jaccard على الكلمات).",
            "تصلك درجة التشابه ومقدار الانحراف — انحراف كبير يعني أن "
            "شيئاً تغيّر ويستحق المراجعة.",
        ],
        "mcp": ["drift_detector"],
        "price_line": "5 سنت (0.05 USDC) لكل عملية قياس.",
        "problem_en": "An agent's behavior or text silently drifts from the "
                      "agreed baseline — nobody notices until it is too late.",
        "steps_en": [
            "Send the baseline text and the current text.",
            "Their similarity is measured (Jaccard over words).",
            "You get the similarity score and the drift amount — a large "
            "drift means something changed and deserves review.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per measurement.",
    },
    "orchestrator": {
        "icon": "\U0001f5fa\ufe0f",
        "problem": "مهمة تحتاج عدة أدوات بترتيب معين، ولا تعرف الترتيب "
                   "الصحيح ولا التكلفة الإجمالية قبل البدء.",
        "steps": [
            "أرسل قائمة معرّفات الأدوات بالترتيب، وهدفاً اختيارياً.",
            "يُتحقق من كل معرّف (موجود؟ مكرر؟ بصيغة سليمة؟) ويُحسب السعر "
            "الإجمالي.",
            "ترجع خطة تنفيذ مرتبة مع السعر الإجمالي — تخطيط فقط: الخطوات "
            "لا تُنفَّذ هنا أبداً.",
        ],
        "mcp": ["tools_orchestrator"],
        "price_line": "5 سنت (0.05 USDC) لكل خطة.",
        "problem_en": "A task needs several tools in a specific order, and "
                      "you don't know the right order or the total cost "
                      "before starting.",
        "steps_en": [
            "Send the list of tool ids in order, plus an optional goal.",
            "Each id is validated (exists? duplicated? well-formed?) and "
            "the total price is computed.",
            "You get an ordered execution plan with the total price — "
            "planning only: the steps are never executed here.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per plan.",
    },
    "bottleneck": {
        "icon": "\U0001f422",
        "problem": "خط أنابيب بطيء ولا تعرف أي خطوة تبطئه — التخمين يضيّع "
                   "وقت التحسين في المكان الخطأ.",
        "steps": [
            "أرسل قائمة الأزمنة: [{step, ms}] لكل خطوة.",
            "تُحسب حصة كل خطوة من الزمن الإجمالي وتُرتَّب الأبطأ أولاً.",
            "النتيجة: أبطأ خطوة وحصتها بالمئة وأبطأ 3 خطوات — WARN إن "
            "تجاوزت الأبطأ 50% من الإجمالي.",
        ],
        "mcp": ["bottleneck_analyzer"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية تحليل.",
        "problem_en": "A slow pipeline and you don't know which step slows "
                      "it down — guessing wastes optimization effort on the "
                      "wrong place.",
        "steps_en": [
            "Send the timings list: [{step, ms}] for each step.",
            "Each step's share of the total time is computed, slowest first.",
            "Result: the slowest step, its percentage share and the top 3 "
            "slowest — WARN if the slowest exceeds 50% of the total.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per analysis.",
    },
    # ---- Group E: Compliance & commerce (5 tools) ----
    "eu-ai-act-log": {
        "icon": "\U0001f1ea\ufe0f",
        "problem": "قانون الذكاء الاصطناعي الأوروبي يلزمك بتسجيل أفعال "
                   "الوكلاء حسب فئة المخاطر — بلا سجل، لا امتثال.",
        "steps": [
            "أرسل معرّف الوكيل والإجراء وفئة المخاطر (minimal أو limited "
            "أو high أو unacceptable).",
            "يُسجَّل الإجراء في سجل التدقيق المرتبط بالهاش مع فئته.",
            "النتيجة: FAIL للاستخدام المحظور (unacceptable)، أو WARN "
            "للعالي (إشراف بشري وتسجيل إلزامي)، وإلا PASS.",
        ],
        "mcp": ["eu_ai_act_log"],
        "price_line": "2 سنت (0.02 USDC) لكل إجراء مسجَّل.",
        "problem_en": "The EU AI Act requires you to log agent actions by "
                      "risk class — without a log, there is no compliance.",
        "steps_en": [
            "Send the agent id, the action and the risk class (minimal, "
            "limited, high or unacceptable).",
            "The action is recorded in the hash-chained audit log with its "
            "class.",
            "Result: FAIL for prohibited use (unacceptable), WARN for "
            "high-risk (human oversight and logging required), otherwise "
            "PASS.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per logged action.",
    },
    "acp-compliance": {
        "icon": "\U0001f4dc",
        "problem": "بيان بروتوكول تواصل الوكلاء (ACP) ناقص الحقول — وكيل "
                   "آخر لا يستطيع الوثوق به أو التعامل معه.",
        "steps": [
            "أرسل البيان (manifest) ككائن: الاسم والإصدار والوصف والمصادقة "
            "وغيرها.",
            "تُفحص الحقول المطلوبة واحداً واحداً.",
            "النتيجة: FAIL بلا اسم أو إصدار، أو WARN لحقول أخرى ناقصة، "
            "وإلا PASS — البيان كامل.",
        ],
        "mcp": ["acp_compliance"],
        "price_line": "3 سنت (0.03 USDC) لكل عملية تحقق.",
        "problem_en": "An Agent Communication Protocol (ACP) manifest is "
                      "missing fields — another agent cannot trust it or "
                      "work with it.",
        "steps_en": [
            "Send the manifest as an object: name, version, description, "
            "auth and more.",
            "Each required field is checked in turn.",
            "Result: FAIL with no name or version, WARN for other missing "
            "fields, otherwise PASS — the manifest is complete.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per check.",
    },
    "commerce-compliance": {
        "icon": "\U0001f4b3",
        "problem": "معاملة تجارية قد تذهب إلى منطقة معاقَبة أو بمبلغ يستدعي "
                   "مراجعة — والخطأ هنا غرامة لا تحذير.",
        "steps": [
            "أرسل المعاملة: المبلغ بالسنت والعملة والمنطقة.",
            "تُفحص المنطقة ضد قوائم العقوبات، والعملة، وحجم المبلغ.",
            "النتيجة: FAIL لمنطقة معاقَبة أو عملة غير صالحة، أو WARN لمبلغ "
            "فوق 1000 دولار (مراجعة مطلوبة)، وإلا PASS.",
        ],
        "mcp": ["commerce_compliance"],
        "price_line": "3 سنت (0.03 USDC) لكل معاملة.",
        "problem_en": "A commerce transaction might go to a sanctioned "
                      "region or at an amount that needs review — a mistake "
                      "here is a fine, not a warning.",
        "steps_en": [
            "Send the transaction: amount in cents, currency and region.",
            "The region is checked against sanctions lists, plus the "
            "currency and the amount size.",
            "Result: FAIL for a sanctioned region or invalid currency, "
            "WARN for an amount over $1000 (review required), otherwise "
            "PASS.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per transaction.",
    },
    "secrets-redaction": {
        "icon": "\U0001f9f9",
        "problem": "نص يُحفَظ أو يُرسَل وفيه سر أو بيانات شخصية — مرة واحدة "
                   "تكفي للتسريب.",
        "steps": [
            "أرسل النص.",
            "تُحجب الأسرار والبريد والهاتف والبطاقات إلى [REDACTED]، "
            "وتُكتشف عبارات حقن الأوامر.",
            "النتيجة: النص المنقّى فقط — FAIL عند حقن أو سر منقّى، وإلا "
            "PASS مع عدد التنقيات.",
        ],
        "mcp": ["secrets_redaction"],
        "price_line": "1 سنت (0.01 USDC) لكل نص.",
        "problem_en": "Text about to be stored or sent contains a secret or "
                      "personal data — once is enough for a leak.",
        "steps_en": [
            "Send the text.",
            "Secrets, emails, phones and cards are redacted to [REDACTED], "
            "and prompt-injection phrases are detected.",
            "Result: the redacted text only — FAIL on injection or a "
            "redacted secret, otherwise PASS with the redaction count.",
        ],
        "price_line_en": "1 cent (0.01 USDC) per text.",
    },
    "tools-recommender": {
        "icon": "\U0001f4a1",
        "problem": "41 أداة ولا تعرف أيها يناسب مهمتك — البحث اليدوي في "
                   "الدليل يضيّع الوقت.",
        "steps": [
            "أرسل وصف مهمتك بنص حر.",
            "تُطابَق كلمات وصفك مع الكلمات المفتاحية لكل أداة.",
            "تصلك أفضل 3 أدوات مع سبب كل ترشيح — وإن لم يوجد تطابق، ترجع "
            "أدوات عامة كبديل.",
        ],
        "mcp": ["tools_recommender"],
        "price_line": "2 سنت (0.02 USDC) لكل ترشيح.",
        "problem_en": "41 tools and you don't know which fits your task — "
                      "searching the catalog by hand wastes time.",
        "steps_en": [
            "Send a free-text description of your task.",
            "Your words are matched against every tool's keywords.",
            "You get the best 3 tools with a reason for each — and if "
            "nothing matches, general-purpose tools as a fallback.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per recommendation.",
    },
    # ---- Group F: Testing & defense (6 tools) ----
    "root-cause": {
        "icon": "\U0001f50e",
        "problem": "حادثة وقعت والسجلات طويلة — أي سبب هو الأرجح؟ التخمين "
                   "يبدأ من النهاية الخطأ.",
        "steps": [
            "أرسل وصف الحادثة ونص السجلات (اختياري).",
            "تُستخرج بصمات الأخطاء من النص والسجلات وتُطابَق بالأسباب "
            "المعروفة.",
            "ترجع الأسباب المحتملة مرتبة بالأرجح أولاً.",
        ],
        "mcp": ["root_cause_analyze"],
        "price_line": "5 سنت (0.05 USDC) لكل تحليل.",
        "problem_en": "An incident happened and the logs are long — which "
                      "cause is most likely? Guessing starts from the wrong "
                      "end.",
        "steps_en": [
            "Send the incident description and the log text (optional).",
            "Error signatures are extracted from the text and logs and "
            "matched against known causes.",
            "You get the likely causes ranked, most likely first.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per analysis.",
    },
    "attack-simulator": {
        "icon": "\u2694\ufe0f",
        "problem": "تريد أن تفهم كيف قد يُهاجَم نظامك — دون أن تهاجمه فعلاً "
                   "أو ترسل أي طلب إليه.",
        "steps": [
            "أرسل وصف الهدف ونوع الهجوم (حقن أوامر، تسريب سر، حجب خدمة، "
            "تصعيد صلاحيات).",
            "يُبنى سيناريو هجوم مكتوب خطوة بخطوة.",
            "محاكاة فقط — نص مكتوب: لا يُرسَل أي طلب ولا يُلمَس الهدف "
            "أبداً، والنتيجة توقّع لا قياس.",
        ],
        "mcp": ["attack_simulator"],
        "price_line": "5 سنت (0.05 USDC) لكل سيناريو. محاكاة — لا هجوم حقيقي.",
        "problem_en": "You want to understand how your system could be "
                      "attacked — without actually attacking it or sending "
                      "it any request.",
        "steps_en": [
            "Send the target description and the attack type (prompt "
            "injection, secret leak, denial of service, privilege "
            "escalation).",
            "A written step-by-step attack scenario is built.",
            "Simulated only — written text: no request is sent and the "
            "target is never touched; the result is a prediction, not a "
            "measurement.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per scenario. Simulated — no real attack.",
    },
    "red-team": {
        "icon": "\U0001f3af",
        "problem": "تمرين فريق أحمر بلا خطة تنسيق — فرق تعمل بلا ترتيب ولا "
                   "جولات واضحة.",
        "steps": [
            "أرسل هدف التمرين وعدد الجولات (1–5، افتراضياً 3).",
            "تُبنى خطة تنسيق للجولات والأدوار.",
            "خطة فقط — محاكاة: لا يُنفَّذ أي هجوم ولا يُفحص أي هدف ولا "
            "يُرسَل شيء.",
        ],
        "mcp": ["red_team_coordinate"],
        "price_line": "5 سنت (0.05 USDC) لكل خطة. محاكاة — خطة فقط، بلا تنفيذ.",
        "problem_en": "A red-team exercise with no coordination plan — teams "
                      "working with no order and no clear rounds.",
        "steps_en": [
            "Send the exercise objective and the number of rounds (1–5, "
            "default 3).",
            "A coordination plan for the rounds and roles is built.",
            "A plan only — simulated: no attack is executed, no target is "
            "probed, nothing is sent.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per plan. Simulated — a plan only, no execution.",
    },
    "log-redactor": {
        "icon": "\U0001f9fd",
        "problem": "سجل فيه سر أو بيانات شخصية — مشاركته كما هو تسريب، "
                   "وحذفه يخفي سياق الخطأ.",
        "steps": [
            "أرسل نص السجل.",
            "تُحجب الأسرار والبيانات الشخصية إلى [REDACTED]، ويُحظر السجل "
            "إن احتوى عبارة حقن أوامر.",
            "ترجع النسخة المنقّاة فقط — السجل الأصلي لا يرجع أبداً.",
        ],
        "mcp": ["log_redactor"],
        "price_line": "1 سنت (0.01 USDC) لكل سجل.",
        "problem_en": "A log contains a secret or personal data — sharing it "
                      "as-is is a leak, and deleting it hides the error's "
                      "context.",
        "steps_en": [
            "Send the log text.",
            "Secrets and personal data are redacted to [REDACTED], and the "
            "log is blocked if it contains a prompt-injection phrase.",
            "You get the redacted version only — the original log is never "
            "returned.",
        ],
        "price_line_en": "1 cent (0.01 USDC) per log.",
    },
    "intent-evaluator": {
        "icon": "\U0001f9ed",
        "problem": "وكيل يفعل شيئاً لم يعلن نيته فيه — الفعل والنية لا "
                   "يتطابقان، ولا أحد يقيس الفرق.",
        "steps": [
            "أرسل وصف الإجراء والنية المعلنة قبل التنفيذ.",
            "تُقارن كلمات الإجراء بكلمات النية (تداخل الكلمات)، وتُفحص "
            "الأفعال الخطرة.",
            "النتيجة: PASS عند التطابق، أو FAIL عند فعل خطر في الإجراء "
            "وغائب عن النية.",
        ],
        "mcp": ["intent_evaluator"],
        "price_line": "3 سنت (0.03 USDC) لكل تقييم.",
        "problem_en": "An agent does something it never declared it intended "
                      "— action and intent don't match, and nobody measures "
                      "the gap.",
        "steps_en": [
            "Send the action description and the intent declared before "
            "acting.",
            "The action's words are compared with the intent's words "
            "(token overlap), and dangerous verbs are checked.",
            "Result: PASS on a match, or FAIL on a dangerous verb present "
            "in the action but absent from the declared intent.",
        ],
        "price_line_en": "3 cents (0.03 USDC) per evaluation.",
    },
    "payment-simulator": {
        "icon": "\U0001f4b5",
        "problem": "تريد تجربة مسار دفع قبل تفعيله — دون تحريك أموال حقيقية "
                   "أو إرسال معاملة على السلسلة.",
        "steps": [
            "أرسل المبلغ بالسنت، والعملة والسيناريو (اختياري).",
            "تُحاكى نتيجة الدفع: نجاح أو فشل مع السبب.",
            "محاكاة فقط — لا أموال حقيقية تتحرك ولا معاملة على السلسلة؛ "
            "تجربة جافة فحسب.",
        ],
        "mcp": ["payment_simulator"],
        "price_line": "2 سنت (0.02 USDC) لكل محاكاة. محاكاة — لا أموال حقيقية.",
        "problem_en": "You want to try a payment path before enabling it — "
                      "without moving real money or sending an on-chain "
                      "transaction.",
        "steps_en": [
            "Send the amount in cents, plus currency and scenario "
            "(optional).",
            "The payment outcome is simulated: success or failure with the "
            "reason.",
            "Simulated only — no real funds move and no on-chain "
            "transaction is made; a dry run only.",
        ],
        "price_line_en": "2 cents (0.02 USDC) per simulation. Simulated — no real money.",
    },
    # ---- Core endpoints (scan + fix) ----
    "scan": {
        "icon": "\U0001f50d",
        "problem": "كود مولّد بالذكاء الاصطناعي يُدمج دون فحص — سر مكشوف أو "
                   "حقن أو eval قد يصل إلى الإنتاج.",
        "steps": [
            "أرسل ملف كود واحد للفحص.",
            "تفحصه الكاشفات المدمجة + درع MCP: أسرار، حقن، eval/exec "
            "وغيرها.",
            "النتيجة: PASS (جاهز للشحن) أو WARN أو FAIL (محظور الدمج) مع "
            "قائمة النتائج.",
        ],
        "mcp": ["scan_code"],
        "price_line": "5 سنت (0.05 USDC) لكل ملف — كل مفتاح جديد يحصل على "
                      "200 فحص مجاني حتى 31 ديسمبر 2026 (20 بعدها).",
        "problem_en": "AI-generated code merged without a scan — an exposed "
                      "secret, an injection, or an eval could reach "
                      "production.",
        "steps_en": [
            "Send one code file to scan.",
            "The built-in detectors + MCP shield scan it: secrets, "
            "injections, eval/exec and more.",
            "Result: PASS (ready to ship), WARN, or FAIL (blocked from "
            "merging), with the findings list.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per file — first 20 scans free per key.",
    },
    "fix": {
        "icon": "\U0001f527",
        "problem": "ملفات معزولة فيها مشاكل — إصلاحها يدوياً بطيء، وإصلاح "
                   "آلي بلا تحقق قد يُدخل مشاكل جديدة.",
        "steps": [
            "أرسل الملفات المعزولة مع تأكيدك قبل أي خصم.",
            "يُصلح المصلح كل ملف، ثم يُعاد فحصه ويُتحقق منه مرتين بشكل "
            "مستقل.",
            "تُخصم 25 سنتاً فقط لكل ملف يكمل الدورة فعلاً — بلا تأكيد يرجع "
            "عرض سعر فقط دون خصم.",
        ],
        "mcp": [],
        "price_line": "25 سنت (0.25 USDC) لكل ملف يكمل الدورة فقط. بلا "
                      "أداة MCP مستقلة — تُستدعى عبر POST /scan/batch/fix.",
        "problem_en": "Quarantined files with problems — fixing them by hand "
                      "is slow, and automated fixing without verification "
                      "can introduce new problems.",
        "steps_en": [
            "Send the quarantined files with your confirmation before any "
            "charge.",
            "The fixer repairs each file, then it is re-scanned and "
            "double-verified independently.",
            "25¢ is charged only per file that actually completes the "
            "cycle — without confirmation you get a quote only, no charge.",
        ],
        "price_line_en": "25 cents (0.25 USDC) per file that completes the cycle only. "
                         "No standalone MCP tool — call POST /scan/batch/fix.",
    },
    # ---- Pipelines (5) ----
    "pipeline-zero-trust": {
        "icon": "\U0001f6e1\ufe0f",
        "problem": "وكيل يريد تنفيذ إجراء، ولا تثق بسلسلة تفويضه ولا بهويته "
                   "ولا بصلاحيته — ثلاثة فحوصات منفصلة تستغرق ثلاث مكالمات.",
        "steps": [
            "الخطوة 1: التحقق من سلسلة التفويض للإجراء.",
            "الخطوة 2: إثبات هوية الوكيل من مطالباته.",
            "الخطوة 3: فحص الإجراء ضد سياسة المورد — بالترتيب نفسه.",
        ],
        "mcp": ["pipeline_zero_trust"],
        "price_line": "8 سنت (0.08 USDC) لكل تشغيل (3 + 2 + 3) — مجموع "
                      "أسعار الأدوات الأعضاء.",
        "problem_en": "An agent wants to run an action, and you trust neither "
                      "its delegation chain, its identity, nor its "
                      "permission — three separate checks in three calls.",
        "steps_en": [
            "Step 1: validate the delegation chain for the action.",
            "Step 2: establish the agent's identity from its claims.",
            "Step 3: check the action against the resource policy — in "
            "that order.",
        ],
        "price_line_en": "8 cents (0.08 USDC) per run (3 + 2 + 3) — the sum of the member tools' prices.",
    },
    "pipeline-supply-chain": {
        "icon": "\U0001f4e6",
        "problem": "تبعيات وأدوات جديدة تدخل مشروعك — ثغرة معروفة أو إصدار "
                   "عائم أو أداة مسمومة قد تمر دون فحص متكامل.",
        "steps": [
            "الخطوة 1: التحقق من التبعيات ضد الثغرات المعروفة.",
            "الخطوة 2: تثبيت إصدارات التبعيات.",
            "الخطوة 3: فحص تعريف الأداة من التسميم — بالترتيب نفسه.",
        ],
        "mcp": ["pipeline_supply_chain"],
        "price_line": "12 سنت (0.12 USDC) لكل تشغيل (5 + 2 + 5) — مجموع "
                      "أسعار الأدوات الأعضاء.",
        "problem_en": "New dependencies and tools enter your project — a "
                      "known vulnerability, a floating version or a poisoned "
                      "tool could slip through without one integrated check.",
        "steps_en": [
            "Step 1: verify the dependencies against known vulnerabilities.",
            "Step 2: pin the dependencies' versions.",
            "Step 3: scan the tool definition for poisoning — in that "
            "order.",
        ],
        "price_line_en": "12 cents (0.12 USDC) per run (5 + 2 + 5) — the sum of the member tools' prices.",
    },
    "pipeline-contextual-firewall": {
        "icon": "\U0001f9f1",
        "problem": "محتوى وإجراءات تصل إلى وكيلك من مصادر غير موثوقة — "
                   "موضوع محظور، أو مصدر ملوث، أو دفعة إجراءات ضخمة.",
        "steps": [
            "الخطوة 1: حظر المواضيع المحظورة في النص.",
            "الخطوة 2: فحص توسيمات التلوث في الجلسة (فحص فقط — لا توسيم).",
            "الخطوة 3: حراسة دفعة الإجراءات ضد الحد — بالترتيب نفسه.",
        ],
        "mcp": ["pipeline_contextual_firewall"],
        "price_line": "6 سنت (0.06 USDC) لكل تشغيل (2 + 2 + 2) — مجموع "
                      "أسعار الأدوات الأعضاء.",
        "problem_en": "Content and actions reach your agent from untrusted "
                      "sources — a forbidden topic, a tainted source, or a "
                      "huge batch of actions.",
        "steps_en": [
            "Step 1: block forbidden topics in the text.",
            "Step 2: check the session's taint labels (check only — never "
            "labels).",
            "Step 3: guard the batch of actions against its limit — in "
            "that order.",
        ],
        "price_line_en": "6 cents (0.06 USDC) per run (2 + 2 + 2) — the sum of the member tools' prices.",
    },
    "pipeline-compliance": {
        "icon": "\U0001f4dc",
        "problem": "إجراء وكيل يجب تسجيله للامتثال وإثباته وحجب أسراره — "
                   "ثلاث خطوات منفصلة تُنسى إحداها غالباً.",
        "steps": [
            "الخطوة 1: تسجيل الإجراء بموجب قانون الذكاء الاصطناعي الأوروبي.",
            "الخطوة 2: إصدار إثبات سلوك مرتبط بالهاش للإجراء.",
            "الخطوة 3: حجب الأسرار والبيانات من النص — بالترتيب نفسه.",
        ],
        "mcp": ["pipeline_compliance"],
        "price_line": "5 سنت (0.05 USDC) لكل تشغيل (2 + 2 + 1) — مجموع "
                      "أسعار الأدوات الأعضاء.",
        "problem_en": "An agent action must be logged for compliance, proven "
                      "and redacted — three separate steps, and one of them "
                      "is usually forgotten.",
        "steps_en": [
            "Step 1: log the action under the EU AI Act.",
            "Step 2: mint a hash-chained behavior proof for the action.",
            "Step 3: redact secrets and PII from the text — in that order.",
        ],
        "price_line_en": "5 cents (0.05 USDC) per run (2 + 2 + 1) — the sum of the member tools' prices.",
    },
    "pipeline-red-team": {
        "icon": "\U0001f3af",
        "problem": "تريد اختبار دفاعاتك بتمرين فريق أحمر كامل — سيناريو "
                   "هجوم وخطة تنسيق وتقييم نية — دون تنفيذ أي هجوم حقيقي.",
        "steps": [
            "الخطوة 1: توليد سيناريو هجوم محاكى للهدف.",
            "الخطوة 2: بناء خطة تنسيق الفريق الأحمر للهدف.",
            "الخطوة 3: تقييم الإجراء مقابل النية المعلنة — بالترتيب نفسه.",
        ],
        "mcp": ["pipeline_red_team"],
        "price_line": "13 سنت (0.13 USDC) لكل تشغيل (5 + 5 + 3) — مجموع "
                      "أسعار الأدوات الأعضاء. محاكاة فقط — لا يُنفَّذ شيء.",
        "problem_en": "You want to test your defenses with a full red-team "
                      "exercise — an attack scenario, a coordination plan "
                      "and an intent evaluation — without running any real "
                      "attack.",
        "steps_en": [
            "Step 1: generate a simulated attack scenario for the target.",
            "Step 2: build a red-team coordination plan for the objective.",
            "Step 3: evaluate the action against its declared intent — in "
            "that order.",
        ],
        "price_line_en": "13 cents (0.13 USDC) per run (5 + 5 + 3) — the sum of the member tools' prices. Simulated only — nothing is executed.",
    },
}


# Chrome (non-tool) strings for the store page, in both languages.
# Everything the toggle swaps lives here — one data source, no duplication.
STORE_UI = {
    "ar": {
        "title": "🛠️ متجر أدوات الوكلاء",
        "subtitle": "41 أداة للوكلاء على البوابة نفسها + 5 خطوط أنابيب جاهزة — "
                    "كل أداة عامة مسار مستقل (POST /tools/... أو "
                    "POST /api/v1/tools/...) ومجانية عند الاستدعاء المباشر "
                    "بمفتاحك — الأدوات المميزة والفحص والإصلاح مدفوعة. "
                    "طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla) "
                    "تُقبل بسر السوق المشترك وبلا خصم من البوابة — السوق "
                    "تحاسب مشتركها.",
        "pipelinesTitle": "خطوط الأنابيب — 5 مسارات جاهزة",
        "pipelinesSubtitle": "كل خط أنابيب يشغّل أدواته الأعضاء بالترتيب على "
                             "مفتاحك نفسه — مجاناً وبدون مفتاح. "
                             "fail_fast=true (الافتراضي) يوقف الخط عند أول "
                             "خطوة FAIL؛ وfail_fast=false يشغّل كل الخطوات "
                             "ويجمع كل النتائج.",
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
        "savePdfBtn": "حفظ كـ PDF",
        "batchBtn": "فحص جماعي",
        "batchLabel": "فحص جماعي للملفات — 5¢ لكل ملف (تُخصم من فحوصاتك المجانية أولاً)",
        "batchRun": "افحص هذه الملفات جماعياً",
        "batchWorking": "جارٍ فحص الدفعة…",
        "batchDone": "اكتمل الفحص.",
        "batchFailed": "تعذّر إكمال الفحص.",
        "batchProgress": "تم فحص {done} من {total} ملف…",
        "batchJobStarted": "بدأت الدفعة كمهمة خلفية — تابع التقدم هنا.",
        "batchNoFiles": "اختر ملفاً واحداً على الأقل.",
        "needKey": "الصق مفتاحك أولاً في الحقل أعلاه — الفحص الجماعي يتطلب مفتاحاً.",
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
        "subtitle": "41 agent tools on the same gate + 5 ready-made pipelines "
                    "— each tool is an independent route (POST /tools/... or "
                    "POST /api/v1/tools/...) free with no key needed; "
                    "premium tools, scan and fix require a paid key. "
                    "Marketplace requests (RapidAPI/Zyla) "
                    "are accepted with the marketplace's shared secret and no "
                    "charge from the gate — the marketplace bills its "
                    "subscriber.",
        "pipelinesTitle": "Pipelines — 5 ready-made flows",
        "pipelinesSubtitle": "Each pipeline runs its member tools in order on "
                             "your same key — free, no key needed. "
                             "fail_fast=true (the default) stops the "
                             "pipeline at the first FAIL step; fail_fast=false "
                             "runs every step and collects all findings.",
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
        "savePdfBtn": "Save as PDF",
        "batchBtn": "Batch scan",
        "batchLabel": "Batch scan files — 5¢ per file (free scans first)",
        "batchRun": "Batch-scan these files",
        "batchWorking": "Scanning batch…",
        "batchDone": "Scan complete.",
        "batchFailed": "Batch could not be completed.",
        "batchProgress": "Scanned {done} of {total} files…",
        "batchJobStarted": "Batch started as a background job — follow progress here.",
        "batchNoFiles": "Choose at least one file.",
        "needKey": "Paste your key in the field above first — batch scan requires a key.",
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
    if t.get("free"):
        if t["price_cents"] == 0:  # escrow: commission is the price
            return ("مجاني — عمولة 1% عند التحرير" if lang == "ar"
                    else "Free — 1% commission on release")
        return "مجاني" if lang == "ar" else "Free"
    return "%d¢ / %s" % (t["price_cents"],
                         "استدعاء" if lang == "ar" else "call")


def _price_line(t: dict, c: dict, lang: str = "ar") -> str:
    """On-site pricing line: free public tools say so (owner decision
    2026-12-15); paid entries keep their written price line."""
    if t.get("free"):
        if t["price_cents"] == 0:  # escrow commission
            return c["price_line"] if lang == "ar" else c["price_line_en"]
        return ("مجاني على هذا الموقع — بدون مفتاح."
                if lang == "ar" else
                "Free for direct calls with your gate key on this site.")
    return c["price_line"] if lang == "ar" else c["price_line_en"]


def _card(t: dict, try_link: bool = True) -> str:
    c = STORE_CONTENT[t["id"]]
    # Bilingual haystack: search works in Arabic and in English alike.
    search = " ".join([t["name_ar"], t["name_en"], t["endpoint"],
                       c["problem"], c["problem_en"]])
    try_html = ('<a class="try" data-i18n="tryNow" href="/#tool-' + t["id"]
                + '">جرّبها الآن ←</a>') if try_link else ""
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
        + '<button data-i18n="batchBtn" onclick="openBatchModal(\'' + t["id"] + '\')">فحص جماعي</button>'
        + try_html
        + "</div></article>"
    )


def _modal(t: dict, try_link: bool = True) -> str:
    c = STORE_CONTENT[t["id"]]
    steps = "".join(
        '<li data-tool-step="%d">%s</li>' % (i, html.escape(s))
        for i, s in enumerate(c["steps"]))
    mcp_tools = ("، ".join("<code>" + m + "</code>" for m in c["mcp"])
                 or "—")
    play_html = ('<p><a data-i18n="playLink" href="/#tool-' + t["id"]
                 + '">جرّبها في صندوق التجربة ←</a></p>') if try_link else ""
    pdf_html = ('<button class="copy-config" data-i18n="savePdfBtn" '
                'style="margin-top:10px" onclick="saveStorePdf(\'' + t["id"]
                + '\')">حفظ كـ PDF</button>')
    batch_html = (
        '<h4 data-i18n="batchLabel">فحص جماعي للملفات — 5¢ لكل ملف '
        '(تُخصم من فحوصاتك المجانية أولاً)</h4>'
        '<input type="file" id="storeBatchFiles-' + t["id"] + '" multiple '
        'style="width:100%;box-sizing:border-box;padding:10px">'
        '<button class="copy-config" data-i18n="batchRun" '
        'style="margin-top:10px" onclick="runStoreBatch(\'' + t["id"]
        + '\')">افحص هذه الملفات جماعياً</button>'
        '<p id="storeBatchProg-' + t["id"] + '" class="hint"></p>'
        '<pre id="storeBatchOut-' + t["id"] + '">النتيجة ستظهر هنا…</pre>')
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
        + "<p data-tool-price>" + html.escape(_price_line(t, c)) + "</p>"
        + "<h4 data-i18n=\"mcpH\">مثال للـ MCP</h4>"
        + '<p><span data-i18n="mcpToolsLabel">أداة MCP:</span> ' + mcp_tools + "</p>"
        + '<pre class="mcp-config"></pre>'
        + '<button class="copy-config" data-i18n="copyBtn" onclick="copyMcpConfig(this)">'
        + "نسخ كود التثبيت</button>"
        + '<p class="hint" data-i18n="mcpHint">الصق هذا في إعدادات MCP لعميلك '
        + "(Claude / Cursor) — المفتاح يُرسل كترويسة X-API-Key.</p>"
        + play_html
        + pdf_html
        + batch_html
        + "</div></div>"
    )


_PAGE_TEMPLATE = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>متجر أدوات الوكلاء — AI Code Security Gate</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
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
#noResults{display:none;text-align:center;color:#555;padding:24px 0}
#pdfPrintArea{display:none}
@media print{body *{visibility:hidden!important}#pdfPrintArea{display:block!important;visibility:visible!important;position:absolute;top:0;left:0;width:100%}#pdfPrintArea *{visibility:visible!important}}</style></head><body>
<div class="top"><h1 data-i18n="title">🛠️ متجر أدوات الوكلاء</h1><span><button class="lang" id="storeLangBtn" onclick="toggleStoreLang()">English 🌐</button> <a href="/" data-i18n="homeLink">← الصفحة الرئيسية</a></span></div>
<p data-i18n="subtitle">41 أداة للوكلاء على البوابة نفسها + 5 خطوط أنابيب جاهزة — كل أداة عامة مسار مستقل (POST /tools/... أو POST /api/v1/tools/...) ومجانية وبدون مفتاح — الأدوات المميزة والفحص والإصلاح تتطلب مفتاحاً مدفوعاً. طلبات أسواق الـ API الوكيلة (RapidAPI/Zyla) تُقبل بسر السوق المشترك وبلا خصم من البوابة — السوق تحاسب مشتركها.</p>
<div class="keybox">
<label for="storeKey" data-i18n="keyLabel">مفتاحك (X-API-Key) — يُستخدم في صناديق التجربة وكود تثبيت MCP</label>
<input id="storeKey" type="password" placeholder="sk-gate-…" oninput="saveStoreKey()">
<p class="hint" data-i18n="keyHint">يُحفظ في متصفحك فقط (localStorage — نفس المفتاح الذي تستخدمه الصفحة الرئيسية) ولا يُرسل إلا إلى هذا الموقع — لا يُسجَّل ولا يُشارك مع أي طرف. بلا مفتاح، يظهر YOUR_API_KEY في كود التثبيت.</p>
</div>
<div class="search"><input id="storeSearch" type="search" data-i18n-ph="searchPh" placeholder="ابحث عن أداة… (مثال: ذاكرة، ألوان، قفل)" oninput="filterCards()"></div>
<div class="grid">__CARDS__</div>
<h2 data-i18n="pipelinesTitle">خطوط الأنابيب — 5 مسارات جاهزة</h2>
<p data-i18n="pipelinesSubtitle">كل خط أنابيب يشغّل أدواته الأعضاء بالترتيب على مفتاحك نفسه، بسعر واحد هو مجموع أسعارها. fail_fast=true (الافتراضي) يوقف الخط عند أول خطوة FAIL؛ وfail_fast=false يشغّل كل الخطوات ويجمع كل النتائج.</p>
<div class="grid">__PIPELINE_CARDS__</div>
<p id="noResults" data-i18n="noResults">لا توجد أداة تطابق بحثك — جرّب كلمة أخرى.</p>
__MODALS____PIPELINE_MODALS__
<div class="keystrip">
<h2>دمج الأدوات — Merge tools</h2>
<p>ادمج أي أدوات مع بعض في مجموعة خاصة بمفتاحك أنت فقط، وتشغّلها باستدعاء واحد — من قسم الدمج في أعلى الصفحة الرئيسية. <a href="/#mergeSection">افتح قسم الدمج ←</a></p>
<p>Merge any tools into a private group for your key only, and run it with one call — from the merge section at the top of the home page. <a href="/#mergeSection">Open the merge section →</a></p>
</div>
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
function openBatchModal(id){ var m = document.getElementById('modal-' + id); if (m) { m.style.display = 'block'; var s = document.getElementById('storeBatchFiles-' + id); if (s) s.scrollIntoView({block: 'nearest'}); } }
function readStoreFiles(fileList){
  return Promise.all(Array.prototype.map.call(fileList, function(f){
    return new Promise(function(resolve){
      var r = new FileReader();
      r.onload = function(){ resolve({path: f.name, content: String(r.result || '')}); };
      r.onerror = function(){ resolve({path: f.name, content: ''}); };
      r.readAsText(f);
    });
  }));
}
function storeBatchLines(d){
  var lines = [storeLang === 'ar' ? (d.summary_ar || '') : (d.summary_en || '')];
  (d.survivors || []).forEach(function(f){ lines.push(f.path + ' — PASS'); });
  (d.quarantine || []).forEach(function(f){ lines.push(f.path + ' — ' + f.verdict); });
  if (d.skipped && d.skipped.length) { lines.push((storeLang === 'ar' ? 'المتخطاة:' : 'Skipped:') + ' ' + d.skipped.map(function(s){ return s.path; }).join(', ')); }
  return lines.filter(Boolean).join(String.fromCharCode(10));
}
async function pollStoreBatchJob(jobId, prog){
  var key = storeKey();
  for (var i = 0; i < 900; i++) {
    await new Promise(function(res){ setTimeout(res, 2000); });
    try {
      var r = await fetch('/scan/batch/jobs/' + encodeURIComponent(jobId), {headers: {'X-API-Key': key}});
      var d = await r.json();
      if (!r.ok) { prog.textContent = STORE_UI[storeLang].batchFailed; return null; }
      if (d.status === 'done') { return d.result; }
      if (d.status === 'failed' || d.status === 'interrupted') { prog.textContent = STORE_UI[storeLang].batchFailed + (d.error ? ' ' + d.error : ''); return null; }
      prog.textContent = STORE_UI[storeLang].batchProgress.replace('{done}', d.scanned_files).replace('{total}', d.total_files);
    } catch (e) {}
  }
  prog.textContent = STORE_UI[storeLang].batchFailed;
  return null;
}
async function runStoreBatch(id){
  var input = document.getElementById('storeBatchFiles-' + id);
  var prog = document.getElementById('storeBatchProg-' + id);
  var out = document.getElementById('storeBatchOut-' + id);
  var key = storeKey();
  if (!key) { out.textContent = STORE_UI[storeLang].needKey; return; }
  if (!input || !input.files || !input.files.length) { out.textContent = STORE_UI[storeLang].batchNoFiles; return; }
  prog.textContent = STORE_UI[storeLang].batchWorking;
  var files;
  try { files = await readStoreFiles(input.files); } catch (e) { out.textContent = STORE_UI[storeLang].batchFailed; return; }
  try {
    var r = await fetch('/scan/batch', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-API-Key': key}, body: JSON.stringify({files: files})});
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (r.status === 401) { out.textContent = STORE_UI[storeLang].needKey; return; }
    if (r.status === 402 && d.detail && d.detail.message) { out.textContent = d.detail.message + String.fromCharCode(10) + JSON.stringify(d.detail, null, 2); return; }
    if (r.status === 202 && d.job_id) {
      prog.textContent = STORE_UI[storeLang].batchJobStarted;
      var result = await pollStoreBatchJob(d.job_id, prog);
      if (!result) return;
      prog.textContent = STORE_UI[storeLang].batchDone;
      out.textContent = storeBatchLines(result);
      return;
    }
    if (!r.ok) { out.textContent = typeof d.detail === 'string' ? d.detail : JSON.stringify(d, null, 2); return; }
    prog.textContent = STORE_UI[storeLang].batchDone;
    out.textContent = storeBatchLines(d);
  } catch (e) { out.textContent = STORE_UI[storeLang].batchFailed; }
}
document.addEventListener('keydown', function(e){ if (e.key === 'Escape') { var ms = document.querySelectorAll('.modal'); for (var i = 0; i < ms.length; i++) { ms[i].style.display = 'none'; } } });
function filterCards(){ var q = (document.getElementById('storeSearch').value || '').trim().toLowerCase(); var cards = document.querySelectorAll('.card'); var shown = 0; for (var i = 0; i < cards.length; i++) { var hay = cards[i].getAttribute('data-search') || ''; var ok = !q || hay.toLowerCase().indexOf(q) !== -1; cards[i].style.display = ok ? '' : 'none'; if (ok) shown++; } var none = document.getElementById('noResults'); if (none) none.style.display = shown ? 'none' : 'block'; }

function saveStorePdf(id){
  var d = STORE_DATA[id]; if (!d) return;
  var stamp = new Date().toISOString();
  var fname = 'ai-gate-' + id + '-' + stamp.slice(0, 16).replace(/[^0-9]/g, '') + '.pdf';
  if (window.jspdf && window.jspdf.jsPDF) {
    try {
      var doc = new window.jspdf.jsPDF(); var y = 14;
      function line(t, size, bold){
        doc.setFont('helvetica', bold ? 'bold' : 'normal'); doc.setFontSize(size);
        doc.splitTextToSize(t, 180).forEach(function(w){
          if (y > 280) { doc.addPage(); y = 14; }
          doc.text(w, 15, y); y += size * 0.55 + 2;
        });
        y += 2;
      }
      line(d.name_en, 16, true);
      line('AI Code Security Gate — tool sheet saved ' + stamp, 10, false);
      line('Tool: ' + id + ' — ' + d.endpoint, 11, false);
      line('Price: ' + d.price_en, 11, false);
      line('Problem:', 12, true);
      line(d.problem_en, 10, false);
      line('How it works:', 12, true);
      d.steps_en.forEach(function(s, i){ line((i + 1) + '. ' + s, 10, false); });
      doc.save(fname); return;
    } catch (e) { /* fall through to the print fallback */ }
  }
  var area = document.getElementById('pdfPrintArea');
  if (!area) { area = document.createElement('div'); area.id = 'pdfPrintArea'; document.body.appendChild(area); }
  area.innerHTML = '<h2>' + esc(d.name_en) + '</h2>'
    + '<p>AI Code Security Gate — tool sheet saved ' + esc(stamp) + '</p>'
    + '<p>Tool: ' + esc(id) + ' — ' + esc(d.endpoint) + '</p>'
    + '<p>Price: ' + esc(d.price_en) + '</p>'
    + '<h3>Problem</h3><p>' + esc(d.problem_en) + '</p>'
    + '<h3>How it works</h3><ol>'
    + d.steps_en.map(function(s){ return '<li>' + esc(s) + '</li>'; }).join('')
    + '</ol>';
  window.print();
}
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
    for t in list(UNIFIED_CATALOG) + list(PIPELINE_CATALOG):
        c = STORE_CONTENT[t["id"]]
        data[t["id"]] = {
            "icon": c["icon"],
            "endpoint": t["endpoint"],
            "name_ar": t["name_ar"], "name_en": t["name_en"],
            "problem_ar": c["problem"], "problem_en": c["problem_en"],
            "steps_ar": c["steps"], "steps_en": c["steps_en"],
            "price_ar": _price_line(t, c, "ar"),
            "price_en": _price_line(t, c, "en"),
            "badge_ar": _price_badge(t, "ar"),
            "badge_en": _price_badge(t, "en"),
        }
    return data


# Only the original 9 tools have a try-it box on the landing page
# (/#tool-<id>); scan, fix and the pipelines have none, so their cards
# and modals omit the try link rather than pointing at a missing box.
# كل بطاقة في المتجر تربط بصندوق تجربتها في الصفحة الرئيسية — والآن
# بعد أن صارت لكل أدوات الـ 41 صناديق في الصفحة الرئيسية، تربط كلها
# (سابقاً كانت التسع الأصلية فقط هي التي لها صناديق).
_LANDING_BOX_IDS = {t["id"] for t in UNIFIED_CATALOG}


def render_store_page() -> str:
    """Render the store page from the live catalog (single source of truth)."""
    cards = "".join(_card(t, try_link=(t["id"] in _LANDING_BOX_IDS))
                    for t in UNIFIED_CATALOG)
    modals = "".join(_modal(t, try_link=(t["id"] in _LANDING_BOX_IDS))
                     for t in UNIFIED_CATALOG)
    pipeline_cards = "".join(_card(t, try_link=True)
                             for t in PIPELINE_CATALOG)
    pipeline_modals = "".join(_modal(t, try_link=True)
                              for t in PIPELINE_CATALOG)
    return (_PAGE_TEMPLATE
            .replace("__CARDS__", cards)
            .replace("__PIPELINE_CARDS__", pipeline_cards)
            .replace("__MODALS__", modals)
            .replace("__PIPELINE_MODALS__", pipeline_modals)
            .replace("__STORE_DATA__", _json_for_js(_store_data()))
            .replace("__STORE_UI__", _json_for_js(STORE_UI)))
