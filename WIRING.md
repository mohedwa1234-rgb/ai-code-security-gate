# WIRING — توصيل لوحة التحكم (Command Center) بالخدمة

> هذه الملفات جديدة فقط ولم تُربط بعد: `gate/telemetry.py`،
> `gate/dashboard.py`، `tests/test_dashboard.py` (وهذا الملف).
> نفّذ الخطوات أدناه بالترتيب، ثم شغّل كامل الاختبارات قبل الدفع.
> لا حاجة لأي متغير بيئة جديد: جداول القياس تُنشأ تلقائياً
> (Postgres على Render عبر `DATABASE_URL`، وSQLite محلياً عبر
> `TELEMETRY_DB` وافتراضي `telemetry.db` — نفس نمط الفوترة).

## 0. تحقّق أولاً (عمل متوازٍ)

الوكيل الآخر كان يعدّل `gate/api.py` بالتوازي. قبل التوصيل تأكد أن
الأسماء التالية ما زالت كما هي في `scan_batch` و `fix_batch`:
`survivors`، `quarantine`، `to_scan`، `key_row`، `charged_total`،
`files_charged`، وكتلة `fixed.append({...})`. إن تغيّر اسم، عدّل
الخطوتين 2 و3 بما يناسبه.

## 1. ربط الـ router في `gate/api.py`

أضف للاستيراد الموجود (السطر `from . import billing, detectors, ...`):

```python
from . import billing, dashboard, detectors, fixer, mcp_shield, provenance, report, telemetry, verify
```

ثم بعد إنشاء التطبيق مباشرة (بعد سطر
`app = FastAPI(title="AI Code Security Gate", version="0.1.0", lifespan=_mcp_app.lifespan)`):

```python
app.include_router(dashboard.router)
```

هذا يفعّل:
- `GET /dashboard?key=sk-gate-...` — صفحة HTML
- `GET /dashboard/stats` — JSON (ترويسة `X-API-Key` أو `?key=`)
- `GET /dashboard/report?key=sk-gate-...` — التقرير التنفيذي Markdown

## 2. خطاف الفحص الجماعي — في `scan_batch`

بعد حلقة الفحص (بعد `for f in to_scan:`) وقبل بناء `fix_offer`
(أي قبل سطر `fix_offer = {`)، أضف:

```python
    if key_row is not None:
        telemetry.record_batch_scan(key_row["id"], len(to_scan),
                                    len(survivors), quarantine)
```

`quarantine` جاهز بالشكل المطلوب (`{path, verdict, findings}`).
بلا مفتاح (تجربة مجانية) لا يُسجَّل شيء — اللوحة خاصة بالمفاتيح.

## 3. خطاف الدورة المكتملة — في `fix_batch`

داخل حلقة الملفات، بعد نجاح الدورة — أي بعد كتلة
`fixed.append({...})` مباشرة (بعد الخصم وسجل الإثبات) — أضف:

```python
        telemetry.record_cycle_completed(key_row["id"], f.path)
```

ملاحظة: لا تضعه في فرع "already clean — no fix needed" (لا دورة
ولا خصم هناك). الدالة نفسها آمنة (لا ترفع استثناءً أبداً) فلا تكسر
الاستجابة حتى لو تعذّر الوصول لقاعدة البيانات.

## 4. رابط اللوحة في الصفحة الحية (`LANDING` في `gate/api.py`)

بعد صندوق `curlFix` مباشرة (قبل `<p data-i18n="apiNote">`)، أضف:

```html
<h2 data-i18n="dashTitle">مركز القيادة — لوحة تحكم الإدارة</h2>
<p data-i18n="dashText">تابع وضعك الأمني لحظة بلحظة: نقاط Gate Score (0–100)، وإحصاءات آخر 30 يوماً، وقائمة العزل المفتوحة، وسلسلة الأدلة. افتحها بمفتاحك: <code>GET /dashboard?key=sk-gate-...</code> — كل مفتاح يرى بياناته هو فقط.</p>
```

وأضف المفتاحين في قاموس `I18N` (في `ar` و `en`):

```python
    dashTitle: 'مركز القيادة — لوحة تحكم الإدارة',
    dashText: 'تابع وضعك الأمني لحظة بلحظة: نقاط Gate Score (0–100)، وإحصاءات آخر 30 يوماً، وقائمة العزل المفتوحة، وسلسلة الأدلة. افتحها بمفتاحك: GET /dashboard?key=sk-gate-... — كل مفتاح يرى بياناته هو فقط.',
```

```python
    dashTitle: 'Command Center — management dashboard',
    dashText: 'Track your security posture: Gate Score (0–100), last-30-days stats, the open quarantine queue, and the provenance chain. Open it with your key: GET /dashboard?key=sk-gate-... — each key sees only its own data.',
```

(لا تضف أي رابط GitHub — قاعدة الصفحة الحية.)

## 5. قسم في `README.md`

بعد قسم "### سلسلة أدلة الكود المُصلح (Provenance)" وقبل "## درع MCP"،
أضف قسماً بعنوان "## مركز القيادة — لوحة تحكم الإدارة" يشرح:

- `GET /dashboard?key=sk-gate-...` (HTML) و `GET /dashboard/stats`
  (JSON) و `GET /dashboard/report` (تقرير تنفيذي Markdown أسبوعي).
- معادلة Gate Score: `100 − 2×ملفات معزولة + 1×دورات مكتملة`
  (آخر 30 يوماً، مقيَّدة 0–100).
- أن اللوحة تعكس الأحداث المسجَّلة فقط (ليست بثاً لحظياً)، وأن كل
  مفتاح يرى بياناته هو فقط.
- أن التسجيل يتم عبر `gate/telemetry.py` (جدولا `usage_events`
  و `quarantine_items`؛ Postgres عند توفر `DATABASE_URL` وإلا SQLite).

## 6. التحقق قبل الدفع

```bash
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  -u ALL_PROXY -u all_proxy -u no_proxy -u NO_PROXY \
  .venv/bin/python -m pytest tests/ -q
```

ثم حياً على Render بعد إعادة النشر: أنشئ مفتاحاً، نفّذ
`POST /scan/batch` بمختلط (نظيف + سر مكشوف)، افتح
`/dashboard?key=...` وتأكد من النقاط والبطاقات وقائمة العزل،
ثم `GET /dashboard/report?key=...` وتأكد من Markdown.
