# 🛡️ AI Code Security Gate — بوابة أمان الكود المولّد بالذكاء الاصطناعي

طبقة تفتيش إلزامية تعترض الكود قبل أن يصل إلى المستودع أو الإنتاج، وتقرر: **هل يمر هذا الكود أم يُحظر؟**

الكود المولّد بالذكاء الاصطناعي أسرع من قدرة البشر على مراجعته. هذه البوابة تعطي حكماً آلياً سريعاً: **PASS / WARN / FAIL**.

## المشكلة التي تحلّها

- ثغرات متكررة: الكود المولّد يعيد إنتاج أنماط خطرة (حقن أوامر، أسرار مكشوفة، تجاوز مصادقة).
- إنهاك المراجعة البشرية: لا يمكن قراءة كل سطر ولّده Copilot أو Cursor.
- فقدان الثقة: الفريق لا يعرف إن كان الكود جاهزاً للشحن (SHIP) أم لا.

## نقاط الاعتراض الثلاث

| النقطة | كيف | الملف |
|---|---|---|
| 1. قبل الـ Commit | Pre-commit Hook يمنع الحفظ | `scripts/pre-commit-hook.sh` |
| 2. على مستوى الـ Pull Request | GitHub Action يفحص، يعلّق، ويمنع الدمج | `action.yml` + `.github/workflows/security-gate.yml` |
| 3. على مستوى الوكيل | API فوري لأي وكيل AI قبل اقتراح الكود | `gate/api.py` — `POST /scan` |

## المحركات (لا نبني محركاً من الصفر)

نبدأ بثلاثة فقط — تغطي 80% من المخاطر:

- **Semgrep** — SAST متعدد اللغات
- **Gitleaks** — الأسرار المكشوفة
- **Bandit** — أمان Python

وفوقها **كاشفات مدمجة** تعمل بدون أي تثبيت، حتى يشتغل الـ MVP على أي جهاز فوراً. إذا لم تكن الأدوات الخارجية مثبّتة، البوابة تشتغل بالكاشفات المدمجة وتذكر في التقرير أي محركات عملت فعلاً.

## طبقة القرار — Policy Gate

هذه هي القيمة التجارية. لا نقول "وجدنا 47 مشكلة"، نقول "هذا الـ PR لا يمكن دمجه لأن فيه مفتاح API مكشوف".

السياسة الافتراضية في `policy.yaml`:

- أي سر مكشوف → **FAIL**
- أي Critical → **FAIL**
- أي High → **WARN** (يمر مع تحذير)
- Medium وما دون → **PASS**

كل عميل يخصّص سياسته. هذه هي "الوصفة" التي تُباع.

## التشغيل السريع

```bash
pip install pyyaml
# فحص مجلد — يطبع تقرير Markdown ويخرج بكود 1 عند FAIL
python -m gate.cli scan ./examples/vulnerable

# مثال نظيف — يجب أن يمر
python -m gate.cli scan ./examples/clean

# تقرير SARIF لتبويب Security في GitHub
python -m gate.cli scan . --format sarif --output gate.sarif

# تقرير JSON
python -m gate.cli scan . --format json --output gate.json

# خادم API
pip install fastapi uvicorn
uvicorn gate.api:app --port 8000
curl -X POST localhost:8000/scan -H 'Content-Type: application/json' \
  -d '{"files": [{"path": "app.py", "content": "API_KEY = \"sk-live-1234567890abcdef\""}]}'
```

### Webhook للـ PR — `POST /webhook/github` (جديد)

نقطة اعتراض الـ PR: المتصل يجلب ملفات الـ PR ويرسلها هنا، والبوابة ترد بالحكم وبتعليق Markdown جاهز للنشر على الـ PR، وبـ `should_block` التي تمنع الدمج عند FAIL.

```bash
curl -X POST localhost:8000/webhook/github -H 'Content-Type: application/json' \
  -d '{"repository": "owner/repo", "pull_number": 12,
       "files": [{"path": "app.py", "content": "API_KEY = \"sk-live-1234567890abcdef\""}]}'
# -> {"verdict": "FAIL", "should_block": true, "comment_markdown": "## 🛡️ AI Code Security Gate\n\n**الحكم: 🚫 FAIL ...", ...}
```

الخدمة الحية على Render: `https://ai-code-security-gate.onrender.com` — نفس الـ API، مع صفحة فحص ثنائية اللغة (عربي افتراضياً، وزر English للتبديل).
```

أكواد الخروج: `0 = PASS`، `1 = FAIL`، `2 = WARN` — ليفهمها GitHub Action والـ Hook.

## خادم MCP — الجسر للوكلاء (`mcp_server.py`)

نفس محرك الفحص، بواجهة MCP بدل REST — حتى يفحص أي وكيل ذكاء اصطناعي الكود قبل ما يكتبه أو يدمجه. أداة واحدة: `scan_code(path, content)` ترجع حكم PASS / WARN / FAIL مع التفاصيل.

```bash
pip install -r requirements-mcp.txt
python mcp_server.py                      # stdio — للربط مع Claude Desktop / Cursor
python mcp_server.py --http --port 8001   # streamable HTTP — للوكلاء البعيدين
```

ربط Claude Desktop (في `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "ai-code-security-gate": {
      "command": "python",
      "args": ["/path/to/ai-code-security-gate/mcp_server.py"]
    }
  }
}
```

الفحص يتم محلياً بنفس المحرك (بدون حاجة لخادم API شغال)؛ وإذا حددت `GATE_API_URL` يحوّل الفحص إلى `POST {GATE_API_URL}/scan` ويرجع للمحلي عند تعذّر الاتصال.

## التكامل مع GitHub — سطران للعميل

انسخ `examples/github-action-client.yml` إلى مستودعك في `.github/workflows/security-gate.yml`.
عند كل PR يفحص ملفات الـ PR عبر الـ API الحي (`POST /webhook/github`)، ثم:

1. ينشر تعليقاً على الـ PR بالحكم والتفاصيل
2. يفشل الـ job عند FAIL — ومع Branch protection (الـ check مطلوب) يمنع الدمج فعلاً

ملاحظة: ملف `.github/workflows/security-gate.yml` في هذا المستودع هو فحص ذاتي
لهذا المستودع نفسه (يشغّل `python -m gate.cli` مباشرة)، فلا تنسخه إلى مستودعك —
هو يحتاج مجلد `gate/` داخل المستودع، ولن يعمل خارجه.

## Pre-commit Hook

```bash
bash scripts/install-hook.sh
```

## خطة التنفيذ

- **المرحلة 0 (أسبوعان):** MVP يدوي — 3 عملاء محتملين، "أرسل رابط الـ PR وسأرد خلال ساعة بتقرير". شغّل `python -m gate.cli scan` يدوياً.
- **المرحلة 1 (أسابيع 3-5):** أتمتة أولية — الـ Action أعلاه + تعليق تلقائي. أول عميل يدفع اشتراكاً شهرياً (حتى 99 دولاراً) مقابل حظر الدمج تلقائياً.
- **المرحلة 2 (أسابيع 6-10):** أضف Trivy (تبعيات) و Checkov (IaC) + لوحة تحكم.
- **المرحلة 3 (الشهر 3+):** MCP Server للوكلاء ✅ (الجسر جاهز في `mcp_server.py` — أداة `scan_code`) + Multi-tenancy + SOC 2.

## ملاحظة قانونية

Semgrep و Bandit و Gitleaks و Trivy و Checkov و OSV-Scanner مفتوحة المصدر بتراخيص تسمح بالاستخدام التجاري (معظمها Apache 2.0 أو MIT أو BSD). CodeQL له شروط خاصة — لم نضمّنه في الـ MVP، تحقق من ترخيصه قبل تضمينه في منتج تجاري.

## الرخصة

MIT — انظر `LICENSE`.
