"""Command Center — لوحة تحكم الإدارة (الاحتفاظ) لبوابة أمان الكود.

Gate Score (0–100) لمفتاح واحد خلال نافذة (افتراضي 30 يوماً):
    score = clamp(100 - 2 × quarantined_files + 1 × completed_cycles, 0, 100)
- كل ملف معزول يخصم نقطتين (خطر قائم).
- كل دورة أمان مكتملة (إصلاح + تحقق مزدوج + سجل إثبات) تضيف نقطة.
- مفتاح بلا بيانات يبدأ من 100.

اللوحة تعكس الأحداث المسجَّلة فقط (ليست بثاً لحظياً): تُحدَّث عند كل
فحص جماعي ودورة مكتملة تُسجَّل عبر gate/telemetry.py. المفتاح يرى
بياناته هو فقط (يُتحقق عبر billing.verify_key).
"""
from __future__ import annotations

import hmac
import html
import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Form, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

from gate import billing, referrals, telemetry

router = APIRouter()

# ---------- Gate Score ----------


def _window_bounds(days: int, end: datetime | None = None) -> tuple[str, str]:
    end_dt = end or datetime.now(timezone.utc)
    start = (end_dt - timedelta(days=int(days))).isoformat()
    return start, end_dt.isoformat()


def gate_score(api_key_id: int, days: int = 30,
               end: datetime | None = None) -> int:
    """نقاط الإدارة 0–100: 100 ناقص 2 لكل ملف معزول، زائد 1 لكل دورة
    مكتملة، ضمن النافذة، مقيَّدة بين 0 و100. `end` اختياري لحساب النقاط
    «كما كانت» في تاريخ سابق (للمقارنة في التقرير التنفيذي)."""
    start, end_s = _window_bounds(days, end)
    events = telemetry.events_between(api_key_id, start, end_s)
    quarantined = sum(e["files_quarantined"] for e in events)
    cycles = sum(e["cycles_completed"] for e in events)
    return max(0, min(100, 100 - 2 * quarantined + cycles))


def _score_band(score: int) -> tuple[str, str]:
    if score >= 90:
        return "ممتاز", "#16a34a"
    if score >= 70:
        return "جيد", "#2563eb"
    if score >= 50:
        return "يحتاج انتباهاً", "#d97706"
    return "خطر", "#dc2626"


# ---------- stats ----------


def _sums(events: list[dict]) -> dict:
    return {
        "files_scanned": sum(e["files_scanned"] for e in events),
        "clean_count": sum(e["files_clean"] for e in events),
        "quarantined_count": sum(e["files_quarantined"] for e in events),
        "cycles_completed": sum(e["cycles_completed"] for e in events),
    }


def _recent_provenance(api_key_id: int, limit: int = 10) -> list[dict]:
    """أحدث سجلات الإثبات — استيراد دفاعي: إن لم يوجد gate.provenance
    بعد (أو فشل)، ترجع قائمة فارغة ولا تكسر اللوحة أبداً."""
    try:
        from gate import provenance
        return provenance.list_records(api_key_id, limit=limit)
    except Exception:
        return []


def _provenance_chain_ok(api_key_id: int) -> bool | None:
    """صحة سلسلة الإثبات: True/False، أو None إن لم تتوفر السجلات."""
    try:
        from gate import provenance
        return bool(provenance.verify_chain(api_key_id)["valid"])
    except Exception:
        return None


def get_stats(api_key_id: int, days: int = 30) -> dict:
    """إحصاءات مفتاح واحد: إجماليات النافذة + دلتا آخر 7 أيام مقابل
    الـ 7 التي قبلها + عناصر العزل المفتوحة + سجلات الإثبات الأخيرة."""
    now = datetime.now(timezone.utc)
    days = int(days)
    span = max(days, 14)
    since = (now - timedelta(days=span)).isoformat()
    events = telemetry.events_since(api_key_id, since)
    win_start = (now - timedelta(days=days)).isoformat()
    win = [e for e in events if e["created_at"] >= win_start]
    totals = _sums(win)

    recent_start = (now - timedelta(days=7)).isoformat()
    prev_start = (now - timedelta(days=14)).isoformat()
    recent = [e for e in events if e["created_at"] >= recent_start]
    prev = [e for e in events
            if prev_start <= e["created_at"] < recent_start]
    r, p = _sums(recent), _sums(prev)
    deltas = {
        k: {"last_7d": r[k], "prev_7d": p[k], "delta": r[k] - p[k]}
        for k in ("files_scanned", "quarantined_count", "cycles_completed")
    }

    quarantined = totals["quarantined_count"]
    cycles = totals["cycles_completed"]
    fix_rate = round(cycles / quarantined, 2) if quarantined else 0
    open_items = telemetry.open_quarantine(api_key_id, limit=20)
    return {
        "api_key_id": int(api_key_id),
        "days": days,
        "files_scanned": totals["files_scanned"],
        "clean_count": totals["clean_count"],
        "quarantined_count": quarantined,
        "cycles_completed": cycles,
        "fix_success_rate": fix_rate,
        "gate_score": gate_score(api_key_id, days=days),
        "deltas": deltas,
        "open_quarantine": open_items,
        "open_quarantine_count": len(open_items),
        "provenance": _recent_provenance(api_key_id, limit=10),
        "provenance_chain_valid": _provenance_chain_ok(api_key_id),
    }


def daily_series(api_key_id: int, days: int = 14) -> list[dict]:
    """سلسلة يومية {date, scanned, quarantined, fixed} لآخر N يوماً
    (شاملة اليوم) — أيام بلا أحداث تظهر بأصفار."""
    now = datetime.now(timezone.utc)
    days = int(days)
    start = (now - timedelta(days=days)).isoformat()
    events = telemetry.events_since(api_key_id, start)
    buckets: dict[str, dict] = {}
    for i in range(days):
        d = (now - timedelta(days=days - 1 - i)).date().isoformat()
        buckets[d] = {"date": d, "scanned": 0, "quarantined": 0, "fixed": 0}
    for e in events:
        d = str(e["created_at"])[:10]
        if d in buckets:
            buckets[d]["scanned"] += e["files_scanned"]
            buckets[d]["quarantined"] += e["files_quarantined"]
            buckets[d]["fixed"] += e["cycles_completed"]
    return [buckets[d] for d in sorted(buckets)]


# ---------- HTML dashboard ----------

_CSS = """
* { box-sizing: border-box; }
body { font-family: system-ui, -apple-system, 'Segoe UI', Tahoma, sans-serif;
  background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
.wrap { max-width: 960px; margin: 0 auto; }
h1 { font-size: 26px; margin: 0 0 4px; }
.sub { color: #94a3b8; font-size: 13px; margin-bottom: 20px; }
.hero { background: #1e293b; border: 1px solid #334155; border-radius: 12px;
  padding: 20px; text-align: center; margin-bottom: 16px; }
.hero .num { font-size: 64px; font-weight: 800; line-height: 1; }
.hero .lbl { font-size: 15px; color: #94a3b8; margin-top: 6px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }
.card { flex: 1 1 150px; background: #1e293b; border: 1px solid #334155;
  border-radius: 10px; padding: 14px; }
.card .v { font-size: 26px; font-weight: 700; }
.card .k { font-size: 13px; color: #94a3b8; }
.card .d { font-size: 12px; color: #94a3b8; margin-top: 4px; }
.panel { background: #1e293b; border: 1px solid #334155; border-radius: 10px;
  padding: 16px; margin-bottom: 16px; }
.panel h2 { font-size: 17px; margin: 0 0 10px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: right; padding: 7px 8px; border-bottom: 1px solid #334155; }
th { color: #94a3b8; font-weight: 600; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 999px;
  font-size: 12px; font-weight: 700; }
.badge-fail { background: #7f1d1d; color: #fecaca; }
.badge-warn { background: #78350f; color: #fde68a; }
.mono { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; }
.muted { color: #94a3b8; font-size: 13px; }
.legend { font-size: 12px; color: #94a3b8; margin-top: 8px; }
.legend span { margin-inline-end: 14px; }
.dot { display: inline-block; width: 10px; height: 10px; border-radius: 2px;
  vertical-align: middle; margin-inline-end: 4px; }
input[type=text], input[type=password] { width: 100%; padding: 11px 12px;
  border-radius: 8px; border: 1px solid #334155; background: #0f172a;
  color: #e2e8f0; font-size: 15px; direction: ltr; text-align: left; }
label { display: block; font-size: 14px; margin-bottom: 6px; color: #cbd5e1; }
.field { margin-bottom: 14px; }
.err { background: #7f1d1d; color: #fecaca; border: 1px solid #b91c1c;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
.warn { background: #78350f; color: #fde68a; border: 1px solid #b45309;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
button.primary { background: #2563eb; color: #fff; border: 0; padding: 11px 20px;
  font-size: 15px; cursor: pointer; border-radius: 8px; }
a { color: #93c5fd; }
.keybox { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 15px;
  background: #0f172a; border: 1px solid #334155; border-radius: 8px;
  padding: 12px; word-break: break-all; direction: ltr; text-align: left; }
.ok { background: #14532d; color: #bbf7d0; border: 1px solid #16a34a;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
button.mini { background: #334155; color: #e2e8f0; border: 0; padding: 6px 12px;
  font-size: 13px; cursor: pointer; border-radius: 6px; }
textarea { width: 100%; padding: 11px 12px; border-radius: 8px;
  border: 1px solid #334155; background: #0f172a; color: #e2e8f0;
  font-size: 14px; direction: ltr; text-align: left;
  font-family: ui-monospace, Menlo, Consolas, monospace; }
"""


# ---------- Affiliates (نموذج إنشاء + إحصاءات) ----------

_AFF_STATS_JS = """
<script>
async function showAffStats(){
  const code = document.getElementById('statCode').value.trim().toLowerCase();
  const el = document.getElementById('affStats');
  if (!code) { el.innerHTML = '<p class="muted">أدخل رمز الشريك أولاً.</p>'; return; }
  el.innerHTML = '<p class="muted">جارٍ التحميل…</p>';
  const esc = s => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  try {
    const r = await fetch('/affiliate/stats?code=' + encodeURIComponent(code));
    const d = await r.json();
    if (!r.ok) { el.innerHTML = '<div class="err">' + esc(d.detail || 'رمز غير معروف') + '</div>'; return; }
    const usd = c => (c / 100).toFixed(2) + '$';
    el.innerHTML = '<table>'
      + '<tr><th>الشريك</th><td>' + esc(d.code) + ' — ' + esc(d.name) + '</td></tr>'
      + '<tr><th>رابط الإحالة</th><td class="mono">' + esc(d.referral_link) + '</td></tr>'
      + '<tr><th>عملاء مُحالون</th><td>' + d.referred_customers + '</td></tr>'
      + '<tr><th>إجمالي ما دفعوه</th><td>' + d.total_paid_cents + ' سنت (' + usd(d.total_paid_cents) + ')</td></tr>'
      + '<tr><th>عمولة مكتسبة</th><td>' + d.commission_earned_cents + ' سنت (' + usd(d.commission_earned_cents) + ')</td></tr>'
      + '<tr><th>عمولة مدفوعة</th><td>' + d.commission_paid_cents + ' سنت (' + usd(d.commission_paid_cents) + ')</td></tr>'
      + '<tr><th>عمولة مستحقة</th><td><b>' + d.commission_due_cents + ' سنت (' + usd(d.commission_due_cents) + ')</b></td></tr>'
      + '</table>';
  } catch (e) { el.innerHTML = '<div class="err">تعذّر التحميل — حاول مجدداً.</div>'; }
}
function fillStat(code){
  document.getElementById('statCode').value = code;
  showAffStats();
  document.getElementById('affStats').scrollIntoView();
}
</script>
"""


def _svg_chart(series: list[dict]) -> str:
    """رسم بياني شريطي SVG مضمّن (بلا اعتماديات): مفحوص / معزول / مُصلح."""
    w, h = 720, 210
    top, bottom = 12, 30
    max_v = max([1] + [max(s["scanned"], s["quarantined"], s["fixed"])
                       for s in series])
    group_w = w / max(1, len(series))
    bar_w, gap = 12, 3
    colors = {"scanned": "#64748b", "quarantined": "#dc2626", "fixed": "#16a34a"}
    parts = [f'<svg width="100%" viewBox="0 0 {w} {h}" '
             f'role="img" aria-label="14-day trend chart">']
    for i, s in enumerate(series):
        x0 = i * group_w + (group_w - (3 * bar_w + 2 * gap)) / 2
        for j, key in enumerate(("scanned", "quarantined", "fixed")):
            v = s[key]
            bh = (v / max_v) * (h - top - bottom) if v else 0
            x = x0 + j * (bar_w + gap)
            y = h - bottom - bh
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w}" '
                f'height="{bh:.1f}" fill="{colors[key]}" rx="2">'
                f'<title>{s["date"]}: {key} = {v}</title></rect>')
        lx = i * group_w + group_w / 2
        parts.append(
            f'<text x="{lx:.1f}" y="{h - 10}" font-size="9" fill="#94a3b8" '
            f'text-anchor="middle">{html.escape(s["date"][5:])}</text>')
    parts.append("</svg>")
    parts.append(
        '<div class="legend">'
        '<span><i class="dot" style="background:#64748b"></i>مفحوص</span>'
        '<span><i class="dot" style="background:#dc2626"></i>معزول</span>'
        '<span><i class="dot" style="background:#16a34a"></i>مُصلح</span>'
        "</div>")
    return "".join(parts)


def render_dashboard(api_key_id: int) -> str:
    """صفحة HTML كاملة مستقلة للوحة التحكم — تعمل بلا بيانات (أصفار
    و«لا توجد بيانات بعد») وبلا اعتماديات خارجية."""
    stats = get_stats(api_key_id, days=30)
    series = daily_series(api_key_id, days=14)
    score = stats["gate_score"]
    band, color = _score_band(score)
    esc = html.escape

    cards = [
        ("ملفات مفحوصة", stats["files_scanned"], "آخر 30 يوماً"),
        ("سليمة", stats["clean_count"], "PASS"),
        ("معزولة", stats["quarantined_count"], "WARN / FAIL — ظاهرة أدناه"),
        ("دورات مكتملة", stats["cycles_completed"],
         "إصلاح + تحقق + سجل إثبات"),
        ("نسبة نجاح الإصلاح", f'{int(stats["fix_success_rate"] * 100)}%',
         "دورات مكتملة ÷ ملفات معزولة"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="v">{esc(str(v))}</div>'
        f'<div class="k">{esc(k)}</div><div class="d">{esc(d)}</div></div>'
        for k, v, d in cards)

    open_items = stats["open_quarantine"]
    if open_items:
        rows = "".join(
            f'<tr><td class="mono">{esc(it["file_path"])}</td>'
            f'<td><span class="badge badge-{"fail" if it["verdict"] == "FAIL" else "warn"}">'
            f'{esc(it["verdict"])}</span></td>'
            f'<td class="mono">{esc(", ".join(it.get("rules") or [])) or "—"}</td>'
            f'<td class="muted">{esc(str(it["created_at"])[:10])}</td></tr>'
            for it in open_items)
        queue_html = ("<table><tr><th>الملف</th><th>الحكم</th><th>القواعد</th>"
                      "<th>منذ</th></tr>" + rows + "</table>")
    else:
        queue_html = '<p class="muted">لا توجد عناصر معزولة مفتوحة — كل الملفات سليمة أو أُصلحت.</p>'

    prov = stats["provenance"]
    if prov:
        prow = "".join(
            f'<tr><td class="mono">{esc(str(r.get("file_path", "")))}</td>'
            f'<td class="mono">{esc(str(r.get("record_hash", ""))[:12])}…</td>'
            f'<td class="muted">{esc(str(r.get("created_at", ""))[:10])}</td>'
            f'<td>{esc(str(r.get("status", "")))}</td></tr>'
            for r in prov)
        chain = stats["provenance_chain_valid"]
        chain_note = ("سلسلة الأدلة سليمة ✓ — كل سجل مرتبط بهاش السابق."
                      if chain is True else
                      "تحذير: سلسلة الأدلة مكسورة — راجع السجلات."
                      if chain is False else
                      "تعذّر التحقق من السلسلة.")
        prov_html = ("<table><tr><th>الملف</th><th>بصمة السجل</th>"
                     "<th>التاريخ</th><th>الحالة</th></tr>" + prow + "</table>"
                     f'<p class="muted">{esc(chain_note)}</p>')
    else:
        prov_html = ('<p class="muted">لا توجد سجلات إثبات بعد — تُنشأ سجلات '
                     "الإثبات عند اكتمال أول دورة أمان.</p>")

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>مركز القيادة — AI Code Security Gate</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>مركز القيادة — Command Center</h1>
<p class="sub">لوحة إدارة وضعك الأمني — البيانات تعكس الأحداث المسجَّلة
(تُحدَّث عند كل فحص جماعي ودورة مكتملة)، وهي خاصة بمفتاحك أنت فقط.</p>
<div class="hero"><div class="num" style="color:{color}">{score}</div>
<div class="lbl">Gate Score — {esc(band)} (0–100)</div>
<div class="muted">100 − نقطتان لكل ملف معزول + نقطة لكل دورة مكتملة (آخر 30 يوماً)</div></div>
<div class="cards">{cards_html}</div>
<div class="panel"><h2>الاتجاه — آخر 14 يوماً</h2>
{_svg_chart(series)}</div>
<div class="panel"><h2>قائمة العزل المفتوحة ({stats["open_quarantine_count"]})</h2>
{queue_html}</div>
<div class="panel"><h2>سلسلة الأدلة — أحدث سجلات الإثبات</h2>
{prov_html}</div>
<p class="muted">بوابة أمان الكود — الفحص 5 سنت / الدورة المكتملة 25 سنتاً.
الدورة = إصلاح + تحقق مزدوج مستقل + سجل إثبات مرتبط بالهاش.</p>
</div></body></html>"""


# ---------- executive report ----------


def executive_report(api_key_id: int, days: int = 7) -> str:
    """ملخص أسبوعي للمديرين (Markdown، عربي أولاً): الإجماليات، النقاط
    الآن مقابل قبل 7 أيام، ما عُزل وما أُصلح، وما زال يحتاج انتباهاً،
    وتوصية واحدة."""
    now = datetime.now(timezone.utc)
    days = int(days)
    stats = get_stats(api_key_id, days=days)
    score_now = gate_score(api_key_id, days=30)
    score_before = gate_score(api_key_id, days=30,
                              end=now - timedelta(days=7))
    since = (now - timedelta(days=days)).isoformat()
    quarantined = telemetry.quarantine_items_since(api_key_id, since)
    fixed = telemetry.fixed_items_since(api_key_id, since)
    open_items = stats["open_quarantine"]
    start_d = (now - timedelta(days=days)).date().isoformat()
    end_d = now.date().isoformat()

    def _fmt_items(items, empty):
        if not items:
            return f"- {empty}\n"
        out = []
        for it in items:
            rules = ", ".join(it.get("rules") or []) or "—"
            out.append(f"- `{it['file_path']}` — {it['verdict']} ({rules})")
        return "\n".join(out) + "\n"

    if open_items:
        rec = (f"أولوية هذا الأسبوع: أكمل دورات الأمان لـ "
               f"{len(open_items)} ملفاً معزولاً ما زال مفتوحاً — كل ملف "
               f"معزول هو خطر قائم حتى يُصلح ويُتحقق منه ويُوثَّق.")
    elif quarantined:
        rec = ("كل الملفات المعزولة في هذه الفترة أُصلحت ووُثّقت — حافظ "
               "على وتيرة الفحص قبل كل دمج.")
    else:
        rec = ("لا ملفات معزولة — الوضع مستقر؛ استمر بالفحص الدوري قبل "
               "كل دمج.")

    return f"""# تقرير الوضع الأمني — بوابة أمان الكود
الفترة: {start_d} إلى {end_d} (آخر {days} أيام)

## الخلاصة
- Gate Score: **{score_now}** (قبل 7 أيام: {score_before})
- فُحص **{stats["files_scanned"]}** ملفاً: {stats["clean_count"]} سليم، {stats["quarantined_count"]} معزول، {stats["cycles_completed"]} دورة أمان مكتملة
- نسبة نجاح الإصلاح: {int(stats["fix_success_rate"] * 100)}%

## ما تم عزله في الفترة
{_fmt_items(quarantined, "لا ملفات معزولة في هذه الفترة.")}
## ما تم إصلاحه في الفترة
{_fmt_items(fixed, "لم تكتمل أي دورة إصلاح في هذه الفترة.")}
## ما زال يحتاج انتباهاً (عزل مفتوح)
{_fmt_items(open_items, "لا عناصر معزولة مفتوحة.")}
## التوصية
{rec}
"""


# ---------- login / admin key management ----------


def _admin_token() -> str:
    """رمز الإدارة من البيئة — يُقرأ عند كل طلب (لا يُخزَّن عند الاستيراد
    حتى تعمل الاختبارات التي تضبطه بـ monkeypatch)."""
    return os.environ.get("ADMIN_TOKEN", "").strip()


def _is_admin(value: str | None) -> bool:
    """هل القيمة المعطاة هي رمز الإدارة؟ مقارنة ثابتة الزمن، ولا تطابق
    أبداً عندما يكون الرمز غير مضبوط (فارغ)."""
    token = _admin_token()
    if not token or not value:
        return False
    return hmac.compare_digest(value.strip(), token)


def render_login_page(invalid: bool = False) -> str:
    """صفحة دخول ودودة (200) بدل JSON 401 — حتى لا تظهر شاشة سوداء
    في المتصفح. بمفتاح API أو برمز الإدارة."""
    err = ('<div class="err">المفتاح غير صالح — تأكد منه وحاول مجدداً.</div>'
           if invalid else "")
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>مركز القيادة — تسجيل الدخول</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>مركز القيادة — Command Center</h1>
<p class="sub">أدخل مفتاح API الخاص بك لفتح لوحة التحكم.</p>
{err}
<div class="panel">
<form onsubmit="location.href='/dashboard?key='+encodeURIComponent(document.getElementById('apiKey').value.trim()); return false;">
<div class="field"><label for="apiKey">مفتاح API</label>
<input type="text" id="apiKey" placeholder="sk-gate-..." autocomplete="off"></div>
<button class="primary" type="submit">فتح اللوحة</button>
</form>
</div>
<div class="panel">
<form onsubmit="location.href='/dashboard?key='+encodeURIComponent(document.getElementById('adminToken').value.trim()); return false;">
<div class="field"><label for="adminToken">رمز الإدارة (ADMIN_TOKEN)</label>
<input type="password" id="adminToken" placeholder="••••••••" autocomplete="off"></div>
<p class="muted">أو الصق رمز الإدارة (ADMIN_TOKEN) لعرض مفاتيحك وإنشاء مفتاح جديد.</p>
<button class="primary" type="submit">إدارة المفاتيح</button>
</form>
</div>
<p class="muted"><a href="/">العودة إلى الصفحة الرئيسية</a></p>
</div></body></html>"""


def render_admin_page(admin_token: str, notice: str = "") -> str:
    """صفحة إدارة المفاتيح للمالك: قائمة المفاتيح (بلا قيم — الخادم
    يحفظها مجزّأة فقط) + نموذج إنشاء مفتاح جديد + قسم الشركاء
    (إنشاء شريك واحد أو جماعي + إحصاءات كل شريك). `notice` رسالة نتيجة
    اختيارية تُعرض أعلى الصفحة بعد إرسال نموذج."""
    keys = billing.list_keys()
    esc = html.escape
    if keys:
        rows = "".join(
            f'<tr><td class="mono">{esc(str(k["id"]))}</td>'
            f'<td>{esc(str(k["name"]))}</td>'
            f'<td>{esc(str(k["balance_cents"]))} سنت</td>'
            f'<td>{esc(str(k["free_scans_used"]))} / {esc(str(k.get("free_scans_total", 20)))}</td>'
            f'<td class="muted">{esc(str(k["created_at"])[:16])}</td></tr>'
            for k in keys)
        table = ("<table><tr><th>المعرّف</th><th>الاسم</th><th>الرصيد</th>"
                 "<th>فحوصات مجانية مستخدمة</th><th>أُنشئ في</th></tr>"
                 + rows + "</table>")
    else:
        table = '<p class="muted">لا توجد مفاتيح بعد — أنشئ أول مفتاح أدناه.</p>'
    affiliates = referrals.list_affiliates()
    if affiliates:
        aff_rows = "".join(
            f'<tr><td class="mono">{esc(a["code"])}</td>'
            f'<td>{esc(a["name"])}</td>'
            f'<td class="mono">{esc((a.get("wallet") or "—"))}</td>'
            f'<td class="mono">{esc(referrals.referral_link(a["code"]))}</td>'
            f'<td><button type="button" class="mini" '
            f'onclick="fillStat(\'{esc(a["code"])}\')">إحصاءات</button></td></tr>'
            for a in affiliates)
        aff_table = ("<table><tr><th>الرمز</th><th>الاسم</th><th>المحفظة</th>"
                     "<th>رابط الإحالة</th><th></th></tr>" + aff_rows + "</table>")
    else:
        aff_table = '<p class="muted">لا يوجد شركاء بعد — أنشئ أول شريك أدناه.</p>'
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>إدارة المفاتيح — مركز القيادة</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>إدارة مفاتيح API</h1>
<p class="sub">قائمة مفاتيحك الحالية — القيم لا تُعرض هنا أبداً.</p>
{notice}
<div class="panel"><h2>المفاتيح الحالية ({len(keys)})</h2>
{table}
<p class="muted">المفاتيح القديمة لا يمكن عرض قيمتها — أنشئ مفتاحاً جديداً إذا فقدتها.</p></div>
<div class="panel"><h2>إنشاء مفتاح جديد</h2>
<form method="post" action="/dashboard/keys">
<input type="hidden" name="admin_token" value="{esc(admin_token)}">
<div class="field"><label for="keyName">اسم المفتاح</label>
<input type="text" id="keyName" name="name" placeholder="مثال: client-1" required></div>
<button class="primary" type="submit">إنشاء المفتاح</button>
</form></div>
<div class="panel"><h2>الشركاء (Affiliates) — الإحالة 30%</h2>
<p class="muted">كل شريك يربح 30% مما يدفعه عملاؤه المُحالون خلال أول 12 شهراً
من إنشاء مفتاحهم، وتُدفع العمولة شهرياً بـ USDC. انسخ رابط إحالته وأرسله له.</p>
{aff_table}</div>
<div class="panel"><h2>إنشاء شريك واحد</h2>
<form method="post" action="/dashboard/affiliates">
<input type="hidden" name="admin_token" value="{esc(admin_token)}">
<div class="field"><label for="affCode">الرمز (code)</label>
<input type="text" id="affCode" name="code" placeholder="theo" required></div>
<div class="field"><label for="affName">الاسم</label>
<input type="text" id="affName" name="name" placeholder="Theo Browne" required></div>
<div class="field"><label for="affWallet">محفظة USDC (اختياري)</label>
<input type="text" id="affWallet" name="wallet" placeholder="0x…"></div>
<button class="primary" type="submit">إنشاء الشريك</button>
</form></div>
<div class="panel"><h2>إنشاء جماعي</h2>
<form method="post" action="/dashboard/affiliates/bulk">
<input type="hidden" name="admin_token" value="{esc(admin_token)}">
<div class="field"><label for="affLines">شريك في كل سطر — الصيغة: <span class="mono">code, name</span></label>
<textarea id="affLines" name="lines" rows="5" placeholder="theo, Theo Browne&#10;gergely, Gergely Orosz"></textarea></div>
<button class="primary" type="submit">إنشاء الكل</button>
</form></div>
<div class="panel"><h2>إحصاءات شريك</h2>
<div class="field"><label for="statCode">رمز الشريك</label>
<input type="text" id="statCode" placeholder="theo"></div>
<button class="primary" type="button" onclick="showAffStats()">عرض الإحصاءات</button>
<div id="affStats" style="margin-top:12px"></div>
</div>
{_AFF_STATS_JS}
<p class="muted"><a href="/">العودة إلى الصفحة الرئيسية</a></p>
</div></body></html>"""


def render_key_created_page(key_value: str, name: str,
                            admin_token: str) -> str:
    """صفحة نتيجة الإنشاء: المفتاح الكامل يظهر مرة واحدة فقط في كتلة
    العرض، مع رابط مباشر للوحة (يحمل القيمة في الرابط) وتحذير واضح
    بالحفظ الآن لأنه لن يظهر مجدداً."""
    esc = html.escape
    dash_url = f"/dashboard?key={esc(key_value)}"
    admin_url = f"/dashboard?key={esc(admin_token)}"
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>تم إنشاء المفتاح — مركز القيادة</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
<h1>تم إنشاء المفتاح ✓</h1>
<p class="sub">المفتاح «{esc(name)}» جاهز — يظهر هنا مرة واحدة فقط.</p>
<div class="warn">احفظ هذا المفتاح الآن — لن يظهر مجدداً. الخادم يحفظه مجزّأً
ولا يمكن استرجاع قيمته لاحقاً.</div>
<div class="keybox"><code>{esc(key_value)}</code></div>
<p><a href="{dash_url}">فتح لوحة التحكم بهذا المفتاح ←</a></p>
<p class="muted"><a href="{admin_url}">عودة إلى إدارة المفاتيح</a></p>
</div></body></html>"""


# ---------- router ----------


def _resolve_key(key: str | None = None,
                 x_api_key: str | None = None) -> dict | None:
    raw = (x_api_key or key or "").strip()
    if not raw:
        return None
    return billing.verify_key(raw)


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(key: str | None = Query(default=None)):
    """صفحة لوحة التحكم — ?key=sk-gate-... (أو رمز الإدارة لصفحة إدارة
    المفاتيح). بلا مفتاح أو بمفتاح غير صالح: صفحة دخول ودودة (200)
    بدل JSON 401، حتى لا تظهر شاشة سوداء في المتصفح."""
    if key and _is_admin(key):
        return HTMLResponse(render_admin_page(key.strip()))
    row = _resolve_key(key=key)
    if row is None:
        return HTMLResponse(
            render_login_page(invalid=bool(key and key.strip())))
    return HTMLResponse(render_dashboard(row["id"]))


@router.post("/dashboard/keys", response_class=HTMLResponse)
def dashboard_create_key(admin_token: str = Form(...),
                         name: str = Form(...)):
    """إنشاء مفتاح API جديد من صفحة إدارة المفاتيح (form-encoded).
    المفتاح الكامل يظهر في صفحة النتيجة مرة واحدة فقط."""
    if not _is_admin(admin_token):
        raise HTTPException(status_code=401, detail="invalid admin token")
    clean_name = (name or "").strip() or "client"
    key, _key_id = billing.create_key(clean_name)
    return HTMLResponse(render_key_created_page(
        key, clean_name, admin_token.strip()))


# ---------- Affiliates: إنشاء شريك (واحد / جماعي) من صفحة الإدارة ----------


def _parse_bulk_lines(lines: str) -> list[dict]:
    """حوّل أسطر textarea الجماعية إلى عناصر {code, name, wallet?} —
    سطر لكل شريك بالصيغة «code, name» (والمحفظة اختيارية بعد فاصلة ثالثة).
    الأسطر الفارغة تُتخطى."""
    items = []
    for raw in (lines or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        items.append({
            "code": parts[0] if parts else "",
            "name": parts[1] if len(parts) > 1 else "",
            "wallet": parts[2] if len(parts) > 2 else None,
        })
    return items


def _bulk_notice(result: dict) -> str:
    """رسالة نتيجة الإنشاء الجماعي: ملخص + جدول نتيجة كل عنصر."""
    rows = "".join(
        f'<tr><td class="mono">{html.escape(str(r.get("code") or "—"))}</td>'
        f'<td>{html.escape(str(r.get("status")))}</td>'
        f'<td class="muted">{html.escape(str(r.get("reason") or ""))}</td></tr>'
        for r in result["results"])
    table = (f"<table><tr><th>الرمز</th><th>النتيجة</th><th>السبب</th></tr>"
             f"{rows}</table>") if rows else ""
    cls = "ok" if result["invalid"] == 0 else "warn"
    return (f'<div class="{cls}">تم إنشاء {result["created"]}، تخطي مكرر '
            f'{result["skipped_duplicate"]}، غير صالح {result["invalid"]} '
            f'(من أصل {result["total"]}).</div>{table}')


@router.post("/dashboard/affiliates", response_class=HTMLResponse)
def dashboard_create_affiliate(admin_token: str = Form(...),
                               code: str = Form(...),
                               name: str = Form(...),
                               wallet: str = Form(default="")):
    """إنشاء شريك إحالة واحد من صفحة الإدارة (form-encoded) — يعيد صفحة
    الإدارة مع رسالة النتيجة ورابط الإحالة الجديد."""
    if not _is_admin(admin_token):
        raise HTTPException(status_code=401, detail="invalid admin token")
    try:
        aff = referrals.create_affiliate(code, name, wallet or None)
        notice = (f'<div class="ok">تم إنشاء الشريك «{html.escape(aff["code"])}» — '
                  f'رابط الإحالة: <span class="mono">'
                  f'{html.escape(referrals.referral_link(aff["code"]))}</span></div>')
    except (referrals.DuplicateCodeError, referrals.InvalidCodeError) as e:
        notice = f'<div class="err">{html.escape(str(e))}</div>'
    return HTMLResponse(render_admin_page(admin_token.strip(), notice=notice))


@router.post("/dashboard/affiliates/bulk", response_class=HTMLResponse)
def dashboard_bulk_affiliates(admin_token: str = Form(...),
                              lines: str = Form(default="")):
    """إنشاء شركاء جماعياً من textarea صفحة الإدارة (form-encoded) —
    ذرّي لكل عنصر (نفس منطق POST /affiliate/bulk): عنصر سيئ لا يمنع
    البقية. يعيد صفحة الإدارة مع ملخص وجدول النتائج."""
    if not _is_admin(admin_token):
        raise HTTPException(status_code=401, detail="invalid admin token")
    result = referrals.bulk_create(_parse_bulk_lines(lines))
    return HTMLResponse(render_admin_page(admin_token.strip(),
                                          notice=_bulk_notice(result)))


@router.get("/dashboard/stats")
def dashboard_stats(
        key: str | None = Query(default=None),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        days: int = Query(default=30, ge=1, le=365)):
    """إحصاءات لوحة التحكم JSON — X-API-Key أو ?key=."""
    row = _resolve_key(key=key, x_api_key=x_api_key)
    if row is None:
        raise HTTPException(status_code=401,
                            detail="missing or invalid API key")
    return get_stats(row["id"], days=days)


@router.get("/dashboard/report", response_class=PlainTextResponse)
def dashboard_report(key: str | None = Query(default=None),
                     days: int = Query(default=7, ge=1, le=90)):
    """التقرير التنفيذي الأسبوعي Markdown — ?key=sk-gate-..."""
    row = _resolve_key(key=key)
    if row is None:
        raise HTTPException(
            status_code=401,
            detail="missing or invalid API key (?key=sk-gate-...)")
    return PlainTextResponse(executive_report(row["id"], days=days))
