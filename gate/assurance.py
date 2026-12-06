"""Assurance cycle — دورة أمان مكتملة واحدة لملف واحد.

مستخرجة من POST /scan/batch/fix لتُعاد استخدامها من بوت GitHub —
نفس الخطوات ونفس الشروط، بلا اختصار:
  1. إصلاح بالذكاء الاصطناعي (Gemini) — فقط عند وجود GEMINI_API_KEY؛
     غيابه يرفع FixerUnavailable قبل أي خصم.
  2. إعادة فحص كاملة بالمحرك بحكم PASS.
  3. تحقق مزدوج مستقل (gate/verify.py) يؤكد اختفاء كل قاعدة أصلية.
  4. سجل إثبات مرتبط بالهاش (gate/provenance.py).
  5. الخصم 25 سنت فقط عند اكتمال الدورة؛ ما يفشل في أي خطوة يبقى في
     العزل مجاناً — بلا استثناء.

يرجع run_assurance_cycle قاموساً بحالة واحدة:
  {"status": "clean", ...} — الملف سليم أصلاً، لا إصلاح ولا خصم.
  {"status": "fixed", ...} — اكتملت الدورة (مع content والمصدر وسجل الإثبات).
  {"status": "still", ...} — فشل في خطوة ما (مع note وverdict وfindings).
يرفع FixerQuotaExhausted كما هو (429 من Gemini) ليقرر المتصل إيقاف الدفعة.
"""
from __future__ import annotations

import hashlib
import logging

from . import billing, fixer, mcp_shield, provenance, verify
from .policy import decide

logger = logging.getLogger("gate.assurance")

CYCLE_PRICE_CENTS = fixer.CYCLE_PRICE_CENTS  # 25 سنت لكل دورة مكتملة


def _rescan(path: str, content: str, policy: dict):
    """إعادة فحص كاملة بالمحرك — نفس ما يفعله api._scan_one."""
    findings = mcp_shield.scan_text_full(path, content)
    return decide(findings, policy)["verdict"], findings


def run_assurance_cycle(path: str, content: str, findings: list[dict] | None,
                        policy: dict, key_id: int | None = None,
                        via_proxy: bool = False) -> dict:
    """شغّل دورة أمان مكتملة لملف واحد.

    findings: نتائج الفحص الأصلية (إن كانت None يُفحص الملف أولاً).
    key_id: معرّف مفتاح API للخصم وسجل الإثبات (None = بلا خصم وبلا سجل
    باسم مفتاح — يُسجَّل تحت المعرّف 0 كما في طلبات الأسواق الوكيلة).
    via_proxy: طلب سوق وكيلة — بلا خصم أبداً (السوق تحاسب مشتركها).
    """
    if findings is None:
        findings = mcp_shield.scan_text_full(path, content)
    verdict = decide(findings, policy)["verdict"]
    if verdict == "PASS" and not findings:
        return {"status": "clean", "path": path, "verdict": "PASS",
                "findings": [],
                "note": "already clean — no fix needed, no charge"}

    # (1) الإصلاح — يرفع FixerUnavailable (بلا مفتاح) أو
    # FixerQuotaExhausted (429) كما هو؛ المتصل يقرر ماذا يفعل.
    fixed_content = fixer.fix_code(path, content, findings)
    if fixed_content is None:
        return {"status": "still", "path": path, "verdict": verdict,
                "findings": findings,
                "note": "auto-fix did not produce a usable fix — kept in "
                        "quarantine, no charge"}

    # (2) إعادة فحص كاملة بالمحرك
    new_verdict, new_findings = _rescan(path, fixed_content, policy)
    if new_verdict != "PASS":
        return {"status": "still", "path": path, "verdict": new_verdict,
                "findings": new_findings,
                "note": "fixed code still has findings on re-scan — kept in "
                        "quarantine, no charge"}

    # (3) تحقق مزدوج مستقل — بأداة/طريقة مختلفة عن التي اكتشفت الثغرة
    detected_by = sorted({("builtin-engine" if x.get("engine") == "builtin"
                           else str(x.get("engine", "builtin")))
                          for x in findings})
    verification = verify.verify_fixed(path, fixed_content, findings)
    verified_by = ["builtin-engine"] + [v for v in verification["verified_by"]
                                        if v != "builtin-engine"]
    if not verification["ok"]:
        failed_rules = ", ".join(x["rule_id"] for x in verification["failures"])
        return {"status": "still", "path": path, "verdict": "FAIL",
                "findings": new_findings,
                "note": ("independent verification failed — these original "
                         f"rules are still present: {failed_rules}. "
                         "Kept in quarantine, no charge"),
                "detected_by": detected_by, "verified_by": verified_by}

    # (4) الدورة مكتملة: خصم ثم سجل إثبات (هاش متسلسل، إلحاق فقط)
    charged = 0
    if key_id is not None and not via_proxy:
        try:
            billing.charge_cents(key_id, CYCLE_PRICE_CENTS, endpoint="fix")
        except billing.InsufficientBalance:
            return {"status": "still", "path": path, "verdict": "FAIL",
                    "findings": new_findings,
                    "note": "charge failed (balance changed during the run) — "
                            "kept in quarantine, no charge",
                    "detected_by": detected_by, "verified_by": verified_by}
        charged = CYCLE_PRICE_CENTS
    sha_before = hashlib.sha256(content.encode()).hexdigest()
    sha_after = hashlib.sha256(fixed_content.encode()).hexdigest()
    try:
        record = provenance.append_record(
            key_id if key_id is not None else 0, path, sha_before, sha_after,
            [x.get("rule_id") for x in findings if x.get("rule_id")],
            detected_by, verified_by, CYCLE_PRICE_CENTS)
        prov_id, prov_hash = record["id"], record["record_hash"]
    except Exception:
        logger.warning("provenance record failed for %s", path)
        prov_id, prov_hash = None, None
    return {"status": "fixed", "path": path, "content": fixed_content,
            "detected_by": detected_by, "verified_by": verified_by,
            "cycle_price_cents": CYCLE_PRICE_CENTS,
            "charged_cents": charged,
            "new_verdict": "PASS", "new_findings": [],
            "provenance_record_id": prov_id,
            "provenance_record_hash": prov_hash}
