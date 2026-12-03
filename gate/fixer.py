"""Auto-fix — إصلاح تلقائي للملفات المعزولة عبر LLM (Google Gemini، مجاني).

يُستدعى فقط من POST /scan/batch/fix بعد تأكيد العميل (confirm=true) —
أبداً أثناء الفحص. الإصلاح يرسل الملف إلى Gemini، ثم يُعاد فحص النتيجة
محلياً ويُتحقق منها بشكل مستقل (gate/verify.py): إذا صارت PASS ونجح
التحقق المزدوج تُسجَّل دورة أمان مكتملة ويُخصم سعر الدورة (25 سنت)،
وإلا يبقى الملف في العزل مجاناً.

الإعداد: GEMINI_API_KEY (مفتاح مجاني من Google AI Studio — aistudio.google.com)،
وGEMINI_MODEL (افتراضي gemini-2.5-flash، نموذج الكود المجاني).

الأمان: لا يُسجَّل المفتاح أبداً، ولا تُسجَّل محتويات الملفات (قد تحوي أسراراً) —
يُسجَّل المسار ومعرّفات القواعد فقط.
"""
from __future__ import annotations

import logging
import os
import re

import httpx

logger = logging.getLogger("gate.fixer")

GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODEL = "gemini-2.5-flash"
FIX_TIMEOUT_SECONDS = 90
# سعر "دورة الأمان المكتملة" (فحص + إصلاح + تحقق مزدوج + سجل إثبات):
# 25 سنت لكل ملف يكمل الدورة فقط — لا يُخصم عن إصلاح فاشل أبداً.
# الفحص المنفصل يبقى 5 سنت/ملف، فالملف الكامل من الفحص حتى الإصلاح
# المكتمل يكلف 5 + 25 = 30 سنتاً.
CYCLE_PRICE_CENTS = 25
FIX_PRICE_PER_FILE_CENTS = CYCLE_PRICE_CENTS  # اسم قديم — للتوافق الداخلي


class FixerUnavailable(Exception):
    """المصلح غير مضبوط — لا يوجد GEMINI_API_KEY."""


class FixerQuotaExhausted(Exception):
    """حصة Gemini المجانية انتهت (429) — جرّب لاحقاً."""


def is_configured() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY", "").strip())


def _api_key() -> str:
    return os.environ.get("GEMINI_API_KEY", "").strip()


def _model() -> str:
    return os.environ.get("GEMINI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL


def _build_prompt(path: str, content: str, findings: list[dict]) -> str:
    lines = [
        "You are a security-focused code fixer. Fix the security issues in the file below.",
        f"File: {path}",
        "",
        "Findings to fix (rule_id — description — line):",
    ]
    for f in findings or []:
        lines.append(f"- {f.get('rule_id', '?')} — {f.get('title', '')} — line {f.get('line', '?')}")
    lines += [
        "",
        "Rules:",
        "- Fix exactly the listed findings; do not change unrelated code.",
        "- Remove exposed secrets: read them from environment variables instead.",
        "- Replace unsafe calls (os.system, eval, exec, pickle.loads, SQL string building) "
        "with safe equivalents (parameterised queries, subprocess without shell, ast.literal_eval).",
        "- Return ONLY the complete fixed file content. No explanation, no markdown, no code fences.",
        "",
        "File content:",
        content,
    ]
    return "\n".join(lines)


def _strip_fences(text: str) -> str:
    """أزل أسوار Markdown (```) دفاعياً من الرد."""
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z0-9_-]*\s*\n", "", text, count=1)
        text = re.sub(r"\n?```\s*$", "", text)
    return text.strip()


def fix_code(path: str, content: str, findings: list[dict] | None = None) -> str | None:
    """أصلح ملفاً واحداً عبر Gemini.

    يرجع المحتوى المُصلح كاملاً، أو None عند أي فشل (خطأ شبكة، رد فارغ،
    محتوى لم يتغيّر). يرفع FixerUnavailable عند غياب المفتاح، و
    FixerQuotaExhausted عند 429. لا يسجّل المفتاح ولا محتوى الملف أبداً.
    """
    if not is_configured():
        raise FixerUnavailable("GEMINI_API_KEY is not configured")
    rule_ids = [f.get("rule_id") for f in (findings or [])]
    logger.info("fixing %s rules=%s", path, rule_ids)
    url = GEMINI_API_URL.format(model=_model())
    payload = {
        "contents": [{"parts": [{"text": _build_prompt(path, content, findings or [])}]}],
        "generationConfig": {"temperature": 0.2},
    }
    try:
        resp = httpx.post(
            url,
            headers={"x-goog-api-key": _api_key(), "Content-Type": "application/json"},
            json=payload,
            timeout=FIX_TIMEOUT_SECONDS,
        )
    except httpx.HTTPError as e:
        logger.warning("fixer request failed for %s: %s", path, type(e).__name__)
        return None
    if resp.status_code == 429:
        logger.warning("fixer quota exhausted (429) for %s", path)
        raise FixerQuotaExhausted("Gemini free quota exhausted — try again later")
    if resp.status_code != 200:
        logger.warning("fixer HTTP %s for %s", resp.status_code, path)
        return None
    try:
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError, ValueError):
        logger.warning("fixer returned unparseable response for %s", path)
        return None
    fixed = _strip_fences(text)
    if not fixed:
        logger.warning("fixer returned empty output for %s", path)
        return None
    if fixed == content.strip():
        logger.info("fixer returned unchanged content for %s", path)
        return None
    return fixed
