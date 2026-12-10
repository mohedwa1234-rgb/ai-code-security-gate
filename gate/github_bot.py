"""GitHub Auto-Bot — بوت PR التلقائي: يفحص، يعلّق، ويفتح PR إصلاح.

يعمل فوق POST /webhook/github الحالي (نقطة الاعتراض) لكنه يذهب أبعد:
  1. يجلب ملفات الـ PR من GitHub API (أو يستخدم ملفات مرسلة مع الطلب).
  2. يفحصها بمحرك البوابة نفسه، وينشر تعليقاً على الـ PR بالحكم.
  3. عند وجود ملفات معزولة: يشغّل دورة الأمان المكتملة نفسها
     (gate/assurance.py: إصلاح + إعادة فحص + تحقق مزدوج + سجل إثبات)،
     وعند اكتمال أي دورة يفتح PR إصلاح بالملفات المُصلحة.

المصادقة مع GitHub — وضعان (انظر README):
  * GitHub App (مفضّل): GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY (PEM) +
    GITHUB_APP_WEBHOOK_SECRET — يتحقق البوت من توقيع الـ webhook، ثم
    يستبدل JWT قصير العمر برمز تثبيت لكل طلب؛ بلا PAT دائم على الخادم.
  * PAT (احتياطي): GITHUB_BOT_TOKEN (نطاق repo). غياب أي مصادقة يفشل
    بصوت عالٍ (503 مع تعليمات الإعداد) قبل أي مكالمة. الأسرار لا تُسجَّل
    ولا ترجع في أي رد أبداً.

الفوترة: فحص الـ PR نفسه مجاني (نقطة اعتراض مثل /webhook/github)؛ دورات
الإصلاح تُخصم 25 سنت لكل ملف يكمل الدورة من مفتاح API يقدّمه مالك
المستودع (ترويسة X-API-Key أو حقل api_key في الطلب). بلا مفتاح أو برصيد
غير كافٍ: التعليق يذكر أن الإصلاح متاح، ولا يُفتح PR إصلاح ولا يُخصم شيء.

كل مكالمات GitHub تمر عبر _gh() الواحدة (httpx) لتسهيل الاختبار بالمحاكاة.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time

import httpx
import jwt

from . import assurance, fixer, mcp_shield, report
from .policy import decide, load_policy

logger = logging.getLogger("gate.github_bot")

GITHUB_API = "https://api.github.com"
MAX_BOT_FILES = 50
MAX_FILE_CHARS = 200000

SETUP_HINT = (
    "GITHUB_BOT_TOKEN is not configured on the server. Create a GitHub "
    "Personal Access Token (classic) with the `repo` scope at "
    "https://github.com/settings/tokens, then set it as the GITHUB_BOT_TOKEN "
    "environment variable on Render and redeploy. The token is never logged "
    "or returned in any response."
)

APP_SETUP_HINT = (
    "GitHub App is not fully configured on the server. Set all three "
    "environment variables on Render and redeploy: GITHUB_APP_ID, "
    "GITHUB_APP_PRIVATE_KEY (the App's PEM private key), and "
    "GITHUB_APP_WEBHOOK_SECRET. Alternatively set GITHUB_BOT_TOKEN "
    "(classic PAT, `repo` scope) as a fallback. Secrets are never logged "
    "or returned in any response."
)

_REPO_RE = re.compile(r"^[\w.\-]+/[\w.\-]+$")


class GitHubBotError(Exception):
    """خطأ من GitHub API (شبكة أو HTTP غير 2xx)."""


class GitHubBotNotConfigured(Exception):
    """رمز بوت GitHub غير مضبوط."""


def bot_token() -> str | None:
    """رمز البوت من البيئة (وقت الاستدعاء) — أو None."""
    token = os.environ.get("GITHUB_BOT_TOKEN", "").strip()
    return token or None


# ---- GitHub App: توقيع webhook + JWT + رمز تثبيت ----

APP_JWT_TTL_SECONDS = 600  # GitHub يرفض JWT بـ exp أبعد من 10 دقائق


def _app_env() -> tuple[str, str, str]:
    """متغيرات الـ App الثلاثة (مقصوصة) — أو سلاسل فارغة."""
    return (
        os.environ.get("GITHUB_APP_ID", "").strip(),
        os.environ.get("GITHUB_APP_PRIVATE_KEY", "").strip(),
        os.environ.get("GITHUB_APP_WEBHOOK_SECRET", "").strip(),
    )


def app_configured() -> bool:
    """وضع الـ App مفعّل: المتغيرات الثلاثة كلها مضبوطة."""
    return all(_app_env())


def app_partially_configured() -> bool:
    """بعض متغيرات الـ App مضبوط وبعضها لا — إعداد ناقص (يُسجَّل تحذير)."""
    vals = _app_env()
    return any(vals) and not all(vals)


def verify_webhook_signature(body: bytes, signature: str | None,
                             secret: str) -> bool:
    """تحقق من توقيع GitHub webhook: ترويسة X-Hub-Signature-256 بصيغة
    `sha256=<hex>` فوق HMAC-SHA256 للجسم الخام. أي توقيع ناقص أو مشوّه
    أو خاطئ يرجع False — المقارنة بزمن ثابت."""
    if not signature or not secret:
        return False
    if not signature.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), body,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature[len("sha256="):])


def _normalize_private_key(pem: str) -> str:
    """المفتاح من متغير بيئة قد يأتي بـ `\\n` حرفية بدل أسطر حقيقية
    (لصق من لوحة تحكم) — أعدها أسطراً قبل التوقيع."""
    pem = pem.strip()
    if "\\n" in pem and "\n" not in pem:
        pem = pem.replace("\\n", "\n")
    return pem


def create_app_jwt(app_id: str, private_key_pem: str,
                   now: int | None = None) -> str:
    """JWT موقّع RS256 للـ App: iss = معرّف الـ App، وexp بعد 10 دقائق
    (مع iat قبل دقيقة لامتصاص انحراف الساعة)."""
    ts = int(now if now is not None else time.time())
    payload = {"iat": ts - 60, "exp": ts + APP_JWT_TTL_SECONDS,
               "iss": str(app_id)}
    return jwt.encode(payload, _normalize_private_key(private_key_pem),
                      algorithm="RS256")


def installation_token(installation_id: int) -> str:
    """استبدل JWT برمز تثبيت قصير العمر عبر
    POST /app/installations/{id}/access_tokens — يرجع الرمز فقط.
    المفتاح الخاص وJWT لا يُسجَّلان أبداً."""
    app_id, private_key, _secret = _app_env()
    if not app_id or not private_key:
        raise GitHubBotNotConfigured(
            "GitHub App is not configured: set GITHUB_APP_ID and "
            "GITHUB_APP_PRIVATE_KEY")
    app_jwt = create_app_jwt(app_id, private_key)
    data = _gh("POST", f"/app/installations/{installation_id}/access_tokens",
               app_jwt)
    token = (data or {}).get("token") if isinstance(data, dict) else None
    if not token:
        raise GitHubBotError(
            "installation token exchange returned no token")
    return token


def _gh(method: str, path: str, token: str, json_body: dict | None = None):
    """مكالمة GitHub API واحدة. GET على مورد غير موجود يرجع None؛ أي
    HTTP آخر غير 2xx يرفع GitHubBotError. الرمز لا يُسجَّل أبداً."""
    url = GITHUB_API + path
    headers = {"Authorization": f"Bearer {token}",
               "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    try:
        resp = httpx.request(method, url, headers=headers,
                             json=json_body, timeout=30)
    except httpx.HTTPError as e:
        raise GitHubBotError(f"github api unreachable: {type(e).__name__}") from e
    if resp.status_code == 404 and method == "GET":
        return None
    if resp.status_code >= 400:
        raise GitHubBotError(
            f"github api {method} {path} -> HTTP {resp.status_code}: "
            f"{(resp.text or '')[:200]}")
    try:
        return resp.json()
    except ValueError:
        return {}


def list_pr_files(repo: str, pr_number: int, token: str) -> list[dict]:
    """ملفات الـ PR (مع pagination) — يرجع [{filename, status, ...}]."""
    files: list[dict] = []
    page = 1
    while True:
        data = _gh("GET", f"/repos/{repo}/pulls/{pr_number}/files"
                          f"?per_page=100&page={page}", token)
        if not isinstance(data, list) or not data:
            break
        files.extend(data)
        if len(data) < 100:
            break
        page += 1
    return files


def get_file_content(repo: str, path: str, ref: str, token: str) -> str | None:
    """محتوى ملف عند ref معين — أو None (غير موجود / مجلد / غير base64)."""
    data = _gh("GET", f"/repos/{repo}/contents/{path}?ref={ref}", token)
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        return None
    try:
        return base64.b64decode(data.get("content", "")).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def post_pr_comment(repo: str, pr_number: int, body: str, token: str) -> dict:
    """انشر تعليقاً على الـ PR — يرجع {id, html_url}."""
    data = _gh("POST", f"/repos/{repo}/issues/{pr_number}/comments", token,
               {"body": body})
    return {"id": data.get("id"), "html_url": data.get("html_url")}


def _file_sha_on_branch(repo: str, path: str, branch: str, token: str):
    data = _gh("GET", f"/repos/{repo}/contents/{path}?ref={branch}", token)
    if isinstance(data, dict):
        return data.get("sha")
    return None


def create_fix_pr(repo: str, base_branch: str, base_sha: str, pr_number: int,
                  fixed_files: list[dict], token: str) -> dict:
    """افتح PR إصلاح: فرع جديد من base_sha + commit بالملفات المُصلحة +
    PR إلى base_branch. يرجع {pr_number, pr_url, branch}."""
    branch = f"gate-fix/pr-{pr_number}-{base_sha[:7]}"
    _gh("POST", f"/repos/{repo}/git/refs", token,
        {"ref": f"refs/heads/{branch}", "sha": base_sha})
    for f in fixed_files:
        content_b64 = base64.b64encode(
            f["content"].encode("utf-8")).decode("ascii")
        body = {"message": f"[Gate] Auto-fix {f['path']}",
                "content": content_b64, "branch": branch}
        sha = _file_sha_on_branch(repo, f["path"], branch, token)
        if sha:
            body["sha"] = sha
        _gh("PUT", f"/repos/{repo}/contents/{f['path']}", token, body)
    pr_body = (
        f"## 🛡️ AI Code Security Gate — إصلاح تلقائي\n\n"
        f"هذا الـ PR يصلح مشاكل الأمان التي وجدتها البوابة في "
        f"PR #{pr_number} — كل ملف هنا أكمل دورة أمان مكتملة "
        f"(إصلاح + إعادة فحص + تحقق مزدوج مستقل + سجل إثبات).\n\n"
        f"الملفات المُصلحة: {len(fixed_files)}\n"
    )
    data = _gh("POST", f"/repos/{repo}/pulls", token,
               {"title": f"[Gate] Auto-fix security findings in PR #{pr_number}",
                "head": branch, "base": base_branch, "body": pr_body})
    return {"pr_number": data.get("number"), "pr_url": data.get("html_url"),
            "branch": branch}


def build_bot_comment(repository: str, pr_number: int, verdict: str,
                      counts: dict, secrets: int, findings: list[dict],
                      files_scanned: int, fix_info: dict | None = None) -> str:
    """تعليق البوت على الـ PR: تقرير الفحص نفسه + سطر عن الإصلاح."""
    scan_report = {
        "target": f"{repository}#{pr_number}",
        "files_scanned": files_scanned,
        "engines": ["builtin"],
        "findings": findings,
        "decision": {"verdict": verdict, "counts": counts,
                     "secrets": secrets, "reasons": []},
        "policy": {},
    }
    text = report.to_markdown(scan_report)
    lines = [text, ""]
    if fix_info is None:
        lines.append("_الإصلاح التلقائي غير مفعّل لهذا المستودع — أضف مفتاح "
                     "API للبوابة ليفتح البوت PR إصلاح بالملفات المُصلحة._")
    elif fix_info.get("fix_pr"):
        fp = fix_info["fix_pr"]
        lines.append(f"✅ **تم فتح PR إصلاح:** {fp.get('pr_url')} "
                     f"({fix_info.get('fixed_count', 0)} ملف مُصلح بدورة "
                     f"أمان مكتملة).")
    elif fix_info.get("fixed_count"):
        lines.append(f"✅ أُصلح {fix_info['fixed_count']} ملف بدورة أمان "
                     f"مكتملة، لكن تعذّر فتح PR الإصلاح: "
                     f"{fix_info.get('fix_pr_error', 'unknown error')}.")
    else:
        lines.append("⚠️ لم يكمل أي ملف دورة الإصلاح — "
                     f"{fix_info.get('note', 'راجع التقرير أعلاه')}.")
    return "\n".join(lines)


def process_pull_request(repo: str, pr_number: int, head_sha: str,
                         base_ref: str, token: str,
                         files: list[dict] | None = None,
                         key_row: dict | None = None,
                         auto_fix: bool = True) -> dict:
    """عالج PR كاملاً: جلب الملفات (أو استخدام المرسلة)، فحص، تعليق،
    وإصلاح تلقائي مع PR عند اكتمال أي دورة. يرجع تقريراً كاملاً."""
    if not _REPO_RE.match(repo or ""):
        raise GitHubBotError(f"invalid repository name: {repo!r}")
    policy = load_policy()
    skipped: list[dict] = []
    contents: list[dict] = []
    if files is not None:
        contents = [{"path": f["path"], "content": f["content"]}
                    for f in files]
    else:
        for f in list_pr_files(repo, pr_number, token):
            if f.get("status") == "removed":
                continue
            path = f.get("filename", "")
            content = get_file_content(repo, path, head_sha, token)
            if content is None:
                skipped.append({"path": path,
                                "reason": "could not fetch content "
                                          "(binary, directory, or missing)"})
                continue
            if len(content) > MAX_FILE_CHARS:
                skipped.append({"path": path,
                                "reason": f"file too large ({len(content)} chars "
                                          f"> {MAX_FILE_CHARS}) — skipped"})
                continue
            contents.append({"path": path, "content": content})
            if len(contents) >= MAX_BOT_FILES:
                break

    findings: list[dict] = []
    per_file: dict[str, tuple[str, list[dict]]] = {}
    for f in contents:
        file_findings = mcp_shield.scan_text_full(f["path"], f["content"])
        per_file[f["path"]] = (decide(file_findings, policy)["verdict"],
                               file_findings)
        findings.extend(file_findings)
    decision = decide(findings, policy)
    verdict = decision["verdict"]

    fix_info: dict | None = None
    if auto_fix and verdict != "PASS":
        quarantined = [
            {"path": p, "content": c["content"], "findings": per_file[p][1]}
            for p, c in ((x["path"], x) for x in contents)
            if per_file[p][0] != "PASS"]
        fix_info = {"fixed_count": 0, "fix_pr": None, "note": ""}
        if key_row is None:
            fix_info["note"] = ("no gate API key was provided — add X-API-Key "
                                "so the bot can run paid fix cycles (25¢ per "
                                "completed cycle) and open a fix PR")
        elif not fixer.is_configured():
            fix_info["note"] = ("auto-fix unavailable: GEMINI_API_KEY is not "
                                "configured on the server")
        else:
            fixed_files: list[dict] = []
            for q in quarantined:
                try:
                    result = assurance.run_assurance_cycle(
                        q["path"], q["content"], q["findings"], policy,
                        key_id=key_row["id"])
                except fixer.FixerQuotaExhausted:
                    fix_info["note"] = ("fixer quota exhausted — try again "
                                        "later, no charge")
                    break
                if result["status"] == "fixed":
                    fixed_files.append({"path": q["path"],
                                        "content": result["content"]})
            fix_info["fixed_count"] = len(fixed_files)
            if fixed_files:
                try:
                    fp = create_fix_pr(repo, base_ref, head_sha, pr_number,
                                       fixed_files, token)
                    fix_info["fix_pr"] = fp
                except GitHubBotError as e:
                    fix_info["fix_pr_error"] = str(e)
            elif not fix_info.get("note"):
                fix_info["note"] = ("no file completed the assurance cycle "
                                    "(fix + re-scan + double verification)")

    comment = build_bot_comment(repo, pr_number, verdict, decision["counts"],
                                decision["secrets"], findings, len(contents),
                                fix_info)
    posted = post_pr_comment(repo, pr_number, comment, token)
    return {
        "verdict": verdict,
        "should_block": verdict == "FAIL",
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "files_scanned": len(contents),
        "skipped": skipped,
        "findings": findings,
        "comment_markdown": comment,
        "comment_url": posted.get("html_url"),
        "comment_id": posted.get("id"),
        "fix_pr": (fix_info or {}).get("fix_pr"),
        "fixed_count": (fix_info or {}).get("fixed_count", 0),
        "repository": repo,
        "pull_number": pr_number,
    }
