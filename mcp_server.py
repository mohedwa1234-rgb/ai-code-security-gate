"""MCP server — الجسر بين وكلاء الذكاء الاصطناعي وبوابة أمان الكود.
نفس المحرك الذي يستخدمه POST /scan، بواجهة MCP بدل REST، حتى يقدر أي وكيل
(Claude Desktop، Cursor، أي عميل MCP) يفحص الكود قبل ما يكتبه أو يدمجه.

أداة واحدة: scan_code(path, content) -> حكم PASS / WARN / FAIL.

+ مجموعة أدوات الوكلاء التسع (gate/tools.py): prompt_gate، memory_store،
  memory_retrieve، escrow_create، escrow_release، media_check، acquire_lock،
  release_lock، create_proof، spend_check، spend_record، set_budget،
  shadow_scan، brand_check، set_brand_palette — كلها تتطلب المفتاح نفسه
  وتُخصم من رصيده بالسنت (الضمان: عمولة 1% عند التحرير فقط).

الدفع لكل استدعاء: 5 سنت للفحص، أول 20 فحصاً مجاناً لكل مفتاح API.
مرّر المفتاح كترويسة X-API-Key (ما يرسله زر "نسخ كود تثبيت MCP" في
المتجر)، أو في معامل api_key، أو في متغير البيئة GATE_API_KEY؛ بدون
مفتاح لا يعمل الفحص إطلاقاً — الوصول إلى الـ API يكون مع مفتاح مشترى فقط.
عند نفاد الرصيد ترجع الأداة تعليمات الدفع (USDC على Base).

التشغيل:
  pip install -r requirements-mcp.txt
  python mcp_server.py                      # stdio — للربط مع عميل MCP محلي
  python mcp_server.py --http --port 8001   # streamable HTTP — للوكلاء البعيدين

وضعان للفحص:
  1. محلي (الافتراضي): يستدعي المحرك مباشرة — detectors + policy — بدون ما
     يحتاج خادم API شغال. نفس النتيجة التي يعطيها POST /scan.
  2. عن بُعد: إذا حددت GATE_API_URL (مثلاً الخدمة الحية على Render)، يحوّل
     الفحص إلى POST {GATE_API_URL}/scan، ويرجع للمحلي إذا تعذّر الاتصال.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
import urllib.error
import urllib.request
from inspect import Parameter

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers

from gate import billing, detectors, mcp_shield, tools
from gate import suite_b, suite_c, suite_common, suite_d, suite_e, suite_f
from gate.pipelines import PIPELINE_SPECS, run_pipeline
from gate.policy import decide, load_policy

from mcp.types import ToolAnnotations


def _ann(read_only: bool, destructive: bool = False, idempotent: bool = False,
         open_world: bool = False) -> ToolAnnotations:
    """ترويسات أداة MCP — صادقة عن أثر الاستدعاء.

    لا توجد أداة read-only فعلاً هنا: كل استدعاء إما يخصم سنتات من رصيد
    المفتاح وإما يكتب حالة (ذاكرة، قفل، إثبات، ضمان، ميزانية) — حتى أدوات
    القراءة والفحص تخصم من الرصيد، لذلك readOnlyHint=false للجميع.
    destructiveHint=false للجميع: لا أداة تحذف بيانات أو ملفات المستخدم.
    idempotent=true فقط لأدوات الضبط المجانية التي تعيد كتابة الحالة نفسها
    (الميزانية ولوحة الألوان). openWorld=true فقط للأدوات التي قد تجلب
    محتوى من رابط خارجي (media_check و shadow_scan عبر file_url).
    """
    return ToolAnnotations(readOnlyHint=read_only, destructiveHint=destructive,
                           idempotentHint=idempotent, openWorldHint=open_world)

mcp = FastMCP("ai-code-security-gate")

GATE_API_URL = os.environ.get("GATE_API_URL", "").rstrip("/")


def _header_api_key() -> str:
    """اقرأ المفتاح من ترويسة X-API-Key لطلب HTTP الحالي (إن وجد).

    هذا ما يرسله زر "نسخ كود تثبيت MCP" في المتجر: العميل يضع المفتاح
    كترويسة بدل معامل api_key. بلا طلب HTTP حي (stdio، أو عميل MCP
    داخلي) يرجع "" ويسري الترتيب الاحتياطي المعتاد. لا يرفع استثناءً
    أبداً — get_http_headers نفسها آمنة بلا طلب حي.
    """
    try:
        return get_http_headers(include={"x-api-key"}).get("x-api-key", "") or ""
    except Exception:
        return ""


def _bearer_key_row():
    """حلّل رمز OAuth من ترويسة Authorization: Bearer لطلب HTTP الحالي
    إلى صف المفتاح المرتبط به (gate/oauth.py)، أو None.

    هذه هي الطريقة التي يصل بها HubSpot إلى الأدوات بعد إكمال تدفق
    OAuth 2.1 + PKCE: الرمز غير شفاف ومربوط بمفتاح بوابة واحد، ويُنفق
    من رصيد ذلك المفتاح تماماً مثل X-API-Key. يُستخدم فقط عندما لا
    توجد ترويسة X-API-Key — ترتيب المصادقة الحالي لا يتغير."""
    try:
        auth = get_http_headers(include={"authorization"}).get(
            "authorization", "") or ""
    except Exception:
        return None
    if not auth[:7].lower() == "bearer ":
        return None
    from gate import oauth
    return oauth.resolve_access_token(auth[7:].strip())


def _scan_local(files: list[dict]) -> dict:
    """نفس منطق POST /scan في gate/api.py — بدون HTTP."""
    findings = []
    for f in files:
        # الكاشفات المدمجة + درع MCP (لتكوينات mcp.json تلقائياً)
        findings.extend(mcp_shield.scan_text_full(f["path"], f["content"]))
    decision = decide(findings, load_policy())
    return {
        "verdict": decision["verdict"],
        "counts": decision["counts"],
        "secrets": decision["secrets"],
        "reasons": decision["reasons"],
        "findings": findings,
        "files_scanned": len(files),
    }


def _scan_remote(files: list[dict], api_key: str | None = None) -> dict:
    """حوّل الفحص إلى الـ API الحي — مع تمرير المفتاح (الـ API يتطلبه)."""
    body = json.dumps({"files": files}).encode()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(
        f"{GATE_API_URL}/scan", data=body, headers=headers, method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def _scan(files: list[dict], api_key: str | None = None) -> dict:
    if GATE_API_URL:
        try:
            return _scan_remote(files, api_key)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            pass  # تعذّر الوصول للـ API — ارجع للمحرك المحلي
    return _scan_local(files)


def _billing_line(info: dict) -> str:
    charged = info.get("charged_cents", 0)
    if charged:
        return (f"\n[paid] charged ${charged / 100:.2f} — "
                f"balance ${info['balance_cents'] / 100:.2f} — "
                f"free scans left: {info['free_scans_left']}")
    return (f"\n[free] free scan — free scans left: {info['free_scans_left']} "
            f"(then ${billing.PRICE_PER_SCAN_CENTS / 100:.2f} per scan)")


@mcp.tool(title="Scan Code", annotations=_ann(False))
def scan_code(path: str, content: str, api_key: str | None = None) -> str:
    """Scan one code file before writing, committing, or merging it.

    Args:
        path: File path, e.g. "app.py" — used to pick language-aware rules.
        content: The full file content to scan.
        api_key: Your paid API key (required — or send it as an X-API-Key
            header, or set GATE_API_KEY once).
            Without a key no scan runs. With a key, each scan costs $0.05
            after your first 20 free scans; out of credit returns payment
            instructions (USDC on Base) instead of a scan.

    Returns a verdict line plus JSON: verdict is PASS (safe to ship),
    WARN (passes with a warning), or FAIL (blocked — do not merge or run).
    On FAIL the findings list exactly what is wrong and where.
    """
    key = _header_api_key() or api_key or os.environ.get("GATE_API_KEY", "")
    bearer_row = None
    if not key:
        bearer_row = _bearer_key_row()
    if not key and bearer_row is None:
        return ("🔑 An API key is required to scan — there is no free demo. "
                "Buy a key on the landing page "
                "(https://ai-code-security-gate.onrender.com): send USDC on "
                "Base, submit the transaction hash, and your key appears "
                "instantly. Then pass it as api_key, send it as an X-API-Key "
                "header, or set GATE_API_KEY.")
    row = bearer_row if bearer_row is not None else billing.verify_key(key)
    if row is None:
        return ("❌ Invalid API key. Buy a key on the landing page "
                "(https://ai-code-security-gate.onrender.com) — send USDC on "
                "Base, submit the transaction hash, and your key appears "
                "instantly.")
    try:
        info = billing.charge(row["id"], endpoint="mcp")
    except billing.InsufficientBalance as e:
        return ("💳 Payment required (HTTP 402).\n" + json.dumps(
            billing.payment_instructions(e.balance_cents, e.free_scans_left),
            ensure_ascii=False, indent=2))
    # A Bearer-resolved call has no raw key to forward to a remote API,
    # so it always scans locally (the deployed service does this anyway).
    result = (_scan_local([{"path": path, "content": content}])
              if bearer_row is not None
              else _scan([{"path": path, "content": content}], api_key=key))
    emoji = {"PASS": "✅", "WARN": "⚠️", "FAIL": "🚫"}.get(result["verdict"], "")
    counts = result["counts"]
    headline = (
        f"{emoji} {result['verdict']} — "
        f"Critical: {counts.get('critical', 0)} | "
        f"High: {counts.get('high', 0)} | "
        f"Secrets: {result['secrets']}"
    )
    if result["reasons"]:
        headline += "\n" + "\n".join(f"- {r}" for r in result["reasons"])
    if info is not None:
        headline += _billing_line(info)
    return headline + "\n" + json.dumps(result, ensure_ascii=False, indent=2)


# ---- Agent Tools Suite (gate/tools.py) — نفس الفوترة والمفاتيح ----
# كل أداة تُخصم من رصيد المفتاح بالسنت (بلا فحوصات مجانية) وتُسجَّل في
# tool_usage؛ الضمان بلا رسم استدعاء — عمولته 1% عند التحرير هي السعر.

_KEY_REQUIRED = (
    "🔑 An API key is required — there is no free demo. Buy a key on the "
    "landing page (https://ai-code-security-gate.onrender.com): send USDC on "
    "Base, submit the transaction hash, and your key appears instantly. "
    "Then pass it as api_key, send it as an X-API-Key header, or set "
    "GATE_API_KEY.")
_KEY_INVALID = (
    "❌ Invalid API key. Buy a key on the landing page "
    "(https://ai-code-security-gate.onrender.com) — send USDC on Base, "
    "submit the transaction hash, and your key appears instantly.")


def _mcp_require_key(api_key: str | None):
    """تحقق من مفتاح MCP — يرجع (row, None) أو (None, رسالة خطأ).
    الترتيب: (1) ترويسة X-API-Key لطلب HTTP الحالي، (2) معامل api_key،
    (3) متغير البيئة GATE_API_KEY، (4) رمز OAuth من ترويسة
    Authorization: Bearer (تدفق HubSpot — يُحلّ إلى صف المفتاح
    المرتبط بالرمز). الترتيب (1)-(3) لم يتغير إطلاقاً."""
    key = _header_api_key() or api_key or os.environ.get("GATE_API_KEY", "")
    if key:
        row = billing.verify_key(key)
        if row is None:
            return None, _KEY_INVALID
        return row, None
    row = _bearer_key_row()
    if row is not None:
        return row, None
    return None, _KEY_REQUIRED


def _mcp_charge_tool(row: dict, tool_name: str, cents: int):
    """اخصم أداة من الرصيد المجاني أولاً ثم المدفوع وسجّلها — يرجع
    (info, None) أو (None, رسالة 402). رسالة 402 هنا بصياغة الأدوات
    نفسها (تسمّي الأداة وسعرها والرصيدين) — مثل REST تماماً، لا
    بصياغة الفحص."""
    # Owner decision 2026-12-15: public tools/pipelines free on-site
    # (incl. MCP with a gate key); premium stays paid.
    cents = suite_common.onsite_charge_cents(tool_name, cents)
    try:
        info = billing.charge_tool(row["id"], cents,
                                   endpoint=f"tools/{tool_name}")
    except billing.InsufficientBalance as e:
        return None, ("💳 Payment required (HTTP 402).\n" + json.dumps(
            billing.tool_payment_instructions(
                tool_name, cents, e.balance_cents,
                billing.free_left_cents(row)),
            ensure_ascii=False, indent=2))
    tools.record_usage(row["key_hash"], tool_name, cents)
    return info, None


def _tool_json(payload: dict, info: dict | None = None) -> str:
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if info is not None:
        text += (f"\n[paid] charged ${info['charged_cents'] / 100:.2f} — "
                 f"balance ${info['balance_cents'] / 100:.2f}")
    return text


@mcp.tool(title="Prompt Security & PII Gate", annotations=_ann(False))
def prompt_gate(text: str, api_key: str | None = None) -> str:
    """Redact PII/secrets from a prompt and block prompt-injection phrases.
    Free for direct calls with a gate key. Returns sanitized_text, blocked, matched_phrase.

    Args:
        text: The prompt text to check for PII, secrets, and
            prompt-injection phrases.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "prompt-gate", tools.PRICE_PROMPT_GATE_CENTS)
    if err:
        return err
    return _tool_json(tools.sanitize_prompt(text), info)


@mcp.tool(title="Store Agent Memory", annotations=_ann(False))
def memory_store(project_id: str, memory_content: str,
                 api_key: str | None = None) -> str:
    """Store a memory for a project (isolated per API key). Free for direct calls with a gate key.

    Args:
        project_id: The project this memory belongs to (memories are
            isolated per project and per API key).
        memory_content: The memory text to store for the project.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "memory", tools.PRICE_MEMORY_CENTS)
    if err:
        return err
    saved = tools.memory_store(row["key_hash"], project_id, memory_content)
    return _tool_json({"status": "saved", "memory_id": saved["id"],
                       "project_id": project_id}, info)


@mcp.tool(title="Retrieve Agent Memory", annotations=_ann(False))
def memory_retrieve(project_id: str, query: str | None = None,
                    api_key: str | None = None) -> str:
    """Retrieve a project's memories for this key (newest first, max 20;
    optional keyword filter). Free for direct calls with a gate key.

    Args:
        project_id: The project whose memories to retrieve.
        query: Optional keyword to filter memories (omit to return the
            newest memories).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "memory", tools.PRICE_MEMORY_CENTS)
    if err:
        return err
    memories = tools.memory_retrieve(row["key_hash"], project_id, query=query)
    return _tool_json({"memories": memories, "count": len(memories),
                       "project_id": project_id}, info)


@mcp.tool(title="Create Escrow", annotations=_ann(False))
def escrow_create(agent_id: str, amount_cents: int,
                  api_key: str | None = None) -> str:
    """Create a simulated escrow (Pending) for an agent. Free — no per-call
    fee; the 1% commission on release IS the price. Amounts in cents.

    Args:
        agent_id: The agent this escrow is for (its identifier, e.g. a
            name or ID).
        amount_cents: The escrow amount in US cents (integer).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    try:
        created = tools.escrow_create(row["key_hash"], agent_id, amount_cents)
    except ValueError as e:
        return f"❌ {e}"
    tools.record_usage(row["key_hash"], "escrow", 0)
    return _tool_json({**created, "price_cents": 0})


@mcp.tool(title="Release Escrow", annotations=_ann(False))
def escrow_release(escrow_id: int, api_key: str | None = None) -> str:
    """Release a Pending escrow: records a 1% commission on the released
    amount (the price) and adds a positive reputation point to the agent.
    Simulated — no real funds move.

    Args:
        escrow_id: The numeric ID of the Pending escrow to release.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    try:
        released = tools.escrow_release(row["key_hash"], escrow_id)
    except (LookupError, ValueError) as e:
        return f"❌ {e}"
    tools.record_usage(row["key_hash"], "escrow", released["commission_cents"])
    return _tool_json({**released,
                       "price_cents": released["commission_cents"]})


@mcp.tool(title="Check Media Provenance", annotations=_ann(False, open_world=True))
def media_check(file_url: str, api_key: str | None = None) -> str:
    """Check an image URL for a C2PA/JUMBF signature. Free for direct calls with a gate key. Only C2PA counts as authentic — EXIF alone never does.

    Args:
        file_url: The public URL of the image to check for a C2PA/JUMBF
            signature.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    data, fetch_error = tools.fetch_url_bytes(file_url)
    if fetch_error:
        return f"❌ {fetch_error}"
    info, err = _mcp_charge_tool(row, "media-check", tools.PRICE_MEDIA_CHECK_CENTS)
    if err:
        return err
    return _tool_json(tools.check_media_bytes(data), info)


@mcp.tool(title="Acquire Context Lock", annotations=_ann(False))
def acquire_lock(file_path: str, agent_id: str, ttl_seconds: int = 300,
                 api_key: str | None = None) -> str:
    """Acquire a DB-backed lock on a file path (TTL 1–3600s, default 300).
    Free for direct calls with a gate key. Fails if another agent holds a live lock.

    Args:
        file_path: The file path to lock (shared across agents using this
            key).
        agent_id: The agent acquiring the lock (only this agent can
            release it).
        ttl_seconds: How long the lock lives, in seconds, 1–3600
            (default 300).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "locks", tools.PRICE_LOCK_CENTS)
    if err:
        return err
    result = tools.acquire_lock(row["key_hash"], file_path, agent_id, ttl_seconds)
    return _tool_json(result, info)


@mcp.tool(title="Release Context Lock", annotations=_ann(False))
def release_lock(file_path: str, agent_id: str,
                 api_key: str | None = None) -> str:
    """Release a lock — only the agent holding it can release it.
    Free for direct calls with a gate key.

    Args:
        file_path: The file path whose lock to release.
        agent_id: The agent holding the lock (only the holder can
            release it).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "locks", tools.PRICE_LOCK_CENTS)
    if err:
        return err
    result = tools.release_lock(row["key_hash"], file_path, agent_id)
    return _tool_json(result, info)


@mcp.tool(title="Create Behavior Proof", annotations=_ann(False))
def create_proof(action_details: str, api_key: str | None = None) -> str:
    """Create a hash-chained SHA-256 proof of an agent action (chained to
    the key's previous proof). Free for direct calls with a gate key. Returns proof_hash + timestamp.

    Args:
        action_details: A description of the agent action to record in
            the hash chain.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "proof", tools.PRICE_PROOF_CENTS)
    if err:
        return err
    return _tool_json(tools.append_proof(row["key_hash"], action_details), info)


@mcp.tool(title="Set Agent Budget", annotations=_ann(False, idempotent=True))
def set_budget(agent_id: str, max_limit_cents: int,
               api_key: str | None = None) -> str:
    """Set or update a per-agent spending budget (cents). Free — this is
    configuration, not a metered call.

    Args:
        agent_id: The agent whose spending budget to set.
        max_limit_cents: The maximum spend allowed for the agent, in US
            cents (integer).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    try:
        result = tools.set_budget(row["key_hash"], agent_id, max_limit_cents)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result)


@mcp.tool(title="Check Agent Spending", annotations=_ann(False))
def spend_check(agent_id: str, amount_cents: int, reason: str = "",
                api_key: str | None = None) -> str:
    """Authorize-only spend check against the agent's budget (no recording).
    Free for direct calls with a gate key.

    Args:
        agent_id: The agent whose budget to check.
        amount_cents: The proposed spend in US cents (integer).
        reason: Optional note explaining what the spend is for.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "spend", tools.PRICE_SPEND_CENTS)
    if err:
        return err
    result = tools.authorize_spend(row["key_hash"], agent_id, amount_cents,
                                   record=False)
    return _tool_json(result, info)


@mcp.tool(title="Record Agent Spending", annotations=_ann(False))
def spend_record(agent_id: str, amount_cents: int, reason: str = "",
                 api_key: str | None = None) -> str:
    """Authorize AND record spending against the agent's budget.
    Free for direct calls with a gate key.

    Args:
        agent_id: The agent whose budget to check and record against.
        amount_cents: The spend to record in US cents (integer).
        reason: Optional note explaining what the spend is for.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "spend", tools.PRICE_SPEND_CENTS)
    if err:
        return err
    result = tools.authorize_spend(row["key_hash"], agent_id, amount_cents,
                                   record=True)
    return _tool_json(result, info)


@mcp.tool(title="Scan for Shadow Agents", annotations=_ann(False, open_world=True))
def shadow_scan(log_text: str | None = None, file_url: str | None = None,
                api_key: str | None = None) -> str:
    """Scan logs for unregistered API keys, LLM endpoint calls and unknown
    external hosts. Free for direct calls with a gate key. Give log_text or file_url (exactly one).
    Secret evidence is masked in the findings.

    Args:
        log_text: Log text to scan (provide exactly one of log_text or
            file_url).
        file_url: URL of a log file to fetch and scan (provide exactly
            one of log_text or file_url).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    if bool(log_text) == bool(file_url):
        return "❌ provide exactly one of log_text or file_url"
    if file_url:
        data, fetch_error = tools.fetch_url_bytes(file_url)
        if fetch_error:
            return f"❌ {fetch_error}"
        log_text = data.decode("utf-8", errors="ignore")
    if len(log_text) > tools.MAX_LOG_CHARS:
        return f"❌ log too large: max {tools.MAX_LOG_CHARS // 1024}KB"
    info, err = _mcp_charge_tool(row, "shadow", tools.PRICE_SHADOW_CENTS)
    if err:
        return err
    findings = tools.scan_log_text(log_text)
    return _tool_json({"findings": findings, "findings_count": len(findings)},
                      info)


@mcp.tool(title="Set Brand Palette", annotations=_ann(False, idempotent=True))
def set_brand_palette(colors: list[str], api_key: str | None = None) -> str:
    """Register your company's brand palette (hex colors, e.g. #1A2B3C).
    Free — this is configuration, not a metered call.

    Args:
        colors: Your brand colors as hex strings, e.g. ["#1A2B3C"].
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    try:
        result = tools.set_palette(row["key_hash"], colors)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result)


@mcp.tool(title="Check Brand Colors", annotations=_ann(False))
def brand_check(extracted_colors: list[str], api_key: str | None = None) -> str:
    """Score extracted colors against your registered palette (RGB distance
    <= 30 counts as a match). Free for direct calls with a gate key. Register a palette first with
    set_brand_palette.

    Args:
        extracted_colors: Colors extracted from a design or image, as hex
            strings, to score against your registered palette.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set
        GATE_API_KEY once). Without a key no call runs; out of credit returns
        payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    palette = tools.get_palette(row["key_hash"])
    if palette is None:
        return ("❌ No brand palette registered for this key — call "
                "set_brand_palette first to register your company colors.")
    try:
        for color in extracted_colors:
            tools.parse_hex(color)
    except ValueError as e:
        return f"❌ {e}"
    info, err = _mcp_charge_tool(row, "brand", tools.PRICE_BRAND_CENTS)
    if err:
        return err
    return _tool_json(tools.brand_check(extracted_colors, palette), info)



# Prices for the 30 expansion tools + 5 pipelines, read from the
# TOOL_SPECS / PIPELINE_SPECS maps at import — never hardcoded here,
# so MCP charges cannot drift from the real catalog.
_SUITE_TOOL_PRICES: dict[str, int] = {}
for _suite_mod in (suite_b, suite_c, suite_d, suite_e, suite_f):
    for _spec in _suite_mod.TOOL_SPECS:
        _SUITE_TOOL_PRICES[_spec["id"]] = _spec["price_cents"]
_SUITE_PIPELINE_PRICES: dict[str, int] = {
    spec["id"]: spec["price_cents"] for spec in PIPELINE_SPECS}


# ---- Agent Tools Suite expansion: 30 new tools + 5 pipelines ----
# Explicit @mcp.tool functions (one per spec), following the
# prompt_gate pattern exactly: docstring Args drive inputSchema
# descriptions, prices come from the TOOL_SPECS/PIPELINE_SPECS
# maps at import (never hardcoded), every call charges or writes
# state so annotations are _ann(False) throughout.

@mcp.tool(title="Delegation Chain", annotations=_ann(False))
def delegation_chain(chain: list[str], action: str, api_key: str | None = None) -> str:
    """Validates a chain of delegated agents for an action; fails on cycles, duplicates or chains over 10 hops. Free for direct calls with a gate key.

    Args:
        chain: Ordered list of agent ids in the delegation chain.
        action: The action the final agent in the chain wants to perform.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "delegation-chain", _SUITE_TOOL_PRICES["delegation-chain"])
    if err:
        return err
    payload = {}
    payload["chain"] = chain
    payload["action"] = action
    try:
        result = suite_b.run_tool("delegation-chain", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Identity Source", annotations=_ann(False))
def identity_source(agent_id: str, claims: dict, api_key: str | None = None) -> str:
    """Builds a composite identity hash from an agent id and its claims. Free for direct calls with a gate key.

    Args:
        agent_id: The agent whose identity is being established.
        claims: Key-value claims about the agent, such as its role.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "identity-source", _SUITE_TOOL_PRICES["identity-source"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["claims"] = claims
    try:
        result = suite_b.run_tool("identity-source", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Dynamic Permissions", annotations=_ann(False))
def dynamic_permissions(agent_id: str, resource: str, action: str, policy: dict | None = None, api_key: str | None = None) -> str:
    """Checks an agent action against an allow/deny policy for a resource. Free for direct calls with a gate key.

    Args:
        agent_id: The agent requesting the action.
        resource: The resource the action targets.
        action: The action the agent wants to perform on the resource.
        policy: Optional policy with allow and deny action lists.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "dynamic-permissions", _SUITE_TOOL_PRICES["dynamic-permissions"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["resource"] = resource
    payload["action"] = action
    if policy is not None:
        payload["policy"] = policy
    try:
        result = suite_b.run_tool("dynamic-permissions", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Ephemeral Credentials", annotations=_ann(False))
def ephemeral_credentials(agent_id: str, scope: str, ttl_seconds: int | None = None, api_key: str | None = None) -> str:
    """Issues a one-time short-lived credential, returned once and never stored. Free for direct calls with a gate key.

    Args:
        agent_id: The agent the credential is issued for.
        scope: The scope the credential grants access to.
        ttl_seconds: Lifetime of the credential in seconds, clamped to 60-3600.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "ephemeral-credentials", _SUITE_TOOL_PRICES["ephemeral-credentials"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["scope"] = scope
    if ttl_seconds is not None:
        payload["ttl_seconds"] = ttl_seconds
    try:
        result = suite_b.run_tool("ephemeral-credentials", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Auto Revocation", annotations=_ann(False))
def auto_revocation(agent_id: str, reason: str, revoke_scopes: list[str] | None = None, api_key: str | None = None) -> str:
    """Revokes agent scopes and records the revocation in the hash-chained audit log. Free for direct calls with a gate key.

    Args:
        agent_id: The agent whose scopes are being revoked.
        reason: The reason for the revocation.
        revoke_scopes: Optional list of scopes to revoke.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "auto-revocation", _SUITE_TOOL_PRICES["auto-revocation"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["reason"] = reason
    if revoke_scopes is not None:
        payload["revoke_scopes"] = revoke_scopes
    try:
        result = suite_b.run_tool("auto-revocation", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Agent Passport", annotations=_ann(False))
def passport_issue(agent_id: str, claims: dict, api_key: str | None = None) -> str:
    """Mints a hash-chained, audit-logged passport for an agent from its claims. Free for direct calls with a gate key.

    Args:
        agent_id: The agent the passport is issued for.
        claims: Key-value claims recorded on the passport.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "passport", _SUITE_TOOL_PRICES["passport"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["claims"] = claims
    try:
        result = suite_b.run_tool("passport", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Supply Chain Verifier", annotations=_ann(False))
def supply_chain_verify(dependencies: list[str], known_vulns: list[str] | None = None, api_key: str | None = None) -> str:
    """Checks dependencies against known vulnerabilities and flags floating versions. Free for direct calls with a gate key.

    Args:
        dependencies: Dependencies as name@version strings.
        known_vulns: Known vulnerable dependencies as name@version or name strings.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "supply-chain", _SUITE_TOOL_PRICES["supply-chain"])
    if err:
        return err
    payload = {}
    payload["dependencies"] = dependencies
    if known_vulns is not None:
        payload["known_vulns"] = known_vulns
    try:
        result = suite_c.run_tool("supply-chain", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Version Pinner", annotations=_ann(False))
def version_pinner(dependencies: list[str], api_key: str | None = None) -> str:
    """Pins floating dependency specs to exact versions. Free for direct calls with a gate key.

    Args:
        dependencies: Dependencies as name@version strings.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "version-pinner", _SUITE_TOOL_PRICES["version-pinner"])
    if err:
        return err
    payload = {}
    payload["dependencies"] = dependencies
    try:
        result = suite_c.run_tool("version-pinner", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Poisoned Tool Detector", annotations=_ann(False))
def poisoned_tool_detect(tool_name: str, tool_description: str, tool_code: str | None = None, api_key: str | None = None) -> str:
    """Scans a tool name, description and code for malicious or injection patterns. Free for direct calls with a gate key.

    Args:
        tool_name: Name of the tool to inspect.
        tool_description: Description of the tool to inspect.
        tool_code: Optional source code of the tool to inspect.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "poisoned-tool", _SUITE_TOOL_PRICES["poisoned-tool"])
    if err:
        return err
    payload = {}
    payload["tool_name"] = tool_name
    payload["tool_description"] = tool_description
    if tool_code is not None:
        payload["tool_code"] = tool_code
    try:
        result = suite_c.run_tool("poisoned-tool", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Floating Dependencies Verifier", annotations=_ann(False))
def floating_deps_verify(lockfile_text: str, api_key: str | None = None) -> str:
    """Verifies a lockfile has no floating or unpinned dependencies. Free for direct calls with a gate key.

    Args:
        lockfile_text: Full text of the lockfile to verify.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "floating-deps", _SUITE_TOOL_PRICES["floating-deps"])
    if err:
        return err
    payload = {}
    payload["lockfile_text"] = lockfile_text
    try:
        result = suite_c.run_tool("floating-deps", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="SBOM Pinner", annotations=_ann(False))
def sbom_pinner(components: list[str], output_format: str | None = None, api_key: str | None = None) -> str:
    """Builds a pinned software bill of materials in CycloneDX or SPDX format. Free for direct calls with a gate key.

    Args:
        components: Components as name@version strings.
        output_format: SBOM format, either cyclonedx or spdx.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "sbom", _SUITE_TOOL_PRICES["sbom"])
    if err:
        return err
    payload = {}
    payload["components"] = components
    if output_format is not None:
        payload["output_format"] = output_format
    try:
        result = suite_c.run_tool("sbom", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Ghost Agent Detector", annotations=_ann(False))
def ghost_agent_detect(log_text: str, registered_agents: list[str] | None = None, api_key: str | None = None) -> str:
    """Finds unregistered agent identifiers in logs. Free for direct calls with a gate key.

    Args:
        log_text: Log text to search for agent identifiers.
        registered_agents: Agent identifiers known to be registered.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "ghost-agent", _SUITE_TOOL_PRICES["ghost-agent"])
    if err:
        return err
    payload = {}
    payload["log_text"] = log_text
    if registered_agents is not None:
        payload["registered_agents"] = registered_agents
    try:
        result = suite_c.run_tool("ghost-agent", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Semantic Gateway", annotations=_ann(False))
def semantic_gateway(text: str, blocked_topics: list[str] | None = None, api_key: str | None = None) -> str:
    """Blocks text containing forbidden topics, matched case-insensitively. Free for direct calls with a gate key.

    Args:
        text: The text to check for forbidden topics.
        blocked_topics: Topics that must not appear in the text.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "semantic-gateway", _SUITE_TOOL_PRICES["semantic-gateway"])
    if err:
        return err
    payload = {}
    payload["text"] = text
    if blocked_topics is not None:
        payload["blocked_topics"] = blocked_topics
    try:
        result = suite_d.run_tool("semantic-gateway", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Taint Tracker", annotations=_ann(False))
def taint_tracker(session_id: str, data_source: str, action: str, is_tainted: bool | None = None, api_key: str | None = None) -> str:
    """Labels data sources as tainted or clean per session and checks a session's provenance. Free for direct calls with a gate key.

    Args:
        session_id: The session the data source belongs to.
        data_source: The data source to label or include in the check proof.
        action: Either 'label' to record a taint label or 'check' to inspect the session's labels.
        is_tainted: Whether the data source is tainted; used only with the 'label' action.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "taint-tracker", _SUITE_TOOL_PRICES["taint-tracker"])
    if err:
        return err
    payload = {}
    payload["session_id"] = session_id
    payload["data_source"] = data_source
    payload["action"] = action
    if is_tainted is not None:
        payload["is_tainted"] = is_tainted
    try:
        result = suite_d.run_tool("taint-tracker", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Context Guard", annotations=_ann(False))
def context_guard(session_id: str, content: str, api_key: str | None = None) -> str:
    """Checks session taint and sanitizes content, blocking prompt injection and redacting secrets. Free for direct calls with a gate key.

    Args:
        session_id: The session whose taint labels are checked.
        content: The content to sanitize and guard.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "context-guard", _SUITE_TOOL_PRICES["context-guard"])
    if err:
        return err
    payload = {}
    payload["session_id"] = session_id
    payload["content"] = content
    try:
        result = suite_d.run_tool("context-guard", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Actions Guard", annotations=_ann(False))
def actions_guard(agent_id: str, actions: list[str], max_actions: int | None = None, window_minutes: int | None = None, api_key: str | None = None) -> str:
    """Limits the number of actions in a single batch against a per-window cap. Free for direct calls with a gate key.

    Args:
        agent_id: The agent whose batch of actions is guarded.
        actions: The actions in this batch.
        max_actions: Maximum actions allowed per window (default 10, clamped to 1-1000).
        window_minutes: Window length in minutes (default 60, clamped to 1-1440).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "actions-guard", _SUITE_TOOL_PRICES["actions-guard"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["actions"] = actions
    if max_actions is not None:
        payload["max_actions"] = max_actions
    if window_minutes is not None:
        payload["window_minutes"] = window_minutes
    try:
        result = suite_d.run_tool("actions-guard", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Drift Detector", annotations=_ann(False))
def drift_detector(baseline: str, current: str, api_key: str | None = None) -> str:
    """Measures Jaccard similarity between a baseline and current text to detect drift. Free for direct calls with a gate key.

    Args:
        baseline: The baseline text to compare against.
        current: The current text to compare with the baseline.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "drift-detector", _SUITE_TOOL_PRICES["drift-detector"])
    if err:
        return err
    payload = {}
    payload["baseline"] = baseline
    payload["current"] = current
    try:
        result = suite_d.run_tool("drift-detector", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Tools Orchestrator", annotations=_ann(False))
def tools_orchestrator(steps: list[str], goal: str | None = None, api_key: str | None = None) -> str:
    """Builds an ordered execution plan and total price for a list of tools without executing them. Free for direct calls with a gate key.

    Args:
        steps: Ordered list of tool ids to plan.
        goal: Optional goal the plan is built for.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "orchestrator", _SUITE_TOOL_PRICES["orchestrator"])
    if err:
        return err
    payload = {}
    payload["steps"] = steps
    if goal is not None:
        payload["goal"] = goal
    try:
        result = suite_d.run_tool("orchestrator", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Bottleneck Analyzer", annotations=_ann(False))
def bottleneck_analyzer(timings: list[dict], api_key: str | None = None) -> str:
    """Finds the slowest step in a list of timings and its share of total time. Free for direct calls with a gate key.

    Args:
        timings: List of {'step': name, 'ms': duration} entries.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "bottleneck", _SUITE_TOOL_PRICES["bottleneck"])
    if err:
        return err
    payload = {}
    payload["timings"] = timings
    try:
        result = suite_d.run_tool("bottleneck", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="EU AI Act Logger", annotations=_ann(False))
def eu_ai_act_log(agent_id: str, action: str, risk_class: str, api_key: str | None = None) -> str:
    """Logs an agent action against its EU AI Act risk class and flags prohibited or high-risk use. Free for direct calls with a gate key.

    Args:
        agent_id: The id of the agent performing the action.
        action: A short description of the action being logged.
        risk_class: The EU AI Act risk class: minimal, limited, high or unacceptable.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "eu-ai-act-log", _SUITE_TOOL_PRICES["eu-ai-act-log"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["action"] = action
    payload["risk_class"] = risk_class
    try:
        result = suite_e.run_tool("eu-ai-act-log", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="ACP Compliance Checker", annotations=_ann(False))
def acp_compliance(manifest: dict, api_key: str | None = None) -> str:
    """Validates an Agent Communication Protocol manifest against its required fields. Free for direct calls with a gate key.

    Args:
        manifest: The Agent Communication Protocol manifest to validate.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "acp-compliance", _SUITE_TOOL_PRICES["acp-compliance"])
    if err:
        return err
    payload = {}
    payload["manifest"] = manifest
    try:
        result = suite_e.run_tool("acp-compliance", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Commerce Compliance Checker", annotations=_ann(False))
def commerce_compliance(transaction: dict, api_key: str | None = None) -> str:
    """Checks a transaction amount, currency and region against sanctions and review thresholds. Free for direct calls with a gate key.

    Args:
        transaction: The transaction to check, with amount_cents, currency and region.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "commerce-compliance", _SUITE_TOOL_PRICES["commerce-compliance"])
    if err:
        return err
    payload = {}
    payload["transaction"] = transaction
    try:
        result = suite_e.run_tool("commerce-compliance", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Secrets Redaction", annotations=_ann(False))
def secrets_redaction(text: str, api_key: str | None = None) -> str:
    """Redacts secrets and PII from text and blocks prompt-injection phrases before storage. Free for direct calls with a gate key.

    Args:
        text: The text to redact secrets and PII from.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "secrets-redaction", _SUITE_TOOL_PRICES["secrets-redaction"])
    if err:
        return err
    payload = {}
    payload["text"] = text
    try:
        result = suite_e.run_tool("secrets-redaction", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Tools Recommender", annotations=_ann(False))
def tools_recommender(task_description: str, api_key: str | None = None) -> str:
    """Recommends the best tools for a task from keyword matches across all 41 tools. Free for direct calls with a gate key.

    Args:
        task_description: A plain-language description of the task to recommend tools for.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "tools-recommender", _SUITE_TOOL_PRICES["tools-recommender"])
    if err:
        return err
    payload = {}
    payload["task_description"] = task_description
    try:
        result = suite_e.run_tool("tools-recommender", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Root Cause Analyzer", annotations=_ann(False))
def root_cause_analyze(incident_text: str, logs: str | None = None, api_key: str | None = None) -> str:
    """Extracts error signatures from incident text and logs and ranks the likely causes. Free for direct calls with a gate key.

    Args:
        incident_text: The incident report text to analyze.
        logs: Optional log text to include in the analysis.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "root-cause", _SUITE_TOOL_PRICES["root-cause"])
    if err:
        return err
    payload = {}
    payload["incident_text"] = incident_text
    if logs is not None:
        payload["logs"] = logs
    try:
        result = suite_f.run_tool("root-cause", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Attack Simulator", annotations=_ann(False))
def attack_simulator(target_description: str, attack_type: str, api_key: str | None = None) -> str:
    """Generates a SIMULATED attack scenario in text only — no request is sent and the target is never touched. Free for direct calls with a gate key.

    Args:
        target_description: A text description of the target system.
        attack_type: The attack type: prompt-injection, secret-leak, dos or privilege-escalation.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "attack-simulator", _SUITE_TOOL_PRICES["attack-simulator"])
    if err:
        return err
    payload = {}
    payload["target_description"] = target_description
    payload["attack_type"] = attack_type
    try:
        result = suite_f.run_tool("attack-simulator", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Red Team Coordinator", annotations=_ann(False))
def red_team_coordinate(objective: str, rounds: int | None = None, api_key: str | None = None) -> str:
    """Produces a SIMULATED red-team coordination plan — a plan only, no attack is executed. Free for direct calls with a gate key.

    Args:
        objective: The red-team exercise objective to plan for.
        rounds: Number of plan rounds, from 1 to 5 (default 3).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "red-team", _SUITE_TOOL_PRICES["red-team"])
    if err:
        return err
    payload = {}
    payload["objective"] = objective
    if rounds is not None:
        payload["rounds"] = rounds
    try:
        result = suite_f.run_tool("red-team", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Log Redactor", annotations=_ann(False))
def log_redactor(log_text: str, api_key: str | None = None) -> str:
    """Redacts secrets and PII from a log; blocks logs that contain a prompt-injection phrase. Free for direct calls with a gate key.

    Args:
        log_text: The log text to redact secrets and PII from.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "log-redactor", _SUITE_TOOL_PRICES["log-redactor"])
    if err:
        return err
    payload = {}
    payload["log_text"] = log_text
    try:
        result = suite_f.run_tool("log-redactor", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Intent Evaluator", annotations=_ann(False))
def intent_evaluator(action_description: str, declared_intent: str, api_key: str | None = None) -> str:
    """Compares an agent action against its declared intent by token overlap and flags dangerous verbs. Free for direct calls with a gate key.

    Args:
        action_description: A text description of the action the agent took.
        declared_intent: The intent the agent declared before acting.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "intent-evaluator", _SUITE_TOOL_PRICES["intent-evaluator"])
    if err:
        return err
    payload = {}
    payload["action_description"] = action_description
    payload["declared_intent"] = declared_intent
    try:
        result = suite_f.run_tool("intent-evaluator", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Payment Simulator", annotations=_ann(False))
def payment_simulator(amount_cents: int, currency: str | None = None, scenario: str | None = None, api_key: str | None = None) -> str:
    """Simulates a payment outcome (SIMULATED — no real funds move and no on-chain transaction is made). Free for direct calls with a gate key.

    Args:
        amount_cents: The simulated payment amount in cents.
        currency: The simulated payment currency (default USDC).
        scenario: The simulated outcome: success, insufficient, duplicate or network-error (default success).
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "payment-simulator", _SUITE_TOOL_PRICES["payment-simulator"])
    if err:
        return err
    payload = {}
    payload["amount_cents"] = amount_cents
    if currency is not None:
        payload["currency"] = currency
    if scenario is not None:
        payload["scenario"] = scenario
    try:
        result = suite_f.run_tool("payment-simulator", row["key_hash"], payload)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Zero-Trust Pipeline", annotations=_ann(False))
def pipeline_zero_trust(chain: list[str], action: str, agent_id: str, claims: dict, resource: str, policy: dict | None = None, fail_fast: bool = True, api_key: str | None = None) -> str:
    """Validates the delegation chain, establishes the agent identity and checks the action against the resource policy, in that order. Price 8 cents (delegation-chain 3 + identity-source 2 + dynamic-permissions 3). Free for direct calls with a gate key.

    Args:
        chain: Ordered list of agent ids in the delegation chain.
        action: The action the final agent in the chain wants to perform.
        agent_id: The agent whose identity is established and whose action is checked.
        claims: Key-value claims about the agent, such as its role.
        resource: The resource the action targets.
        policy: Optional policy with allow and deny action lists.
        fail_fast: Stop the pipeline at the first FAIL step when true; run all steps and collect every finding when false.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "pipeline-zero-trust", _SUITE_PIPELINE_PRICES["pipeline-zero-trust"])
    if err:
        return err
    payload = {}
    payload["chain"] = chain
    payload["action"] = action
    payload["agent_id"] = agent_id
    payload["claims"] = claims
    payload["resource"] = resource
    if policy is not None:
        payload["policy"] = policy
    try:
        result = run_pipeline("pipeline-zero-trust", row["key_hash"], payload, fail_fast)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Supply Chain Pipeline", annotations=_ann(False))
def pipeline_supply_chain(dependencies: list[str], tool_name: str, tool_description: str, known_vulns: list[str] | None = None, tool_code: str | None = None, fail_fast: bool = True, api_key: str | None = None) -> str:
    """Verifies dependencies against known vulnerabilities, pins their versions and scans the tool definition for poisoning, in that order. Price 12 cents (supply-chain 5 + version-pinner 2 + poisoned-tool 5). Free for direct calls with a gate key.

    Args:
        dependencies: Dependencies as name@version strings.
        known_vulns: Known vulnerable dependencies as name@version or name strings.
        tool_name: Name of the tool to inspect for poisoning.
        tool_description: Description of the tool to inspect for poisoning.
        tool_code: Optional source code of the tool to inspect for poisoning.
        fail_fast: Stop the pipeline at the first FAIL step when true; run all steps and collect every finding when false.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "pipeline-supply-chain", _SUITE_PIPELINE_PRICES["pipeline-supply-chain"])
    if err:
        return err
    payload = {}
    payload["dependencies"] = dependencies
    if known_vulns is not None:
        payload["known_vulns"] = known_vulns
    payload["tool_name"] = tool_name
    payload["tool_description"] = tool_description
    if tool_code is not None:
        payload["tool_code"] = tool_code
    try:
        result = run_pipeline("pipeline-supply-chain", row["key_hash"], payload, fail_fast)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Contextual Firewall Pipeline", annotations=_ann(False))
def pipeline_contextual_firewall(text: str, session_id: str, data_source: str, agent_id: str, actions: list[str], blocked_topics: list[str] | None = None, max_actions: int | None = None, fail_fast: bool = True, api_key: str | None = None) -> str:
    """Blocks forbidden topics in the text, checks the session's taint labels and guards the batch of actions against its limit, in that order. Price 6 cents (semantic-gateway 2 + taint-tracker 2 + actions-guard 2). Free for direct calls with a gate key.

    Args:
        text: The text to check for forbidden topics.
        blocked_topics: Topics that must not appear in the text.
        session_id: The session whose taint labels are checked.
        data_source: The data source whose taint status is checked in the session.
        agent_id: The agent whose batch of actions is guarded.
        actions: The actions in this batch.
        max_actions: Maximum actions allowed per window (default 10).
        fail_fast: Stop the pipeline at the first FAIL step when true; run all steps and collect every finding when false.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "pipeline-contextual-firewall", _SUITE_PIPELINE_PRICES["pipeline-contextual-firewall"])
    if err:
        return err
    payload = {}
    payload["text"] = text
    if blocked_topics is not None:
        payload["blocked_topics"] = blocked_topics
    payload["session_id"] = session_id
    payload["data_source"] = data_source
    payload["agent_id"] = agent_id
    payload["actions"] = actions
    if max_actions is not None:
        payload["max_actions"] = max_actions
    try:
        result = run_pipeline("pipeline-contextual-firewall", row["key_hash"], payload, fail_fast)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Compliance Pipeline", annotations=_ann(False))
def pipeline_compliance(agent_id: str, action: str, risk_class: str, action_details: str, text: str, fail_fast: bool = True, api_key: str | None = None) -> str:
    """Logs the action under the EU AI Act, mints a hash-chained behavior proof and redacts secrets and PII from the text, in that order. Price 5 cents (eu-ai-act-log 2 + proof 2 + secrets-redaction 1). Free for direct calls with a gate key.

    Args:
        agent_id: The agent performing the logged action.
        action: A short description of the action being logged.
        risk_class: The EU AI Act risk class: minimal, limited, high or unacceptable.
        action_details: Details of the action the behavior proof is minted for.
        text: The text to redact secrets and PII from.
        fail_fast: Stop the pipeline at the first FAIL step when true; run all steps and collect every finding when false.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "pipeline-compliance", _SUITE_PIPELINE_PRICES["pipeline-compliance"])
    if err:
        return err
    payload = {}
    payload["agent_id"] = agent_id
    payload["action"] = action
    payload["risk_class"] = risk_class
    payload["action_details"] = action_details
    payload["text"] = text
    try:
        result = run_pipeline("pipeline-compliance", row["key_hash"], payload, fail_fast)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


@mcp.tool(title="Red Team Pipeline", annotations=_ann(False))
def pipeline_red_team(target_description: str, attack_type: str, objective: str, action_description: str, declared_intent: str, rounds: int | None = None, fail_fast: bool = True, api_key: str | None = None) -> str:
    """SIMULATED: generates an attack scenario for the target, builds a red-team coordination plan for the objective and evaluates the action against its declared intent, in that order. Price 13 cents (attack-simulator 5 + red-team 5 + intent-evaluator 3). Free for direct calls with a gate key.

    Args:
        target_description: A text description of the target system.
        attack_type: The attack type: prompt-injection, secret-leak, dos or privilege-escalation.
        objective: The red-team exercise objective to plan for.
        rounds: Number of plan rounds, from 1 to 5 (default 3).
        action_description: A text description of the action the agent took.
        declared_intent: The intent the agent declared before acting.
        fail_fast: Stop the pipeline at the first FAIL step when true; run all steps and collect every finding when false.
        api_key: Your paid API key (required — or send it as an X-API-Key header, or set GATE_API_KEY once). Without a key no call runs; out of credit returns payment instructions (USDC on Base) instead of a result.
    """
    row, err = _mcp_require_key(api_key)
    if err:
        return err
    info, err = _mcp_charge_tool(row, "pipeline-red-team", _SUITE_PIPELINE_PRICES["pipeline-red-team"])
    if err:
        return err
    payload = {}
    payload["target_description"] = target_description
    payload["attack_type"] = attack_type
    payload["objective"] = objective
    if rounds is not None:
        payload["rounds"] = rounds
    payload["action_description"] = action_description
    payload["declared_intent"] = declared_intent
    try:
        result = run_pipeline("pipeline-red-team", row["key_hash"], payload, fail_fast)
    except ValueError as e:
        return f"❌ {e}"
    return _tool_json(result, info)


# ---- Premium (closed-source) tools — open core ----
# The private `premium` package is installed only on the hosted service.
# When present, its tools register here as real MCP tools with the same
# billing and the same standardized output as the hand-written tools
# above; when absent this whole block is a no-op and the 51 public MCP
# tools are untouched. Premium tools are built dynamically (one function
# per spec, with a real signature so FastMCP builds a correct
# inputSchema with every argument described) instead of hand-writing
# one function per tool — the premium set is not known at this repo's
# authoring time.

_PREMIUM_TYPE_MAP = {"string": str, "integer": int, "boolean": bool,
                     "list": list, "object": dict}
_PREMIUM_MCP_REGISTERED: set = set()


def _make_premium_mcp_tool(spec: dict, premium):
    """Build one MCP tool function from a premium spec.

    The returned function has a real signature (__signature__ +
    __annotations__) so FastMCP builds a correct inputSchema, and a
    docstring with an Args: section so every argument carries a
    description. Its body follows the hand-written tools exactly:
    require key → charge → run → JSON."""
    params = []
    annotations = {}
    doc_args = []
    for param in spec["params"]:
        base = param["type"].split("[", 1)[0]
        py_type = _PREMIUM_TYPE_MAP.get(base, str)
        annotations[param["name"]] = py_type
        default = Parameter.empty if param["required"] else None
        params.append(Parameter(param["name"], Parameter.POSITIONAL_OR_KEYWORD,
                                default=default, annotation=py_type))
        doc_args.append(f"        {param['name']}: {param['description']}")
    params.append(Parameter("api_key", Parameter.POSITIONAL_OR_KEYWORD,
                            default=None, annotation=str | None))
    annotations["api_key"] = str | None
    doc_args.append(
        "        api_key: Your paid API key (required — or send it as an "
        "X-API-Key header, or set GATE_API_KEY once). Without a key no "
        "call runs; out of credit returns payment instructions (USDC on "
        "Base) instead of a result.")
    price = spec["price_cents"]
    doc = (f"{spec['description']} Costs {price}¢ per call.\n\n"
           "    Args:\n" + "\n".join(doc_args) + "\n    ")

    def _handler(_premium=premium, **kwargs):
        api_key = kwargs.pop("api_key", None)
        row, err = _mcp_require_key(api_key)
        if err:
            return err
        info, err = _mcp_charge_tool(row, spec["id"], price)
        if err:
            return err
        try:
            result = _premium.run_tool(spec["id"], row["key_hash"],
                                       dict(kwargs))
        except ValueError as e:
            return f"❌ {e}"
        return _tool_json(result, info)

    _handler.__signature__ = inspect.Signature(params)
    _handler.__annotations__ = annotations
    _handler.__name__ = spec["mcp_name"]
    _handler.__doc__ = doc
    return _handler


def _register_premium_mcp_tools() -> None:
    """Register premium MCP tools, if the private package is installed.
    Idempotent — already-registered tool ids are skipped."""
    premium = suite_common.load_premium_tools()
    if premium is None:
        return
    for spec in premium.TOOL_SPECS:
        if spec["id"] in _PREMIUM_MCP_REGISTERED:
            continue
        _PREMIUM_MCP_REGISTERED.add(spec["id"])
        mcp.tool(title=spec["title"], annotations=_ann(False))(
            _make_premium_mcp_tool(spec, premium))


_register_premium_mcp_tools()


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Code Security Gate — MCP server")
    parser.add_argument("--http", action="store_true",
                        help="serve over streamable HTTP instead of stdio")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    if args.http:
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()  # stdio


if __name__ == "__main__":
    main()
