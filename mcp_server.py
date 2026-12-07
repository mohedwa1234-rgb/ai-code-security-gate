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
import json
import os
import urllib.error
import urllib.request

from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers

from gate import billing, detectors, mcp_shield, tools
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
    """اخصم أداة من الرصيد وسجّلها — يرجع (info, None) أو (None, رسالة 402).
    رسالة 402 هنا بصياغة الأدوات نفسها (تسمّي الأداة وسعرها، بلا ذكر
    للفحوصات المجانية) — مثل REST تماماً، لا بصياغة الفحص."""
    try:
        info = billing.charge_cents(row["id"], cents,
                                    endpoint=f"tools/{tool_name}")
    except billing.InsufficientBalance as e:
        return None, ("💳 Payment required (HTTP 402).\n" + json.dumps(
            billing.tool_payment_instructions(tool_name, cents,
                                              e.balance_cents),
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
    Costs 1¢ per check. Returns sanitized_text, blocked, matched_phrase.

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
    """Store a memory for a project (isolated per API key). Costs 2¢.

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
    optional keyword filter). Costs 2¢.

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
    """Check an image URL for a C2PA/JUMBF signature. Costs 5¢ on a
    successful fetch. Only C2PA counts as authentic — EXIF alone never does.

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
    Costs 1¢ per attempt. Fails if another agent holds a live lock.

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
    Costs 1¢ per attempt.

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
    the key's previous proof). Costs 2¢. Returns proof_hash + timestamp.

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
    Costs 1¢ per attempt.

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
    Costs 1¢ per attempt.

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
    external hosts. Costs 10¢. Give log_text or file_url (exactly one).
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
    <= 30 counts as a match). Costs 2¢. Register a palette first with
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
