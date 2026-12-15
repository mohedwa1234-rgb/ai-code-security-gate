"""Tests for the interactive tools STORE at GET /tools (HTML catalog).

The store is presentation only: the JSON catalog must carry all 41 tools
+ 5 pipelines, and the HTML must carry all 41 tool cards + 5 pipeline
cards, all 46 modals, the copy-config buttons, the MCP server URL, the
search box and every price.
"""
import json
import re
import shutil
import subprocess
import tempfile

import pytest
from fastapi.testclient import TestClient

from gate import store as store_module

WALLET = "0x1111111111111111111111111111111111111111"

TOOL_IDS = ["prompt-gate", "memory", "escrow", "media-check", "locks",
            "proof", "spend", "shadow", "brand"]

# The 30 expansion tools (Groups B–F), in catalog order.
NEW_TOOL_IDS = ["delegation-chain", "identity-source",
                "dynamic-permissions", "ephemeral-credentials",
                "auto-revocation", "passport",
                "supply-chain", "version-pinner", "poisoned-tool",
                "floating-deps", "sbom", "ghost-agent",
                "semantic-gateway", "taint-tracker", "context-guard",
                "actions-guard", "drift-detector", "orchestrator",
                "bottleneck",
                "eu-ai-act-log", "acp-compliance", "commerce-compliance",
                "secrets-redaction", "tools-recommender",
                "root-cause", "attack-simulator", "red-team",
                "log-redactor", "intent-evaluator", "payment-simulator"]

ALL_TOOL_IDS = TOOL_IDS + NEW_TOOL_IDS + ["scan", "fix"]

PIPELINE_IDS = ["pipeline-zero-trust", "pipeline-supply-chain",
                "pipeline-contextual-firewall", "pipeline-compliance",
                "pipeline-red-team"]

ALL_STORE_IDS = ALL_TOOL_IDS + PIPELINE_IDS

MCP_TOOLS = ["prompt_gate", "memory_store", "memory_retrieve",
             "escrow_create", "escrow_release", "media_check",
             "acquire_lock", "release_lock", "create_proof", "spend_check",
             "spend_record", "set_budget", "shadow_scan", "brand_check",
             "set_brand_palette",
             "scan_code",
             "delegation_chain", "identity_source", "dynamic_permissions",
             "ephemeral_credentials", "auto_revocation", "passport_issue",
             "supply_chain_verify", "version_pinner", "poisoned_tool_detect",
             "floating_deps_verify", "sbom_pinner", "ghost_agent_detect",
             "semantic_gateway", "taint_tracker", "context_guard",
             "actions_guard", "drift_detector", "tools_orchestrator",
             "bottleneck_analyzer",
             "eu_ai_act_log", "acp_compliance", "commerce_compliance",
             "secrets_redaction", "tools_recommender",
             "root_cause_analyze", "attack_simulator", "red_team_coordinate",
             "log_redactor", "intent_evaluator", "payment_simulator",
             "pipeline_zero_trust", "pipeline_supply_chain",
             "pipeline_contextual_firewall", "pipeline_compliance",
             "pipeline_red_team"]

MCP_URL = "https://ai-code-security-gate.onrender.com/mcp"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _html(client):
    r = client.get("/tools",
                   headers={"Accept": "text/html,application/xhtml+xml"})
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    return r.text


# ---------------------------------------------------------------------------
# JSON catalog unchanged
# ---------------------------------------------------------------------------

def test_tools_json_shape_unchanged(client):
    for headers in ({}, {"Accept": "application/json"}):
        r = client.get("/tools", headers=headers)
        assert r.status_code == 200
        assert "application/json" in r.headers["content-type"]
        body = r.json()
        assert set(body) == {"tools", "pipelines", "currency", "auth",
                             "pricing_note", "usage_endpoint"}
        assert len(body["tools"]) == 41
        assert len(body["pipelines"]) == 5
        assert [t["id"] for t in body["tools"]] == ALL_TOOL_IDS
        assert [p["id"] for p in body["pipelines"]] == PIPELINE_IDS
        for t in body["tools"]:
            assert set(t) == {"id", "endpoint", "name_en", "name_ar",
                              "price_cents", "description", "description_ar",
                              "free", "onsite_price_cents"}
            assert t["description_ar"] and t["description_ar"] != t["description"]
        for tool_id in TOOL_IDS:
            t = next(x for x in body["tools"] if x["id"] == tool_id)
            assert t["endpoint"] == "POST /tools/" + tool_id
        for tool_id in NEW_TOOL_IDS:
            t = next(x for x in body["tools"] if x["id"] == tool_id)
            assert t["endpoint"] == "POST /api/v1/tools/" + tool_id
        assert next(x for x in body["tools"]
                    if x["id"] == "scan")["endpoint"] == "POST /scan"
        assert next(x for x in body["tools"]
                    if x["id"] == "fix")["endpoint"] == "POST /scan/batch/fix"
        prices = {t["id"]: t["price_cents"] for t in body["tools"]}
        assert prices == {"prompt-gate": 1, "memory": 2, "escrow": 0,
                          "media-check": 5, "locks": 1, "proof": 2,
                          "spend": 1, "shadow": 10, "brand": 2,
                          "delegation-chain": 3, "identity-source": 2,
                          "dynamic-permissions": 3,
                          "ephemeral-credentials": 2, "auto-revocation": 3,
                          "passport": 2, "supply-chain": 5,
                          "version-pinner": 2, "poisoned-tool": 5,
                          "floating-deps": 3, "sbom": 3, "ghost-agent": 10,
                          "semantic-gateway": 2, "taint-tracker": 2,
                          "context-guard": 2, "actions-guard": 2,
                          "drift-detector": 5, "orchestrator": 5,
                          "bottleneck": 3, "eu-ai-act-log": 2,
                          "acp-compliance": 3, "commerce-compliance": 3,
                          "secrets-redaction": 1, "tools-recommender": 2,
                          "root-cause": 5, "attack-simulator": 5,
                          "red-team": 5, "log-redactor": 1,
                          "intent-evaluator": 3, "payment-simulator": 2,
                          "scan": 5, "fix": 25}
        pipe_prices = {p["id"]: p["price_cents"] for p in body["pipelines"]}
        assert pipe_prices == {"pipeline-zero-trust": 8,
                               "pipeline-supply-chain": 12,
                               "pipeline-contextual-firewall": 6,
                               "pipeline-compliance": 5,
                               "pipeline-red-team": 13}


# ---------------------------------------------------------------------------
# Store page: cards, modals, copy, search, key, prices
# ---------------------------------------------------------------------------

def test_store_has_card_per_tool(client):
    text = _html(client)
    for tool_id in ALL_STORE_IDS:
        assert f'data-tool="{tool_id}"' in text, tool_id
    # Every tool now has a try-it box on the landing page (the 9 original
    # hand-written boxes plus the generated boxes for the 30 new tools,
    # the 5 pipelines, scan and fix), so every card links to one.
    for tool_id in ALL_STORE_IDS:
        assert f'href="/#tool-{tool_id}"' in text, tool_id
    assert text.count('class="card"') == 46
    # The pipelines get their own section.
    assert "خطوط الأنابيب" in text
    assert "Pipelines" in text
    # The store points at the merge section on the landing page.
    assert "/#mergeSection" in text


def test_store_has_modal_per_tool_with_three_steps(client):
    text = _html(client)
    for tool_id in ALL_STORE_IDS:
        assert f'id="modal-{tool_id}"' in text, tool_id
        modal = re.search(r'id="modal-%s".*?</div>\s*</div>' % tool_id,
                          text, re.S)
        assert modal, tool_id
        assert modal.group(0).count("<li") == 3, tool_id
        assert modal.group(0).count('data-tool-step=') == 3, tool_id


def test_store_copy_config_buttons_and_mcp_url(client):
    text = _html(client)
    assert text.count("copyMcpConfig(this)") == 46
    # Buttons, not the i18n data blob (which also carries the string once).
    assert text.count(">نسخ كود التثبيت</button>") == 46
    assert MCP_URL in text
    assert "YOUR_API_KEY" in text
    assert "تم النسخ" in text
    for mcp_tool in MCP_TOOLS:
        assert mcp_tool in text, mcp_tool


def test_store_search_box_and_key_field(client):
    text = _html(client)
    assert 'id="storeSearch"' in text
    assert "filterCards()" in text
    assert 'id="noResults"' in text
    assert 'id="storeKey"' in text
    assert "gate-api-key" in text
    assert "localStorage" in text


def test_store_prices_match_catalog(client):
    text = _html(client)
    for t in list(store_module.UNIFIED_CATALOG) + list(
            store_module.PIPELINE_CATALOG):
        if t["price_cents"] == 0:
            assert "عمولة 1%" in text
        elif t.get("free"):
            assert "مجاني" in text, t["id"]
        else:
            assert "%d¢" % t["price_cents"] in text, t["id"]
    # scan/fix stay paid on the store page
    assert "5¢" in text and "25¢" in text
    # Every tool + pipeline name (ar + en) and endpoint is on the page
    # (English names are HTML-escaped, e.g. & -> &amp;).
    import html as _html_mod
    for t in list(store_module.UNIFIED_CATALOG) + list(
            store_module.PIPELINE_CATALOG):
        assert t["name_ar"] in text, t["id"]
        assert _html_mod.escape(t["name_en"]) in text, t["id"]
        assert t["endpoint"] in text, t["id"]


def test_store_buy_strip_and_links(client):
    text = _html(client)
    assert "كيف تحصل على مفتاح؟" in text
    assert 'href="/#buyForm"' in text
    assert "USDC" in text and "Base" in text
    assert "التفاصيل والتجربة" in text
    # Buttons, not the i18n data blob (which also carries the string once).
    assert text.count(">التفاصيل والتجربة</button>") == 46


def test_store_js_parses(client):
    """The page script must be valid JS (guards the old '\\n' bug)."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    text = _html(client)
    scripts = re.findall(r"<script>(.*?)</script>", text, re.S)
    assert len(scripts) == 1
    with tempfile.NamedTemporaryFile("w", suffix=".js",
                                     delete=False) as fh:
        fh.write(scripts[0])
        path = fh.name
    r = subprocess.run([node, "--check", path], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stderr


# ---------------------------------------------------------------------------
# Language toggle (ar/en, one click, persisted in localStorage)
# ---------------------------------------------------------------------------

def _store_data_json(text):
    """Parse the inline STORE_DATA blob (single i18n data source)."""
    start = text.index("var STORE_DATA = ") + len("var STORE_DATA = ")
    data, _ = json.JSONDecoder().raw_decode(text[start:])
    return data


def _store_ui_json(text):
    start = text.index("var STORE_UI = ") + len("var STORE_UI = ")
    data, _ = json.JSONDecoder().raw_decode(text[start:])
    return data


def test_store_language_toggle_present(client):
    text = _html(client)
    assert 'id="storeLangBtn"' in text
    assert 'onclick="toggleStoreLang()"' in text
    assert "English 🌐" in text  # default (Arabic) label
    assert "function toggleStoreLang()" in text
    assert "function applyStoreLang()" in text
    assert "localStorage.getItem('store-lang'" in text
    assert "localStorage.setItem('store-lang'" in text
    assert "document.documentElement.dir" in text
    assert "document.documentElement.lang" in text
    # The toggle never touches the API key: the key field + loader are intact.
    assert 'id="storeKey"' in text
    assert "loadStoreKey()" in text
    assert "gate-api-key" in text


def test_store_i18n_data_complete(client):
    """Every tool + pipeline has ar+en problem, 3 ar+en steps, price and badge."""
    text = _html(client)
    data = _store_data_json(text)
    assert sorted(data) == sorted(ALL_STORE_IDS)
    endpoints = {t["id"]: t["endpoint"]
                 for t in list(store_module.UNIFIED_CATALOG)
                 + list(store_module.PIPELINE_CATALOG)}
    for tool_id in ALL_STORE_IDS:
        d = data[tool_id]
        assert d["icon"] and d["endpoint"] == endpoints[tool_id]
        for key in ("name_ar", "name_en", "problem_ar", "problem_en",
                    "price_ar", "price_en", "badge_ar", "badge_en"):
            assert d[key], (tool_id, key)
        assert d["problem_en"] != d["problem_ar"], tool_id
        assert len(d["steps_ar"]) == 3 and len(d["steps_en"]) == 3, tool_id
        for step in d["steps_ar"] + d["steps_en"]:
            assert step, tool_id
    ui = _store_ui_json(text)
    assert sorted(ui) == ["ar", "en"]
    keys = {"title", "subtitle", "pipelinesTitle", "pipelinesSubtitle",
            "homeLink", "keyLabel", "keyHint",
            "searchPh", "noResults", "detailsBtn", "tryNow", "problemH",
            "howH", "pricingH", "mcpH", "mcpToolsLabel", "copyBtn", "copied",
            "mcpHint", "playLink", "buyTitle", "buyStep1", "buyStep2",
            "buyStep3", "buyLink", "backHome", "savePdfBtn",
            "batchBtn", "batchLabel", "batchRun", "batchWorking",
            "batchDone", "batchFailed", "batchProgress", "batchJobStarted",
            "batchNoFiles", "needKey"}
    for lang in ("ar", "en"):
        assert set(ui[lang]) == keys, lang
        for k in keys:
            assert ui[lang][k], (lang, k)
    assert ui["en"]["title"] != ui["ar"]["title"]


def test_store_english_strings_present(client):
    text = _html(client)
    for s in ("Agent Tools Store", "Search for a tool", "Details & try it",
              "How it works", "Copy install code", "Copied ✓",
              "How do I get a key?", "The problem", "MCP example",
              "AI agents leak customer data",
              "The agent forgets everything between sessions",
              "Pipelines — 5 ready-made flows",
              "fail_fast=true", "Zero-Trust Pipeline",
              "Delegation Chain"):
        assert s in text, s


def test_store_search_is_bilingual(client):
    """Search matches in both languages (haystack carries ar + en)."""
    text = _html(client)
    m = re.search(r'data-tool="prompt-gate" data-search="([^"]+)"', text)
    assert m
    hay = m.group(1).lower()
    assert "يسرّبون" in hay or "يسربون" in hay
    assert "leak customer data" in hay
    m = re.search(r'data-tool="brand" data-search="([^"]+)"', text)
    assert m
    assert "ألوان" in m.group(1) and "colors" in m.group(1).lower()


def test_store_toggle_switches_dir_and_lang(client):
    text = _html(client)
    assert ("document.documentElement.dir = storeLang === 'ar' ? 'rtl' : 'ltr'"
            in text)
    assert "document.documentElement.lang = storeLang" in text
    assert "toggleStoreLang(){ storeLang = storeLang === 'ar' ? 'en' : 'ar'" in text
    # Default render is Arabic.
    assert '<html lang="ar" dir="rtl">' in text


def test_store_save_as_pdf_button_and_jspdf_loader(client):
    """Every modal carries a Save as PDF button (tool/pipeline details
    sheet — the store has no result areas; results live on the landing
    page) and the page loads jsPDF client-side; no server PDF involved."""
    text = _html(client)
    assert "cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js" in text
    assert text.count("saveStorePdf(") == 47  # 46 modal buttons + 1 definition
    assert text.count('data-i18n="savePdfBtn"') == 46
    assert "حفظ كـ PDF" in text
    assert "Save as PDF" in text
    assert "function saveStorePdf(" in text
    assert "window.print()" in text  # fallback when jsPDF fails to load
    for tool_id in ALL_STORE_IDS:
        assert f"saveStorePdf('{tool_id}')" in text, tool_id


def test_landing_save_as_pdf_buttons(client):
    """The landing page loads jsPDF and has a hidden-until-result Save as
    PDF button under the scan try-it result, under each of the 9 tool
    try-it result boxes, under each generated box (30 tools + 5 pipelines
    + scan + fix), under the merge run result, and under the batch
    report (one combined PDF)."""
    r = client.get("/")
    assert r.status_code == 200
    text = r.text
    assert "cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js" in text
    assert 'id="scanPdfBtn"' in text
    assert "saveScanPdf()" in text
    for out_id, tool_id in (
            ("pgOut", "prompt-gate"), ("memOut", "memory"),
            ("escOut", "escrow"), ("mediaOut", "media-check"),
            ("lockOut", "locks"), ("proofOut", "proof"),
            ("spendOut", "spend"), ("shadowOut", "shadow"),
            ("brandOut", "brand")):
        assert f'id="{out_id}"' in text, out_id
        assert f"saveToolPdf('{tool_id}')" in text, tool_id
    for tool_id in NEW_TOOL_IDS + PIPELINE_IDS:
        assert f'id="genOut-{tool_id}"' in text, tool_id
        assert f"saveToolPdf('{tool_id}')" in text, tool_id
    assert 'id="scanBoxOut"' in text
    assert 'id="fixBoxOut"' in text
    assert 'id="mergeOut"' in text
    assert 'id="batchPdfBtn"' in text
    assert "saveBatchPdf()" in text
    # Hidden until a result renders: 10 original + 35 generated + scan
    # box + fix box + merge run + batch report = 49.
    assert text.count('style="display:none;margin-top:8px"') == 49
    assert "function downloadPdf(" in text
    assert "function printResult(" in text
    assert "window.print()" in text
    assert "data-i18n=\"savePdf\"" in text
    assert "Save as PDF" in text


# ---------------------------------------------------------------------------
# Landing page untouched — still 9 try-it boxes
# ---------------------------------------------------------------------------

def test_landing_boxes_intact(client):
    r = client.get("/")
    assert r.status_code == 200
    for tool_id in TOOL_IDS:
        assert f'id="tool-{tool_id}"' in r.text, tool_id
    assert 'id="toolKey"' in r.text


def test_store_every_card_has_batch_scan(client):
    """Every store card (41 tools + 5 pipelines) shows a batch-scan option
    that opens its modal's batch section; every modal has the file picker
    wired to POST /scan/batch with job tracking and per-file results."""
    text = _html(client)
    assert text.count('data-i18n="batchBtn"') == 46
    assert text.count("openBatchModal('") == 46
    assert text.count('id="storeBatchFiles-') == 46
    assert text.count("runStoreBatch('") == 46
    assert text.count('id="storeBatchOut-') == 46
    assert "function runStoreBatch" in text
    assert "function pollStoreBatchJob" in text
    assert "function storeBatchLines" in text
    assert "/scan/batch" in text
