"""Tests for the interactive tools STORE at GET /tools (HTML catalog).

The store is presentation only: the JSON catalog must be byte-identical in
shape to before, and the HTML must carry all 9 cards, all 9 modals, the
copy-config buttons, the MCP server URL, the search box and every price.
"""
import json
import re
import shutil
import subprocess
import tempfile

import pytest
from fastapi.testclient import TestClient

from gate import tools

WALLET = "0x1111111111111111111111111111111111111111"

TOOL_IDS = ["prompt-gate", "memory", "escrow", "media-check", "locks",
            "proof", "spend", "shadow", "brand"]

MCP_TOOLS = ["prompt_gate", "memory_store", "memory_retrieve",
             "escrow_create", "escrow_release", "media_check",
             "acquire_lock", "release_lock", "create_proof", "spend_check",
             "spend_record", "set_budget", "shadow_scan", "brand_check",
             "set_brand_palette"]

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
        assert set(body) == {"tools", "currency", "auth", "pricing_note",
                             "usage_endpoint"}
        assert len(body["tools"]) == 9
        assert [t["id"] for t in body["tools"]] == TOOL_IDS
        for t in body["tools"]:
            assert set(t) == {"id", "endpoint", "name_en", "name_ar",
                              "price_cents", "description"}
            assert t["endpoint"] == "POST /tools/" + t["id"]
        prices = {t["id"]: t["price_cents"] for t in body["tools"]}
        assert prices == {"prompt-gate": 1, "memory": 2, "escrow": 0,
                          "media-check": 5, "locks": 1, "proof": 2,
                          "spend": 1, "shadow": 10, "brand": 2}


# ---------------------------------------------------------------------------
# Store page: cards, modals, copy, search, key, prices
# ---------------------------------------------------------------------------

def test_store_has_card_per_tool(client):
    text = _html(client)
    for tool_id in TOOL_IDS:
        assert f'data-tool="{tool_id}"' in text, tool_id
        assert f'href="/#tool-{tool_id}"' in text, tool_id
    assert text.count('class="card"') == 9


def test_store_has_modal_per_tool_with_three_steps(client):
    text = _html(client)
    for tool_id in TOOL_IDS:
        assert f'id="modal-{tool_id}"' in text, tool_id
        modal = re.search(r'id="modal-%s".*?</div>\s*</div>' % tool_id,
                          text, re.S)
        assert modal, tool_id
        assert modal.group(0).count("<li") == 3, tool_id
        assert modal.group(0).count('data-tool-step=') == 3, tool_id


def test_store_copy_config_buttons_and_mcp_url(client):
    text = _html(client)
    assert text.count("copyMcpConfig(this)") == 9
    # Buttons, not the i18n data blob (which also carries the string once).
    assert text.count(">نسخ كود التثبيت</button>") == 9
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
    for t in tools.CATALOG:
        if t["price_cents"] == 0:
            assert "عمولة 1%" in text
        else:
            assert "%d¢" % t["price_cents"] in text, t["id"]
    assert "10¢" in text and "1¢" in text
    # Every tool name (ar + en) and endpoint is on the page
    # (English names are HTML-escaped, e.g. & -> &amp;).
    import html as _html_mod
    for t in tools.CATALOG:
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
    assert text.count(">التفاصيل والتجربة</button>") == 9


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
    """Every tool has ar+en problem, 3 ar+en steps, price and badge."""
    text = _html(client)
    data = _store_data_json(text)
    assert sorted(data) == sorted(TOOL_IDS)
    for tool_id in TOOL_IDS:
        d = data[tool_id]
        assert d["icon"] and d["endpoint"] == "POST /tools/" + tool_id
        for key in ("name_ar", "name_en", "problem_ar", "problem_en",
                    "price_ar", "price_en", "badge_ar", "badge_en"):
            assert d[key], (tool_id, key)
        assert d["problem_en"] != d["problem_ar"], tool_id
        assert len(d["steps_ar"]) == 3 and len(d["steps_en"]) == 3, tool_id
        for step in d["steps_ar"] + d["steps_en"]:
            assert step, tool_id
    ui = _store_ui_json(text)
    assert sorted(ui) == ["ar", "en"]
    keys = {"title", "subtitle", "homeLink", "keyLabel", "keyHint",
            "searchPh", "noResults", "detailsBtn", "tryNow", "problemH",
            "howH", "pricingH", "mcpH", "mcpToolsLabel", "copyBtn", "copied",
            "mcpHint", "playLink", "buyTitle", "buyStep1", "buyStep2",
            "buyStep3", "buyLink", "backHome"}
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
              "The agent forgets everything between sessions"):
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


# ---------------------------------------------------------------------------
# Landing page untouched — still 9 try-it boxes
# ---------------------------------------------------------------------------

def test_landing_boxes_intact(client):
    r = client.get("/")
    assert r.status_code == 200
    for tool_id in TOOL_IDS:
        assert f'id="tool-{tool_id}"' in r.text, tool_id
    assert 'id="toolKey"' in r.text
