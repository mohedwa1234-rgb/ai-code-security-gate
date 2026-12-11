"""Tests for the landing page's full language flip (Arabic <-> English).

The landing page renders in Arabic by default; applyLang() swaps every
visible string to English (and flips dir to ltr). These tests assert the
server-rendered page carries the machinery for that flip:

- every data-i18n / data-i18n-ph key used on the page exists in BOTH
  sides of the I18N dict, with identical key sets;
- the mcptry badge line, footer links and scan/fix boxes use data-i18n;
- generic tool boxes and the merge checklist carry both languages as
  data-name-*/data-desc-* attributes (never a hardcoded bilingual title);
- every catalog entry (41 tools + 5 pipelines) has a non-empty Arabic
  description, and every v1 param description has an Arabic translation.
"""

import re

import pytest
from fastapi.testclient import TestClient

from gate import api as api_module
from gate import catalog_i18n, store


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _home(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    return r.text


def _i18n_dicts(html):
    """Parse the I18N dict out of the rendered page; return (ar, en) key sets."""
    start = html.index("const I18N = {")
    depth = 0
    i = start
    in_str = None
    esc = False
    while i < len(html):
        ch = html[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in "'\"":
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
        i += 1
    block = html[start:i + 1]
    ar_block = block[block.index("ar: {"):block.index("en: {")]
    en_block = block[block.index("en: {"):]
    ar_keys = set(re.findall(r"^\s{4}(\w+):", ar_block, re.M))
    en_keys = set(re.findall(r"^\s{4}(\w+):", en_block, re.M))
    return ar_keys, en_keys


def test_i18n_dicts_have_identical_keys(client):
    ar_keys, en_keys = _i18n_dicts(_home(client))
    assert ar_keys, "no Arabic I18N keys found"
    assert ar_keys == en_keys


def test_all_used_i18n_keys_exist_in_both_languages(client):
    html = _home(client)
    ar_keys, en_keys = _i18n_dicts(html)
    used = set(re.findall(r'data-i18n="([^"]+)"', html))
    used_ph = set(re.findall(r'data-i18n-ph="([^"]+)"', html))
    assert used, "no data-i18n attributes on the landing page"
    assert used <= ar_keys, sorted(used - ar_keys)
    assert used <= en_keys, sorted(used - en_keys)
    assert used_ph <= ar_keys, sorted(used_ph - ar_keys)
    assert used_ph <= en_keys, sorted(used_ph - en_keys)


def test_badge_line_and_footer_flip(client):
    html = _home(client)
    assert 'data-i18n="mcptryScoreLine"' in html
    for key in ("footStatus", "footPrivacy", "footTools", "footGlama"):
        assert f'data-i18n="{key}"' in html, key
    # Footer must not contain the bare English labels outside data-i18n.
    assert html.count(">Service status<") == 0
    assert html.count(">Privacy Policy<") == 0


def test_scan_and_fix_boxes_flip(client):
    html = _home(client)
    for key in ("scanBoxTitle", "scanBoxDesc", "scanBoxPath", "scanBoxCode",
                "fixBoxTitle", "fixBoxDesc", "fixBoxConfirm"):
        assert f'data-i18n="{key}"' in html, key
    assert "فحص أمان الكود — Code Security Scan" not in html
    assert "دورة الإصلاح الآمن — Auto-Fix Assurance Cycle" not in html


def test_generic_boxes_carry_both_languages(client):
    html = _home(client)
    # 30 new tools + 5 pipelines = 35 generic boxes, each with a
    # language-swappable name and description.
    assert html.count('data-name-ar=') >= 35
    assert html.count('data-desc-ar=') >= 35
    assert html.count('data-name-ar=') == html.count('data-name-en=')
    assert html.count('data-desc-ar=') == html.count('data-desc-en=')
    # No hardcoded bilingual title remains anywhere on the page.
    assert "سلسلة التفويض — Delegation Chain" not in html
    assert "فحص أمان الكود — Code Security Scan" not in html


def test_merge_checklist_carry_both_languages(client):
    html = _home(client)
    # 41 checklist labels, each with both names as data attributes.
    start = html.index('id="mergeChecklist"')
    end = html.index('onclick="createMerge()"', start)
    checklist = html[start:end]
    assert checklist.count('data-name-ar=') == 41
    assert checklist.count('data-name-en=') == 41
    for entry in store.UNIFIED_CATALOG:
        assert f'{entry["name_ar"]} — {entry["name_en"]}' not in checklist


def test_catalog_has_arabic_descriptions(client):
    for entry in list(store.UNIFIED_CATALOG) + list(store.PIPELINE_CATALOG):
        ar = entry.get("description_ar")
        assert ar, entry["id"]
        assert ar != entry["description"], entry["id"]
    # The JSON catalogs expose description_ar too.
    body = client.get("/api/v1/tools").json()
    assert all(t.get("description_ar") for t in body["tools"])
    assert all(p.get("description_ar") for p in body["pipelines"])


def test_every_v1_param_description_has_arabic():
    specs = list(api_module._V1_TOOL_SPECS.values())
    specs += list(api_module._V1_PIPELINE_SPECS.values())
    missing = []
    for spec in specs:
        for param in spec["params"]:
            if param["description"] not in catalog_i18n.PARAM_DESCRIPTION_AR:
                missing.append((spec["id"], param["name"]))
    assert not missing, missing


# ---- shared free-keys banner (5 public keys, 200 scans, 24h reset) ----

def test_promo_banner_shown_when_promo_on(client, monkeypatch):
    from datetime import date
    from gate import billing
    monkeypatch.setattr(billing, "PROMO_END", date(2027, 6, 30))
    html = _home(client)
    assert 'id="promoBanner"' in html
    assert "200" in html and "مفاتيح مشتركة" in html
    assert "Shared free keys" in html  # English string lives in the I18N dict
    assert "200 free scans" in html


def test_promo_banner_shown_when_promo_off(client):
    # The shared-keys banner is permanent: the shared keys stay 200/day
    # after the launch promo ends, so the banner is never stripped.
    html = _home(client)
    assert 'id="promoBanner"' in html
    assert "200 free scans" in html
