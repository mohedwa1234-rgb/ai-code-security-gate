"""Tests for independent double verification (gate/verify.py)."""
import pytest
from fastapi.testclient import TestClient

from gate import billing, fixer, verify

SECRET = 'API_KEY = "sk-live-1234567890abcdef"\n'
CLEAN = "import os\n\nAPI_KEY = os.environ.get('API_KEY')\n\n\ndef greet(name):\n    return f'hello {name}'\n"
EXEC_BAD = "import os\nos.system(user_input)\n"
EVAL_BAD = "eval(user_input)\n"
SQL_BAD = "query = f\"SELECT * FROM users WHERE id = {user_id}\"\n"
NEW_TOKEN = 'TOKEN = "xK9mQ2vR8tY4wN7bP3sD6fH1jL0aZ"\n'


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _finding(rule_id):
    return {"rule_id": rule_id, "severity": "critical", "line": 1}


# ---- unit: AST verifier ----

def test_ast_verifier_code_exec_removed():
    r = verify.verify_fixed("a.py", CLEAN, [_finding("COMMAND_INJECTION_OS_SYSTEM")])
    assert r["ok"] is True
    assert "ast-verifier" in r["verified_by"]


def test_ast_verifier_eval_still_present():
    r = verify.verify_fixed("a.py", EVAL_BAD, [_finding("CODE_INJECTION_EVAL")])
    assert r["ok"] is False
    assert any(x["rule_id"] == "CODE_INJECTION_EVAL" and
               x["checker"] == "ast-verifier" for x in r["failures"])


def test_ast_verifier_subprocess_shell_true():
    code = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    r = verify.verify_fixed("a.py", code,
                            [_finding("COMMAND_INJECTION_SHELL_TRUE")])
    assert r["ok"] is False


def test_ast_verifier_sql_fstring_removed():
    fixed = "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\n"
    r = verify.verify_fixed("a.py", fixed, [_finding("SQL_INJECTION_FSTRING")])
    assert r["ok"] is True


def test_ast_verifier_sql_fstring_still_present():
    r = verify.verify_fixed("a.py", SQL_BAD, [_finding("SQL_INJECTION_FSTRING")])
    assert r["ok"] is False


def test_independent_secret_check_removed():
    r = verify.verify_fixed("a.py", CLEAN, [_finding("SECRET_GENERIC_API_KEY")])
    assert r["ok"] is True
    assert "independent-secret-check" in r["verified_by"]


def test_independent_secret_check_new_token_caught():
    # محرك الكاشفات لا يلتقطه (لا اسم api_key) لكن فحص الإنتروبيا يلتقطه
    from gate import detectors
    assert detectors.scan_text("a.py", NEW_TOKEN) == []
    r = verify.verify_fixed("a.py", NEW_TOKEN, [_finding("SECRET_GENERIC_API_KEY")])
    assert r["ok"] is False
    assert any(x["checker"] == "independent-secret-check" for x in r["failures"])


def test_non_python_uses_independent_pattern_check():
    js_bad = "const x = eval(userInput);\n"
    r = verify.verify_fixed("a.js", js_bad, [_finding("CODE_INJECTION_EVAL")])
    assert r["ok"] is False
    assert "independent-pattern-check" in r["verified_by"]
    js_clean = "const x = JSON.parse(userInput);\n"
    r = verify.verify_fixed("a.js", js_clean, [_finding("CODE_INJECTION_EVAL")])
    assert r["ok"] is True


def test_external_tools_absent_falls_back():
    # لا Bandit ولا Semgrep في هذه البيئة — لا يفشل الطلب أبداً
    r = verify.verify_fixed("a.py", CLEAN, [_finding("SECRET_GENERIC_API_KEY")])
    assert r["external_tools"]["bandit"] == "absent"
    assert r["external_tools"]["semgrep"] == "absent"
    assert r["ok"] is True


def test_mcp_family_rechecked_with_shield():
    bad = '{"mcpServers": {"s": {"command": "bash", "args": ["-c", "x"]}}}'
    clean = '{"mcpServers": {"s": {"command": "npx", "args": ["-y", "s"]}}}'
    r = verify.verify_fixed("mcp.json", clean, [_finding("MCP_SHELL_COMMAND")])
    assert r["ok"] is True
    r = verify.verify_fixed("mcp.json", bad, [_finding("MCP_SHELL_COMMAND")])
    assert r["ok"] is False


# ---- endpoint: engine says PASS but independent verifier says NO ----

def _key_with_balance(cents=100):
    key, key_id = billing.create_key("client")
    for _ in range(billing.FREE_SCANS_PER_KEY):
        try:
            billing.charge(key_id, endpoint="scan")
        except billing.InsufficientBalance:
            break
    billing.credit(key_id, cents)
    return key


def test_fix_engine_pass_but_verifier_fails_no_charge(client, monkeypatch):
    key = _key_with_balance(100)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    # المصلح يرجع كوداً يمر من المحرك لكنه يحوي سراً جديداً عالي الإنتروبيا
    monkeypatch.setattr(fixer, "fix_code",
                        lambda p, c, f=None: NEW_TOKEN)
    r = client.post("/scan/batch/fix",
                    json={"files": [{"path": "bad.py", "content": SECRET}],
                          "confirm": True},
                    headers={"X-API-Key": key})
    assert r.status_code == 200
    b = r.json()
    assert b["fixed"] == []
    assert len(b["still_quarantined"]) == 1
    assert "independent verification failed" in b["still_quarantined"][0]["note"]
    assert "SECRET_GENERIC_API_KEY" in b["still_quarantined"][0]["note"]
    assert b["charged_cents"] == 0
    assert b["new_balance_cents"] == 100
    # لا سجل إثبات عن دورة لم تكتمل
    prov = client.get("/provenance", headers={"X-API-Key": key})
    assert prov.json()["records"] == []
