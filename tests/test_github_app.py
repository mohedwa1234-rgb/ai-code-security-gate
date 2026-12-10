"""Tests for GitHub App auth — توقيع webhook + JWT + رمز تثبيت.

المفتاح الخاص هنا مولَّد في الاختبار نفسه (بلا أي سر حقيقي)؛ تبادل رمز
التثبيت محاكى عبر _gh. اختبارات وضع PAT القديم في test_github_bot.py.
"""
import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from fastapi.testclient import TestClient

from gate import github_bot

CLEAN_PY = "def greet(name):\n    return f\"hello {name}\"\n"
APP_ID = "123456"
WEBHOOK_SECRET = "whsec-test-secret"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("PROVENANCE_DB", str(tmp_path / "provenance.db"))
    monkeypatch.setenv("RECEIVING_WALLET",
                       "0x1111111111111111111111111111111111111111")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("GITHUB_BOT_TOKEN", "ghp-fake-token")
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def app_keypair():
    """زوج مفاتيح RSA مولَّد للاختبار فقط (المفتاح الخاص لا يغادر الذاكرة)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


@pytest.fixture()
def app_env(monkeypatch, app_keypair):
    """فعّل وضع الـ App بمتغيرات اختبار."""
    private_pem, _public_pem = app_keypair
    monkeypatch.setenv("GITHUB_APP_ID", APP_ID)
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", private_pem)
    monkeypatch.setenv("GITHUB_APP_WEBHOOK_SECRET", WEBHOOK_SECRET)
    return private_pem


def _sign(body: bytes, secret: str = WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body,
                                hashlib.sha256).hexdigest()


def _post_signed(client, payload: dict, secret: str = WEBHOOK_SECRET,
                 headers: dict | None = None):
    """POST بجسم خام معروف — التوقيع فوق البايتات نفسها المرسلة."""
    body = json.dumps(payload).encode()
    hdrs = {"X-Hub-Signature-256": _sign(body, secret),
            "Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    return client.post("/webhook/github/bot", content=body, headers=hdrs)


class FakeGitHubApp:
    """محاكاة GitHub API لوضع الـ App: تبادل رمز التثبيت + ملفات PR."""

    def __init__(self, files=None):
        self.calls = []
        self.files = files or {}
        self.exchange_jwt = None

    def __call__(self, method, path, token, json_body=None):
        self.calls.append((method, path, token, json_body))
        if method == "POST" and path.startswith("/app/installations/"):
            # الرمز هنا JWT موقّع (ثلاثة أجزاء مفصولة بنقاط)
            assert token.count(".") == 2, "exchange must use a JWT"
            self.exchange_jwt = token
            return {"token": "ghs-fake-installation",
                    "expires_at": "2030-01-01T00:00:00Z"}
        assert token == "ghs-fake-installation", \
            f"bot calls must use the installation token, got {token!r}"
        if method == "GET" and "/pulls/" in path and "/files" in path:
            return [{"filename": p, "status": "added"} for p in self.files]
        if method == "GET" and "/contents/" in path:
            import urllib.parse
            name = path.split("/contents/")[1].split("?")[0]
            name = urllib.parse.unquote(name)
            content = self.files.get(name)
            if content is None:
                return None
            return {"encoding": "base64",
                    "content": base64.b64encode(
                        content.encode()).decode(),
                    "sha": "file-sha-" + name}
        if method == "GET" and "/pulls/" in path:
            return {"head": {"sha": "deadbeef12345678"},
                    "base": {"ref": "main"}}
        if method == "POST" and path.endswith("/comments"):
            return {"id": 99,
                    "html_url": "https://github.com/owner/repo/issues/1"
                                "#issuecomment-99"}
        raise AssertionError(f"unexpected call {method} {path}")


# ---- unit: توقيع الـ webhook ----

def test_signature_valid():
    body = b'{"action":"opened"}'
    assert github_bot.verify_webhook_signature(
        body, _sign(body), WEBHOOK_SECRET) is True


def test_signature_wrong_secret():
    body = b'{"action":"opened"}'
    assert github_bot.verify_webhook_signature(
        body, _sign(body, "other-secret"), WEBHOOK_SECRET) is False


def test_signature_tampered_body():
    body = b'{"action":"opened"}'
    sig = _sign(body)
    assert github_bot.verify_webhook_signature(
        b'{"action":"closed"}', sig, WEBHOOK_SECRET) is False


def test_signature_missing():
    assert github_bot.verify_webhook_signature(
        b'{}', None, WEBHOOK_SECRET) is False
    assert github_bot.verify_webhook_signature(
        b'{}', "", WEBHOOK_SECRET) is False


def test_signature_malformed_prefix():
    body = b'{}'
    digest = hmac.new(WEBHOOK_SECRET.encode(), body,
                      hashlib.sha256).hexdigest()
    assert github_bot.verify_webhook_signature(
        body, digest, WEBHOOK_SECRET) is False  # بلا بادئة sha256=
    assert github_bot.verify_webhook_signature(
        body, "sha1=" + digest, WEBHOOK_SECRET) is False


# ---- unit: إعداد الـ App ----

def test_app_configured_requires_all_three(monkeypatch, app_env):
    assert github_bot.app_configured() is True
    monkeypatch.delenv("GITHUB_APP_WEBHOOK_SECRET")
    assert github_bot.app_configured() is False
    assert github_bot.app_partially_configured() is True
    monkeypatch.delenv("GITHUB_APP_ID")
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY")
    assert github_bot.app_configured() is False
    assert github_bot.app_partially_configured() is False


# ---- unit: JWT ----

def test_create_app_jwt_claims(app_keypair):
    private_pem, public_pem = app_keypair
    now = int(time.time())
    token = github_bot.create_app_jwt(APP_ID, private_pem, now=now)
    claims = jwt.decode(token, public_pem, algorithms=["RS256"])
    assert claims["iss"] == APP_ID
    assert claims["iat"] == now - 60
    assert claims["exp"] == now + 600
    assert jwt.get_unverified_header(token)["alg"] == "RS256"


def test_create_app_jwt_literal_newlines(app_keypair):
    """المفتاح الملصوق بـ \\n حرفية (من لوحة تحكم) يعمل أيضاً."""
    private_pem, public_pem = app_keypair
    literal = private_pem.replace("\n", "\\n")
    token = github_bot.create_app_jwt(APP_ID, literal)
    claims = jwt.decode(token, public_pem, algorithms=["RS256"])
    assert claims["iss"] == APP_ID


# ---- unit: تبادل رمز التثبيت ----

def test_installation_token_exchange(monkeypatch, app_env):
    seen = {}

    def fake_gh(method, path, token, json_body=None):
        seen["method"] = method
        seen["path"] = path
        seen["jwt"] = token
        return {"token": "ghs-fake-installation"}

    monkeypatch.setattr("gate.github_bot._gh", fake_gh)
    token = github_bot.installation_token(987654)
    assert token == "ghs-fake-installation"
    assert seen["method"] == "POST"
    assert seen["path"] == "/app/installations/987654/access_tokens"
    assert seen["jwt"].count(".") == 2  # JWT موقّع


def test_installation_token_no_token_raises(monkeypatch, app_env):
    monkeypatch.setattr("gate.github_bot._gh",
                        lambda m, p, t, j=None: {})
    with pytest.raises(github_bot.GitHubBotError):
        github_bot.installation_token(1)


def test_installation_token_unconfigured(monkeypatch):
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY", raising=False)
    with pytest.raises(github_bot.GitHubBotNotConfigured):
        github_bot.installation_token(1)


# ---- endpoint: وضع الـ App ----

def _pr_payload():
    return {"action": "opened",
            "repository": {"full_name": "owner/repo"},
            "installation": {"id": 987654},
            "pull_request": {"number": 1,
                             "head": {"sha": "cafe1234"},
                             "base": {"ref": "main"}}}


def test_app_mode_missing_signature_401(client, app_env):
    r = client.post("/webhook/github/bot", json=_pr_payload())
    assert r.status_code == 401


def test_app_mode_bad_signature_401(client, app_env):
    body = json.dumps(_pr_payload()).encode()
    r = client.post("/webhook/github/bot", content=body, headers={
        "X-Hub-Signature-256": _sign(body, "wrong-secret"),
        "Content-Type": "application/json"})
    assert r.status_code == 401


def test_app_mode_real_pr_uses_installation_token(client, monkeypatch,
                                                  app_env):
    fake = FakeGitHubApp({"app.py": CLEAN_PY})
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = _post_signed(client, _pr_payload())
    assert r.status_code == 200
    b = r.json()
    assert b["verdict"] == "PASS"
    assert b["files_scanned"] == 1
    assert fake.exchange_jwt is not None
    assert fake.exchange_jwt.count(".") == 2
    comments = [c for c in fake.calls
                if c[0] == "POST" and c[1].endswith("/comments")]
    assert len(comments) == 1
    assert comments[0][2] == "ghs-fake-installation"


def test_app_mode_dry_run_signed_ok(client, monkeypatch, app_env):
    fake = FakeGitHubApp()
    monkeypatch.setattr("gate.github_bot._gh", fake)
    r = _post_signed(client, {"repository": "owner/repo", "pull_number": 1,
                              "dry_run": True,
                              "files": [{"path": "app.py",
                                         "content": CLEAN_PY}]})
    assert r.status_code == 200
    assert r.json()["dry_run"] is True
    assert fake.calls == []


def test_app_mode_no_installation_falls_back_to_pat(client, monkeypatch,
                                                     app_env):
    """طلب موقّع بلا installation.id يستخدم PAT الاحتياطي."""
    calls = []

    def fake_gh(method, path, token, json_body=None):
        calls.append((method, path, token))
        assert token == "ghp-fake-token"
        if method == "GET" and "/pulls/" in path and "/files" in path:
            return [{"filename": "app.py", "status": "added"}]
        if method == "GET" and "/contents/" in path:
            return {"encoding": "base64",
                    "content": base64.b64encode(CLEAN_PY.encode()).decode(),
                    "sha": "sha"}
        if method == "POST" and path.endswith("/comments"):
            return {"id": 1, "html_url": "https://example.invalid/c/1"}
        raise AssertionError(f"unexpected call {method} {path}")

    monkeypatch.setattr("gate.github_bot._gh", fake_gh)
    payload = {"repository": "owner/repo", "pull_number": 1,
               "action": "opened",
               "pull_request": {"number": 1, "head": {"sha": "cafe1234"},
                                "base": {"ref": "main"}}}
    r = _post_signed(client, payload)
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"


def test_app_mode_no_auth_at_all_503(client, monkeypatch, app_env):
    monkeypatch.delenv("GITHUB_BOT_TOKEN")
    r = _post_signed(client, {"repository": "owner/repo", "pull_number": 1,
                              "action": "opened",
                              "pull_request": {"number": 1,
                                               "head": {"sha": "cafe1234"},
                                               "base": {"ref": "main"}}})
    assert r.status_code == 503
    assert "GITHUB_APP_ID" in r.json()["detail"]


def test_pat_mode_ignores_missing_signature(client, monkeypatch):
    """بلا متغيرات الـ App: السلوك القديم كما هو — بلا توقيع مطلوب."""
    fake_calls = []

    def fake_gh(method, path, token, json_body=None):
        fake_calls.append((method, path))
        assert token == "ghp-fake-token"
        if method == "GET" and "/pulls/" in path and "/files" in path:
            return [{"filename": "app.py", "status": "added"}]
        if method == "GET" and "/contents/" in path:
            return {"encoding": "base64",
                    "content": base64.b64encode(CLEAN_PY.encode()).decode(),
                    "sha": "sha"}
        if method == "POST" and path.endswith("/comments"):
            return {"id": 1, "html_url": "https://example.invalid/c/1"}
        raise AssertionError(f"unexpected call {method} {path}")

    monkeypatch.setattr("gate.github_bot._gh", fake_gh)
    r = client.post("/webhook/github/bot",
                    json={"repository": "owner/repo", "pull_number": 1,
                          "action": "opened",
                          "pull_request": {"number": 1,
                                           "head": {"sha": "cafe1234"},
                                           "base": {"ref": "main"}}})
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"
