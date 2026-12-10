"""Tests for the OAuth upgrades added 2026-12-10 for the Claude and
ChatGPT directory listings (see claude/README.md, chatgpt/README.md):

  * Dynamic Client Registration (RFC 7591) — POST /oauth/register.
  * Client ID Metadata Document (CIMD, RFC 7591 sec. 7) — client_id
    as an HTTPS URL, fetched + validated.
  * Platform redirect URIs: Claude (claude.ai/api/mcp/auth_callback),
    ChatGPT (chatgpt.com/connector_platform_oauth_redirect and the
    callback-ID form), and loopback URIs for Claude Code / Inspector.
  * RFC 9207 issuer identification: ``iss`` in every authorization
    response (success and error), advertised in metadata.
  * RFC 8707 resource indicators on authorize + token.
  * /.well-known/openai-apps-challenge (OpenAI domain verification).
  * /terms (required by the ChatGPT Plugin Directory).
  * RFC 9728 WWW-Authenticate header on /mcp 401s.
"""
import asyncio
import base64
import hashlib
import json
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from gate import billing, oauth

WALLET = "0x1111111111111111111111111111111111111111"
CLAUDE_CB = "https://claude.ai/api/mcp/auth_callback"
CHATGPT_CB = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_CB_ID = "https://chatgpt.com/connector/oauth/callback-123"
LOOPBACK_CB = "http://localhost:6274/oauth/callback"


@pytest.fixture(autouse=True)
def _tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("BILLING_DB", str(tmp_path / "billing.db"))
    monkeypatch.setenv("OAUTH_DB", str(tmp_path / "oauth.db"))
    monkeypatch.setenv("TOOLS_DB", str(tmp_path / "tools.db"))
    monkeypatch.setenv("RECEIVING_WALLET", WALLET)
    monkeypatch.delenv("GATE_API_KEY", raising=False)
    monkeypatch.delenv("HUBSPOT_MCP_CLIENT_ID", raising=False)
    monkeypatch.delenv("HUBSPOT_MCP_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("HUBSPOT_OAUTH_REDIRECT_URIS", raising=False)
    monkeypatch.delenv("OPENAI_APPS_CHALLENGE_TOKEN", raising=False)
    oauth._cimd_cache.clear()
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _funded_key(cents=100):
    key, key_id = billing.create_key("oauth-dcr-test")
    billing.credit(key_id, cents)
    return key, key_id


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _auth_params(client_id, redirect_uri, **over):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": "mcp offline_access",
        "state": "state-123",
        "code_challenge": _challenge("verifier-abc"),
        "code_challenge_method": "S256",
    }
    params.update(over)
    return params


def _register(client, redirect_uris, **over):
    body = {"redirect_uris": redirect_uris}
    body.update(over)
    return client.post("/oauth/register", json=body)


def _consent_code(client, key, params):
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200, r.text[:300]
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    assert r.status_code == 302, r.text[:300]
    loc = r.headers["location"]
    assert loc.startswith(params["redirect_uri"])
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
    return query


# ---- discovery ----

def test_metadata_advertises_dcr_cimd_iss(client):
    r = client.get("/.well-known/oauth-authorization-server")
    assert r.status_code == 200
    d = r.json()
    assert d["registration_endpoint"].endswith("/oauth/register")
    assert d["client_id_metadata_document_supported"] is True
    assert d["authorization_response_iss_parameter_supported"] is True
    assert "none" in d["token_endpoint_auth_methods_supported"]


# ---- Dynamic Client Registration ----

def test_dcr_public_client_registers_and_flows(client):
    r = _register(client, [CLAUDE_CB],
                  token_endpoint_auth_method="none")
    assert r.status_code == 201, r.text[:300]
    d = r.json()
    assert d["client_id"].startswith("gate_dcr_")
    assert "client_secret" not in d
    assert d["token_endpoint_auth_method"] == "none"
    assert d["redirect_uris"] == [CLAUDE_CB]

    key, _ = _funded_key()
    params = _auth_params(d["client_id"], CLAUDE_CB)
    query = _consent_code(client, key, params)
    assert query.get("iss")  # RFC 9207: iss in the success response
    r = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": query["code"],
        "redirect_uri": CLAUDE_CB,
        "client_id": d["client_id"],
        "code_verifier": "verifier-abc",
    })
    assert r.status_code == 200, r.text[:300]
    assert r.json()["access_token"].startswith("gate_at_")


def test_dcr_confidential_client_secret_enforced(client):
    r = _register(client, [CLAUDE_CB],
                  token_endpoint_auth_method="client_secret_post")
    assert r.status_code == 201, r.text[:300]
    d = r.json()
    secret = d["client_secret"]
    assert secret.startswith("gate_dcs_")

    key, _ = _funded_key()
    params = _auth_params(d["client_id"], CLAUDE_CB)
    query = _consent_code(client, key, params)
    base = {
        "grant_type": "authorization_code",
        "code": query["code"],
        "redirect_uri": CLAUDE_CB,
        "client_id": d["client_id"],
        "code_verifier": "verifier-abc",
    }
    r = client.post("/oauth/token", data=base)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"
    r = client.post("/oauth/token", data={**base, "client_secret": secret})
    assert r.status_code == 200, r.text[:300]


def test_dcr_rejects_evil_redirect_uri(client):
    r = _register(client, ["https://evil.example/callback"])
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_redirect_uri"


def test_dcr_rejects_missing_redirect_uris(client):
    r = client.post("/oauth/register", json={})
    assert r.status_code == 400
    r = client.post("/oauth/register", json={"redirect_uris": []})
    assert r.status_code == 400


def test_dcr_rejects_private_key_jwt(client):
    # This server does not implement private_key_jwt; a client that
    # can only do private_key_jwt must pick another method.
    r = _register(client, [CLAUDE_CB],
                  token_endpoint_auth_method="private_key_jwt")
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_client_metadata"


def test_dcr_client_cannot_use_unregistered_redirect(client):
    r = _register(client, [CLAUDE_CB])
    d = r.json()
    params = _auth_params(d["client_id"], CHATGPT_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 400


def test_dcr_lookups_work_with_plain_dict_rows(client, monkeypatch):
    """Regression: on Postgres, psycopg returns plain dict rows —
    row[0] raises KeyError and 500s the live authorize/token flow
    while SQLite tests pass (sqlite3.Row supports [0]). DCR lookups
    must access columns by name only. This test feeds plain dicts
    (what psycopg returns) into the lookup helpers."""
    import json as _json

    import gate.oauth as _oauth

    client_id = "gate_dcr_0123456789abcdef01234567"
    stored = {
        "client_id": client_id,
        "client_secret_hash": _oauth._hash("gate_dcs_secret-xyz"),
        "redirect_uris": _json.dumps([CLAUDE_CB]),
    }

    def _fake_fetchone(sql, params=()):
        if "client_secret_hash" in sql:
            return {"client_secret_hash": stored["client_secret_hash"]}
        if "redirect_uris" in sql:
            return {"redirect_uris": stored["redirect_uris"]}
        return {"client_id": client_id}

    monkeypatch.setattr(_oauth, "_fetchone", _fake_fetchone)
    assert _oauth._client_id_ok(client_id) is True
    assert _oauth._redirect_uri_ok(client_id, CLAUDE_CB) is True
    assert _oauth._redirect_uri_ok(client_id, CHATGPT_CB) is False
    assert _oauth._client_secret_ok(client_id, None) is False
    assert _oauth._client_secret_ok(client_id, "wrong") is False
    assert _oauth._client_secret_ok(client_id, "gate_dcs_secret-xyz") \
        is True


# ---- platform redirect URIs ----

def test_claude_redirect_accepted_for_plain_client(client):
    params = _auth_params("plain-test-client", CLAUDE_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200, r.text[:300]


def test_chatgpt_redirects_accepted(client):
    for uri in (CHATGPT_CB, CHATGPT_CB_ID):
        params = _auth_params("plain-test-client", uri)
        r = client.get("/oauth/authorize", params=params)
        assert r.status_code == 200, r.text[:300]


def test_loopback_redirect_accepted(client):
    params = _auth_params("plain-test-client", LOOPBACK_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200, r.text[:300]


def test_success_redirect_carries_iss(client):
    key, _ = _funded_key()
    params = _auth_params("plain-test-client", CLAUDE_CB)
    query = _consent_code(client, key, params)
    assert "iss" in query
    assert query["iss"].startswith("http")


def test_error_redirect_carries_iss(client):
    # invalid_scope is redirected (not a 400 page) and must carry iss.
    params = _auth_params("plain-test-client", CLAUDE_CB,
                          scope="not-a-scope")
    r = client.get("/oauth/authorize", params=params,
                   follow_redirects=False)
    assert r.status_code == 302
    query = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))
    assert query["error"] == "invalid_scope"
    assert "iss" in query


# ---- RFC 8707 resource indicators ----

def test_resource_mismatch_rejected_at_token(client):
    key, _ = _funded_key()
    params = _auth_params("plain-test-client", CLAUDE_CB,
                          resource="http://testserver/mcp")
    query = _consent_code(client, key, params)
    base = {
        "grant_type": "authorization_code",
        "code": query["code"],
        "redirect_uri": CLAUDE_CB,
        "client_id": "plain-test-client",
        "code_verifier": "verifier-abc",
    }
    r = client.post("/oauth/token",
                    data={**base, "resource": "http://testserver/other"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_target"
    r = client.post("/oauth/token",
                    data={**base, "resource": "http://testserver/mcp"})
    assert r.status_code == 200, r.text[:300]


def test_bad_resource_rejected_at_authorize(client):
    params = _auth_params("plain-test-client", CLAUDE_CB,
                          resource="https://attacker.example/mcp")
    r = client.get("/oauth/authorize", params=params,
                   follow_redirects=False)
    assert r.status_code == 302
    query = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))
    assert query["error"] == "invalid_target"


# ---- CIMD ----

class _FakeCimdResponse:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode()

    def read(self, n=-1):
        return self._payload if n < 0 else self._payload[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_cimd_urlopen(payload):
    def _open(req, timeout=None):
        return _FakeCimdResponse(payload)
    return _open


def test_cimd_client_accepted_and_bound_to_its_redirects(
        client, monkeypatch):
    doc = {
        "redirect_uris": [CLAUDE_CB],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    monkeypatch.setattr("gate.oauth.urllib.request.urlopen",
                        _fake_cimd_urlopen(doc))
    cimd_url = "https://client.example.com/client.json"
    params = _auth_params(cimd_url, CLAUDE_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200, r.text[:300]
    # A redirect that is globally allowed but NOT in the CIMD doc
    # must be rejected for this client.
    params = _auth_params(cimd_url, CHATGPT_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 400


def test_cimd_rejects_private_and_plain_http_urls():
    assert oauth._fetch_cimd("https://127.0.0.1/client.json") is None
    assert oauth._fetch_cimd("https://10.0.0.5/client.json") is None
    assert oauth._fetch_cimd("http://client.example.com/client.json") \
        is None


def test_cimd_invalid_document_rejected(client, monkeypatch):
    monkeypatch.setattr("gate.oauth.urllib.request.urlopen",
                        _fake_cimd_urlopen({"redirect_uris": []}))
    params = _auth_params("https://client.example.com/bad.json", CLAUDE_CB)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 400


# ---- OpenAI domain-verification challenge ----

def test_openai_challenge_404_without_token(client):
    r = client.get("/.well-known/openai-apps-challenge")
    assert r.status_code == 404


def test_openai_challenge_serves_plain_token(client, monkeypatch):
    monkeypatch.setenv("OPENAI_APPS_CHALLENGE_TOKEN",
                       "openai-apps-challenge-token-xyz")
    r = client.get("/.well-known/openai-apps-challenge")
    assert r.status_code == 200
    assert r.text == "openai-apps-challenge-token-xyz"
    assert "text/plain" in r.headers["content-type"]


# ---- /terms ----

def test_terms_page(client):
    r = client.get("/terms")
    assert r.status_code == 200
    assert "Terms of Service" in r.text
    assert "$0.05" in r.text


# ---- RFC 9728 WWW-Authenticate on /mcp 401s ----

def test_mcp_www_authenticate_middleware():
    from gate.api import _McpWwwAuthenticateMiddleware

    async def _fake_app(scope, receive, send):
        if scope["path"] == "/mcp":
            await send({"type": "http.response.start", "status": 401,
                        "headers": []})
            await send({"type": "http.response.body", "body": b""})
        else:
            await send({"type": "http.response.start", "status": 200,
                        "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    async def _run(path):
        messages = []

        async def _send(msg):
            messages.append(msg)

        async def _receive():
            return {"type": "http.request", "body": b""}

        mw = _McpWwwAuthenticateMiddleware(_fake_app)
        await mw({"type": "http", "path": path, "scheme": "https",
                  "headers": [(b"host", b"example.com")]},
                 _receive, _send)
        return messages

    msgs = asyncio.run(_run("/mcp"))
    headers = dict(msgs[0]["headers"])
    assert b"www-authenticate" in headers
    assert b"oauth-protected-resource/mcp" in headers[b"www-authenticate"]
    msgs = asyncio.run(_run("/health"))
    assert msgs[0]["status"] == 200
    assert b"www-authenticate" not in dict(msgs[0]["headers"])
