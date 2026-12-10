"""Tests for the OAuth 2.1 authorization server (gate/oauth.py) that
HubSpot's MCP directory requires.

Flow under test (HubSpot's exact requirements):
  * RFC 8414 metadata at /.well-known/oauth-authorization-server, and
    RFC 9728 protected-resource metadata at
    /.well-known/oauth-protected-resource/mcp.
  * GET /oauth/authorize renders the key + consent form (PKCE S256
    mandatory; redirect only to HubSpot's fixed callback unless a test
    URI is configured).
  * POST /oauth/authorize validates the pasted gate key, issues a
    single-use code, and 302-redirects with code + state.
  * POST /oauth/token exchanges the code (PKCE-checked) for an access
    + refresh token pair, and rotates on refresh_token grants.
  * Authorization: Bearer <access token> then works on /mcp exactly
    like an X-API-Key (same billing), while the X-API-Key path is
    unchanged (header → arg → env → Bearer).
"""
import base64
import hashlib
import json
import urllib.parse

import pytest
from fastapi.testclient import TestClient

from gate import billing, oauth
from conftest import drain_free_pool

WALLET = "0x1111111111111111111111111111111111111111"
HUBSPOT_CB = "https://oauth-redirect.hubspot.com/callback/mcp_server"
CLIENT = "hubspot-test-client"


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
    yield


@pytest.fixture()
def client():
    from gate.api import app
    with TestClient(app) as c:
        yield c


def _funded_key(cents=100):
    key, key_id = billing.create_key("oauth-test")
    drain_free_pool(key)  # free scans now cover tools too
    billing.credit(key_id, cents)
    return key, key_id


def _challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _auth_params(**over):
    params = {
        "response_type": "code",
        "client_id": CLIENT,
        "redirect_uri": HUBSPOT_CB,
        "scope": "mcp offline_access",
        "state": "state-123",
        "code_challenge": _challenge("verifier-abc"),
        "code_challenge_method": "S256",
    }
    params.update(over)
    return params


def _full_flow(client, key, verifier="verifier-abc", **auth_over):
    """Run authorize → token exchange; return the token response dict."""
    params = _auth_params(**auth_over)
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200, r.text[:300]
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    assert r.status_code == 302, r.text[:300]
    loc = r.headers["location"]
    assert loc.startswith(HUBSPOT_CB)
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))
    assert query.get("state") == "state-123"
    r = client.post("/oauth/token", data={
        "grant_type": "authorization_code",
        "code": query["code"],
        "redirect_uri": HUBSPOT_CB,
        "client_id": CLIENT,
        "code_verifier": verifier,
    })
    assert r.status_code == 200, r.text[:300]
    return r.json()


# ---- discovery ----

def test_oauth_metadata(client):
    r = client.get("/.well-known/oauth-authorization-server")
    assert r.status_code == 200
    d = r.json()
    assert d["authorization_endpoint"].endswith("/oauth/authorize")
    assert d["token_endpoint"].endswith("/oauth/token")
    assert d["response_types_supported"] == ["code"]
    assert "authorization_code" in d["grant_types_supported"]
    assert "refresh_token" in d["grant_types_supported"]
    assert d["code_challenge_methods_supported"] == ["S256"]
    assert "offline_access" in d["scopes_supported"]


def test_protected_resource_metadata(client):
    r = client.get("/.well-known/oauth-protected-resource/mcp")
    assert r.status_code == 200
    d = r.json()
    assert d["resource"].endswith("/mcp")
    assert d["authorization_servers"]
    assert "mcp" in d["scopes_supported"]


# ---- authorize endpoint validation ----

def test_authorize_form_renders_with_params(client):
    r = client.get("/oauth/authorize", params=_auth_params())
    assert r.status_code == 200
    assert "sk-gate" in r.text
    assert CLIENT in r.text
    assert "code_challenge" in r.text


def test_authorize_defaults_scope_to_mcp(client):
    params = _auth_params()
    del params["scope"]
    r = client.get("/oauth/authorize", params=params)
    assert r.status_code == 200
    assert 'value="mcp"' in r.text


def test_authorize_rejects_non_code_response_type(client):
    r = client.get("/oauth/authorize",
                   params=_auth_params(response_type="token"))
    assert r.status_code == 400


def test_authorize_rejects_unknown_redirect_uri(client):
    r = client.get("/oauth/authorize", params=_auth_params(
        redirect_uri="https://evil.example/cb"))
    assert r.status_code == 400


def test_authorize_rejects_missing_pkce(client):
    params = _auth_params()
    del params["code_challenge"]
    del params["code_challenge_method"]
    r = client.get("/oauth/authorize", params=params,
                   follow_redirects=False)
    assert r.status_code == 302
    assert "error=invalid_request" in r.headers["location"]


def test_authorize_rejects_unknown_scope(client):
    r = client.get("/oauth/authorize",
                   params=_auth_params(scope="mcp admin"),
                   follow_redirects=False)
    assert r.status_code == 302
    assert "error=invalid_scope" in r.headers["location"]


def test_authorize_rejects_unknown_client_when_configured(client, monkeypatch):
    monkeypatch.setenv("HUBSPOT_MCP_CLIENT_ID", "the-real-hubspot-client")
    r = client.get("/oauth/authorize", params=_auth_params())
    assert r.status_code == 400


def test_authorize_accepts_configured_client(client, monkeypatch):
    monkeypatch.setenv("HUBSPOT_MCP_CLIENT_ID", CLIENT)
    r = client.get("/oauth/authorize", params=_auth_params())
    assert r.status_code == 200


def test_authorize_accepts_extra_redirect_uri_when_configured(
        client, monkeypatch):
    monkeypatch.setenv(
        "HUBSPOT_OAUTH_REDIRECT_URIS",
        "http://localhost:6274/oauth/callback/debug")
    r = client.get("/oauth/authorize", params=_auth_params(
        redirect_uri="http://localhost:6274/oauth/callback/debug"))
    assert r.status_code == 200


def test_authorize_bad_key_rerenders_form(client):
    key, _ = _funded_key()
    params = _auth_params()
    form = dict(params)
    form["api_key"] = "sk-gate-nope"
    r = client.post("/oauth/authorize", data=form)
    assert r.status_code == 200
    assert "Invalid API key" in r.text
    assert "sk-gate" in r.text


# ---- token exchange ----

def test_full_flow_returns_access_and_refresh_tokens(client):
    key, _ = _funded_key()
    tok = _full_flow(client, key)
    assert tok["token_type"] == "Bearer"
    assert tok["access_token"].startswith("gate_at_")
    assert tok["refresh_token"].startswith("gate_rt_")
    assert tok["expires_in"] == 3600
    assert tok["scope"] == "mcp offline_access"


def test_token_exchange_wrong_verifier_fails(client):
    key, _ = _funded_key()
    params = _auth_params()
    client.get("/oauth/authorize", params=params)
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    code = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))["code"]
    r = client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": HUBSPOT_CB, "client_id": CLIENT,
        "code_verifier": "wrong-verifier",
    })
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_authorization_code_is_single_use(client):
    key, _ = _funded_key()
    params = _auth_params()
    client.get("/oauth/authorize", params=params)
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    code = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))["code"]
    data = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": HUBSPOT_CB, "client_id": CLIENT,
            "code_verifier": "verifier-abc"}
    assert client.post("/oauth/token", data=data).status_code == 200
    r = client.post("/oauth/token", data=data)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_exchange_wrong_client_id_fails(client):
    key, _ = _funded_key()
    params = _auth_params()
    client.get("/oauth/authorize", params=params)
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    code = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))["code"]
    r = client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": HUBSPOT_CB, "client_id": "someone-else",
        "code_verifier": "verifier-abc",
    })
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_endpoint_accepts_json_body(client):
    key, _ = _funded_key()
    params = _auth_params()
    client.get("/oauth/authorize", params=params)
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    code = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))["code"]
    r = client.post("/oauth/token", json={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": HUBSPOT_CB, "client_id": CLIENT,
        "code_verifier": "verifier-abc",
    })
    assert r.status_code == 200
    assert r.json()["access_token"].startswith("gate_at_")


def test_unsupported_grant_type(client):
    r = client.post("/oauth/token", data={
        "grant_type": "client_credentials", "client_id": CLIENT})
    assert r.status_code == 400
    assert r.json()["error"] == "unsupported_grant_type"


def test_client_secret_enforced_when_configured(client, monkeypatch):
    monkeypatch.setenv("HUBSPOT_MCP_CLIENT_SECRET", "hubspot-secret-1")
    key, _ = _funded_key()
    params = _auth_params()
    client.get("/oauth/authorize", params=params)
    form = dict(params)
    form["api_key"] = key
    r = client.post("/oauth/authorize", data=form, follow_redirects=False)
    code = dict(urllib.parse.parse_qsl(
        urllib.parse.urlparse(r.headers["location"]).query))["code"]
    base = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": HUBSPOT_CB, "client_id": CLIENT,
            "code_verifier": "verifier-abc"}
    r = client.post("/oauth/token", data=base)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"
    r = client.post("/oauth/token",
                    data={**base, "client_secret": "hubspot-secret-1"})
    assert r.status_code == 200


# ---- refresh rotation ----

def test_refresh_rotates_and_revokes_old_tokens(client):
    key, key_id = _funded_key()
    tok = _full_flow(client, key)
    old_access, old_refresh = tok["access_token"], tok["refresh_token"]
    r = client.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": old_refresh,
        "client_id": CLIENT,
    })
    assert r.status_code == 200
    new = r.json()
    assert new["access_token"] != old_access
    assert new["refresh_token"] != old_refresh
    assert new["refresh_token"].startswith("gate_rt_")
    # Old access token no longer resolves.
    assert oauth.resolve_access_token(old_access) is None
    # Old refresh token cannot be reused.
    r = client.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": old_refresh,
        "client_id": CLIENT,
    })
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"
    # New access token resolves to the same key.
    row = oauth.resolve_access_token(new["access_token"])
    assert row is not None and row["id"] == key_id


def test_refresh_wrong_client_fails(client):
    key, _ = _funded_key()
    tok = _full_flow(client, key)
    r = client.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
        "client_id": "someone-else",
    })
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


# ---- revocation + expiry ----

def test_revoke_access_token(client):
    key, _ = _funded_key()
    tok = _full_flow(client, key)
    r = client.post("/oauth/revoke", data={"token": tok["access_token"]})
    assert r.status_code == 200
    assert oauth.resolve_access_token(tok["access_token"]) is None


def test_revoke_unknown_token_still_200(client):
    r = client.post("/oauth/revoke", data={"token": "gate_at_nope"})
    assert r.status_code == 200


def test_expired_access_token_does_not_resolve(client):
    key, key_id = _funded_key()
    tok = _full_flow(client, key)
    with oauth._connect() as conn:
        oauth._execute(
            conn, "UPDATE oauth_tokens SET expires_at = ? WHERE token_hash = ?",
            ("2000-01-01T00:00:00+00:00", oauth._hash(tok["access_token"])))
    assert oauth.resolve_access_token(tok["access_token"]) is None


# ---- Bearer tokens on /mcp ----

def _sse_payloads(text):
    out = []
    for line in text.splitlines():
        if line.startswith("data:"):
            out.append(json.loads(line[5:].strip()))
    return out


class _McpHttp:
    def __init__(self, client):
        self.client = client
        self.session_id = None
        self._next_id = 1

    def _post(self, payload, extra_headers=None):
        headers = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        if extra_headers:
            headers.update(extra_headers)
        r = self.client.post("/mcp", json=payload, headers=headers)
        assert r.status_code in (200, 202), (r.status_code, r.text[:500])
        if "mcp-session-id" in r.headers:
            self.session_id = r.headers["mcp-session-id"]
        return _sse_payloads(r.text)

    def initialize(self, extra_headers=None):
        payloads = self._post({
            "jsonrpc": "2.0", "id": self._next_id, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "oauth-test", "version": "1.0"}}},
            extra_headers)
        self._next_id += 1
        assert payloads and "result" in payloads[0], payloads
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"},
                   extra_headers)
        return self

    def call_tool(self, name, arguments, extra_headers=None):
        payloads = self._post({
            "jsonrpc": "2.0", "id": self._next_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}, extra_headers)
        self._next_id += 1
        assert payloads and "result" in payloads[0], payloads
        return payloads[0]["result"]["content"][0]["text"]


def test_bearer_token_scans_over_mcp_and_charges_key(client):
    # Key with its free pool INTACT (no drain): the scan must consume
    # one free scan.
    key, key_id = billing.create_key("oauth-test")
    billing.credit(key_id, 100)
    tok = _full_flow(client, key)
    before = billing.verify_key(key)
    text = _McpHttp(client).initialize().call_tool(
        "scan_code", {"path": "app.py", "content": "x = 1"},
        extra_headers={"Authorization": f"Bearer {tok['access_token']}"})
    assert "PASS" in text
    assert "API key is required" not in text
    after = billing.verify_key(key)
    assert after["free_scans_used"] == before["free_scans_used"] + 1


def test_bearer_token_runs_a_paid_tool(client):
    key, _ = _funded_key()
    tok = _full_flow(client, key)
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "reach me at a@b.com"},
        extra_headers={"Authorization": f"Bearer {tok['access_token']}"})
    assert "[REDACTED]" in text
    assert "[paid] charged $0.01" in text


def test_bad_bearer_token_needs_key(client):
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "hello"},
        extra_headers={"Authorization": "Bearer gate_at_nope"})
    assert "API key" in text and "required" in text


def test_valid_header_beats_bad_bearer(client):
    """Existing precedence is untouched: a valid X-API-Key wins even
    when the Bearer token is garbage."""
    key, _ = _funded_key()
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "hello"},
        extra_headers={"X-API-Key": key,
                       "Authorization": "Bearer gate_at_nope"})
    assert "[paid] charged $0.01" in text


def test_bad_header_is_still_invalid_even_with_valid_bearer(client):
    """An invalid X-API-Key still fails (it used to, and still does) —
    Bearer is only tried when no key header is present at all."""
    key, _ = _funded_key()
    tok = _full_flow(client, key)
    text = _McpHttp(client).initialize().call_tool(
        "prompt_gate", {"text": "hello"},
        extra_headers={"X-API-Key": "sk-gate-nope",
                       "Authorization": f"Bearer {tok['access_token']}"})
    assert "Invalid API key" in text
