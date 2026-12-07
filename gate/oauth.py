"""OAuth 2.1 authorization server for the gate's MCP endpoint.

Why this exists: HubSpot's MCP directory (public beta) connects to
external MCP servers over OAuth 2.1 authorization-code flow with PKCE
(S256). HubSpot's backend fetches RFC 8414 metadata, redirects the user
to our authorization endpoint, then exchanges the code for tokens
server-side. HubSpot does NOT support Dynamic Client Registration, so
the client ID comes from the HubSpot app (its ``mcpClientId``) and must
be recognized by this server.

What HubSpot requires (developers.hubspot.com — "Connect external MCP
servers to HubSpot agents (BETA)" + "MCP server listing requirements"):
  * ``/.well-known/oauth-authorization-server`` (RFC 8414 metadata,
    fetched from the domain root of the ``mcpUrl``).
  * Authorization endpoint accepting ``response_type=code`` + PKCE
    (``code_challenge`` / ``code_challenge_method=S256``), redirecting
    back to HubSpot's FIXED callback
    ``https://oauth-redirect.hubspot.com/callback/mcp_server``.
  * Token endpoint exchanging codes for access + refresh tokens,
    validating the PKCE ``code_verifier``, and supporting the
    ``refresh_token`` grant (HubSpot requires a refresh token in the
    first response; servers that cannot issue one are unsupported).
  * ``client_id`` is the ``mcpClientId`` from the HubSpot component
    schema; the server must recognize it.
  * ``mcpUrl`` must be HTTPS, must not embed secrets, and must point
    at a spec-compliant MCP server (SSE and/or streamable HTTP).

How it maps to gate keys: an OAuth access token is opaque and stored
only as a SHA-256 hash, mapped to one gate API key (``key_id``). The
user pastes their own ``sk-gate-...`` key on the authorize page and
consents; the token then spends from that key exactly like an
X-API-Key would (same 5¢/scan, same free scans, same tool prices).
The existing X-API-Key path is untouched — Bearer OAuth is an extra
fallback in ``mcp_server.py`` (header → api_key arg → GATE_API_KEY
env → Bearer), never a replacement.

Configuration (all env vars, all optional — nothing secret is ever
in the repo):
  * ``HUBSPOT_MCP_CLIENT_ID`` — when set, only this client_id is
    accepted at /oauth/authorize and /oauth/token. When unset, any
    non-empty client_id is accepted (so the flow can be tested end to
    end before the HubSpot app exists and its client ID is known).
  * ``HUBSPOT_MCP_CLIENT_SECRET`` — when set, the token endpoint
    requires the matching client_secret (request body or HTTP Basic).
    When unset, no secret is required.
  * ``HUBSPOT_OAUTH_REDIRECT_URIS`` — extra accepted redirect URIs,
    comma-separated (e.g. ``http://localhost:6274/oauth/callback/debug``
    for MCP Inspector testing). The HubSpot callback above is always
    accepted.
  * ``OAUTH_DB`` — SQLite file for local/dev/test (default ``oauth.db``
    next to the repo root). With ``DATABASE_URL`` set, the same tables
    live in Postgres (Neon), exactly like ``gate/billing.py``.

Lifetimes: authorization codes 10 minutes, single-use. Access tokens
1 hour. Refresh tokens 30 days, rotated on every use (the old refresh
token and its access tokens are revoked).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import os
import secrets
import sqlite3
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import billing

router = APIRouter()

# HubSpot's fixed MCP callback — the only redirect URI HubSpot ever
# sends. Extra URIs (local testing) come from HUBSPOT_OAUTH_REDIRECT_URIS.
HUBSPOT_REDIRECT_URI = "https://oauth-redirect.hubspot.com/callback/mcp_server"

SUPPORTED_SCOPES = {"mcp", "scan", "tools", "offline_access"}
DEFAULT_SCOPE = "mcp"

ACCESS_TOKEN_TTL = timedelta(hours=1)
REFRESH_TOKEN_TTL = timedelta(days=30)
AUTH_CODE_TTL = timedelta(minutes=10)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s)


# ---- configuration (read at call time so tests can monkeypatch) ----

def _configured_client_id() -> str:
    return os.environ.get("HUBSPOT_MCP_CLIENT_ID", "").strip()


def _configured_client_secret() -> str:
    return os.environ.get("HUBSPOT_MCP_CLIENT_SECRET", "").strip()


def _allowed_redirect_uris() -> list[str]:
    uris = [HUBSPOT_REDIRECT_URI]
    for part in os.environ.get("HUBSPOT_OAUTH_REDIRECT_URIS", "").split(","):
        part = part.strip()
        if part:
            uris.append(part)
    return uris


def _client_id_ok(client_id: str) -> bool:
    """A client_id is accepted when it is non-empty and (no configured
    ID yet, or it matches the configured HubSpot app client ID)."""
    if not client_id:
        return False
    configured = _configured_client_id()
    return True if not configured else hmac.compare_digest(client_id, configured)


# ---- storage (same dual Postgres/SQLite pattern as gate/billing.py) ----

def _backend() -> str:
    return "pg" if os.environ.get("DATABASE_URL") else "sqlite"


def _db_path() -> Path:
    return Path(os.environ.get(
        "OAUTH_DB", Path(__file__).resolve().parent.parent / "oauth.db"))


_OAUTH_DDL = """
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    key_id INTEGER NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    key_id INTEGER NOT NULL,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    family TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


def _connect():
    if _backend() == "pg":
        import psycopg
        from psycopg.rows import dict_row
        conn = psycopg.connect(os.environ["DATABASE_URL"], row_factory=dict_row)
        statements = [s.strip() for s in _OAUTH_DDL.split(";") if s.strip()]
        with conn.cursor() as cur:
            for stmt in statements:
                cur.execute(stmt)
        conn.commit()
        return conn
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.executescript(_OAUTH_DDL)
    return conn


def _execute(conn, sql, params=()):
    if _backend() == "pg":
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---- token / code issuance ----

def _new_access_token(key_id: int, client_id: str, scope: str,
                      family: str) -> str:
    token = "gate_at_" + secrets.token_urlsafe(32)
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO oauth_tokens (token_hash, kind, key_id, "
                 "client_id, scope, family, expires_at, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 (_hash(token), "access", key_id, client_id, scope, family,
                  _iso(_now() + ACCESS_TOKEN_TTL), _iso(_now())))
    return token


def _new_refresh_token(key_id: int, client_id: str, scope: str) -> str:
    token = "gate_rt_" + secrets.token_urlsafe(32)
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO oauth_tokens (token_hash, kind, key_id, "
                 "client_id, scope, family, expires_at, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 (_hash(token), "refresh", key_id, client_id, scope,
                  _hash(token), _iso(_now() + REFRESH_TOKEN_TTL),
                  _iso(_now())))
    return token


def _revoke_family(family: str) -> None:
    """Revoke every token in a refresh-token family (rotation)."""
    with _connect() as conn:
        _execute(conn, "UPDATE oauth_tokens SET revoked = 1 WHERE family = ?",
                 (family,))


def _issue_code(key_id: int, client_id: str, redirect_uri: str,
                scope: str, code_challenge: str) -> str:
    code = secrets.token_urlsafe(32)
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO oauth_codes (code_hash, key_id, client_id, "
                 "redirect_uri, scope, code_challenge, expires_at, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 (_hash(code), key_id, client_id, redirect_uri, scope,
                  code_challenge, _iso(_now() + AUTH_CODE_TTL), _iso(_now())))
    return code


def resolve_access_token(token: str) -> dict | None:
    """Resolve a Bearer access token to its gate API-key row, or None.

    Used by the MCP tools (``mcp_server.py``) so an OAuth-authenticated
    HubSpot connection spends from the linked key exactly like an
    X-API-Key would. Expired or revoked tokens never resolve."""
    if not token:
        return None
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM oauth_tokens WHERE token_hash = ? AND kind = ? "
            "AND revoked = 0", (_hash(token.strip()), "access")).fetchone()
        if row is None:
            return None
        row = dict(row)
        if _parse_iso(row["expires_at"]) <= _now():
            return None
    return billing.get_key_by_id(row["key_id"])


def _pkce_ok(verifier: str, challenge: str) -> bool:
    """S256: challenge == base64url(SHA256(verifier)) without padding."""
    digest = hashlib.sha256(verifier.encode()).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(expected, challenge)


def _parse_scope(raw: str | None) -> list[str] | None:
    """Requested scopes, or None when any of them is unsupported."""
    if not (raw or "").strip():
        return [DEFAULT_SCOPE]
    scopes = (raw or "").split()
    if any(s not in SUPPORTED_SCOPES for s in scopes):
        return None
    return scopes


def _base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


# ---- discovery (RFC 8414 + RFC 9728) ----

@router.get("/.well-known/oauth-authorization-server")
def oauth_metadata(request: Request):
    """RFC 8414 authorization-server metadata — HubSpot fetches this
    from the domain root of the mcpUrl."""
    base = _base_url(request)
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": sorted(SUPPORTED_SCOPES),
        "token_endpoint_auth_methods_supported": [
            "client_secret_post", "client_secret_basic", "none"],
    }


@router.get("/.well-known/oauth-protected-resource/mcp")
def protected_resource_metadata(request: Request):
    """RFC 9728 protected-resource metadata for the /mcp endpoint —
    what MCP clients fetch to discover the authorization server."""
    base = _base_url(request)
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "scopes_supported": sorted(SUPPORTED_SCOPES),
        "bearer_methods_supported": ["header"],
    }


# ---- authorization endpoint (browser consent) ----

_AUTHORIZE_FORM = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect HubSpot to AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:60px auto;padding:0 16px;line-height:1.6}
h1{font-size:22px}input[type=password]{width:100%;box-sizing:border-box;padding:10px;font-family:monospace;margin:8px 0}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
.err{color:#b00020}.muted{color:#555;font-size:14px}code{word-break:break-all}</style></head><body>
<h1>🛡️ Connect to AI Code Security Gate</h1>
<p><b>__CLIENT_ID__</b> (HubSpot) wants to use your gate account to call
the MCP tools — scans and agent tools are billed from your key
(5¢ per scan after your 20 free scans, tool prices as listed).</p>
<p class="muted">Scopes: <code>__SCOPE__</code><br>
Will redirect back to: <code>__REDIRECT_URI__</code></p>
__ERROR__
<form method="post" action="/oauth/authorize">
<input type="hidden" name="client_id" value="__CLIENT_ID__">
<input type="hidden" name="redirect_uri" value="__REDIRECT_URI__">
<input type="hidden" name="scope" value="__SCOPE__">
<input type="hidden" name="state" value="__STATE__">
<input type="hidden" name="code_challenge" value="__CODE_CHALLENGE__">
<input type="hidden" name="code_challenge_method" value="S256">
<label for="api_key">Your gate API key (sk-gate-…)</label>
<input id="api_key" name="api_key" type="password" autocomplete="off"
placeholder="sk-gate-…" required>
<button type="submit">Allow HubSpot to use this key</button>
</form>
<p class="muted">Your key is never shown to HubSpot — it stays on this
server, and only an opaque OAuth token is handed to HubSpot. You can
revoke it any time by asking the owner (revocation endpoint:
POST /oauth/revoke).</p>
</body></html>"""


def _authorize_form(client_id: str, redirect_uri: str, scope: str,
                    state: str, code_challenge: str,
                    error: str = "") -> HTMLResponse:
    # Plain __TOKENS__ (not str.format) — the CSS braces would break .format.
    err = (f'<p class="err">{html.escape(error)}</p>' if error else "")
    page = (_AUTHORIZE_FORM
            .replace("__CLIENT_ID__", html.escape(client_id))
            .replace("__REDIRECT_URI__", html.escape(redirect_uri))
            .replace("__SCOPE__", html.escape(scope))
            .replace("__STATE__", html.escape(state or ""))
            .replace("__CODE_CHALLENGE__", html.escape(code_challenge))
            .replace("__ERROR__", err))
    return HTMLResponse(page)


def _redirect_error(redirect_uri: str, error: str, state: str | None,
                    description: str = ""):
    params = {"error": error}
    if description:
        params["error_description"] = description
    if state:
        params["state"] = state
    return RedirectResponse(
        redirect_uri + ("&" if "?" in redirect_uri else "?")
        + urllib.parse.urlencode(params), status_code=302)


@router.get("/oauth/authorize")
def authorize_get(request: Request):
    """Authorization request — validates the OAuth params, then shows
    the key + consent form. Errors that cannot be redirected (bad
    redirect URI, unknown client) return 400 HTML; the rest redirect
    back to the client with an OAuth error."""
    q = request.query_params
    client_id = q.get("client_id", "")
    redirect_uri = q.get("redirect_uri", "")
    scope_raw = q.get("scope", "")
    state = q.get("state", "")
    challenge = q.get("code_challenge", "")
    method = q.get("code_challenge_method", "")
    if q.get("response_type") != "code":
        return HTMLResponse(
            "<h1>Unsupported response_type — this server only issues "
            "authorization codes (response_type=code).</h1>", status_code=400)
    if not _client_id_ok(client_id):
        return HTMLResponse(
            "<h1>Unknown client_id.</h1>", status_code=400)
    if redirect_uri not in _allowed_redirect_uris():
        return HTMLResponse(
            "<h1>Unknown redirect_uri — this server only redirects to "
            "HubSpot's MCP callback (or a configured test URI).</h1>",
            status_code=400)
    scopes = _parse_scope(scope_raw)
    if scopes is None:
        return _redirect_error(redirect_uri, "invalid_scope", state,
                               "unsupported scope requested")
    if not challenge or method != "S256":
        return _redirect_error(redirect_uri, "invalid_request", state,
                               "PKCE code_challenge with method S256 is required")
    return _authorize_form(client_id, redirect_uri, " ".join(scopes),
                           state, challenge)


@router.post("/oauth/authorize")
async def authorize_post(request: Request):
    """Consent submit — validates the pasted gate key, issues a
    single-use authorization code, and redirects to the client."""
    form = await request.form()
    client_id = str(form.get("client_id", ""))
    redirect_uri = str(form.get("redirect_uri", ""))
    scope_raw = str(form.get("scope", ""))
    state = str(form.get("state", ""))
    challenge = str(form.get("code_challenge", ""))
    api_key = str(form.get("api_key", "")).strip()
    if not _client_id_ok(client_id):
        return HTMLResponse("<h1>Unknown client_id.</h1>", status_code=400)
    if redirect_uri not in _allowed_redirect_uris():
        return HTMLResponse("<h1>Unknown redirect_uri.</h1>", status_code=400)
    scopes = _parse_scope(scope_raw)
    if scopes is None:
        return _redirect_error(redirect_uri, "invalid_scope", state,
                               "unsupported scope requested")
    if not challenge:
        return _redirect_error(redirect_uri, "invalid_request", state,
                               "PKCE code_challenge is required")
    key_row = billing.verify_key(api_key)
    if key_row is None:
        return _authorize_form(client_id, redirect_uri, " ".join(scopes),
                               state, challenge,
                               error="Invalid API key — check the key "
                                     "and try again.")
    code = _issue_code(key_row["id"], client_id, redirect_uri,
                       " ".join(scopes), challenge)
    params = {"code": code}
    if state:
        params["state"] = state
    return RedirectResponse(
        redirect_uri + ("&" if "?" in redirect_uri else "?")
        + urllib.parse.urlencode(params), status_code=302)


# ---- token endpoint ----

def _token_error(error: str, description: str = "", status: int = 400):
    body = {"error": error}
    if description:
        body["error_description"] = description
    return JSONResponse(body, status_code=status)


def _client_secret(request: Request, data: dict) -> str:
    """Client secret from the form body, or HTTP Basic auth."""
    if data.get("client_secret"):
        return str(data["client_secret"])
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:]).decode()
        except Exception:
            return ""
        _, _, secret = decoded.partition(":")
        return secret
    return ""


async def _token_params(request: Request) -> dict:
    ctype = request.headers.get("Content-Type", "")
    if "application/x-www-form-urlencoded" in ctype or "multipart/form-data" in ctype:
        form = await request.form()
        return {k: str(v) for k, v in form.items()}
    try:
        body = await request.json()
        return {k: str(v) for k, v in (body or {}).items()}
    except Exception:
        return {}


@router.post("/oauth/token")
async def token(request: Request):
    """Exchange an authorization code (PKCE-checked) or a refresh
    token for a new access + refresh token pair. Always returns a
    refresh token — HubSpot requires one."""
    data = await _token_params(request)
    grant = data.get("grant_type", "")
    client_id = data.get("client_id", "")
    if not _client_id_ok(client_id):
        return _token_error("invalid_client", "unknown client_id", 401)
    configured_secret = _configured_client_secret()
    if configured_secret:
        given = _client_secret(request, data)
        if not given or not hmac.compare_digest(given, configured_secret):
            return _token_error("invalid_client",
                                "client_secret missing or incorrect", 401)
    if grant == "authorization_code":
        return _exchange_code(data)
    if grant == "refresh_token":
        return _exchange_refresh(data)
    return _token_error("unsupported_grant_type",
                        "only authorization_code and refresh_token are supported")


def _exchange_code(data: dict):
    code = data.get("code", "")
    redirect_uri = data.get("redirect_uri", "")
    verifier = data.get("code_verifier", "")
    client_id = data.get("client_id", "")
    if not code or not verifier:
        return _token_error("invalid_request",
                            "code and code_verifier are required")
    with _connect() as conn:
        row = _execute(conn, "SELECT * FROM oauth_codes WHERE code_hash = ?",
                       (_hash(code),)).fetchone()
        if row is None:
            return _token_error("invalid_grant", "unknown authorization code")
        row = dict(row)
        if row["used"]:
            return _token_error("invalid_grant",
                                "authorization code already used")
        if _parse_iso(row["expires_at"]) <= _now():
            return _token_error("invalid_grant",
                                "authorization code expired")
        if row["client_id"] != client_id:
            return _token_error("invalid_grant", "client_id mismatch")
        if row["redirect_uri"] != redirect_uri:
            return _token_error("invalid_grant", "redirect_uri mismatch")
        if not _pkce_ok(verifier, row["code_challenge"]):
            return _token_error("invalid_grant",
                                "PKCE code_verifier does not match the challenge")
        _execute(conn, "UPDATE oauth_codes SET used = 1 WHERE code_hash = ?",
                 (_hash(code),))
    scope = row["scope"]
    key_id = row["key_id"]
    refresh = _new_refresh_token(key_id, client_id, scope)
    access = _new_access_token(key_id, client_id, scope, _hash(refresh))
    return {
        "access_token": access, "token_type": "Bearer",
        "expires_in": int(ACCESS_TOKEN_TTL.total_seconds()),
        "refresh_token": refresh, "scope": scope,
    }


def _exchange_refresh(data: dict):
    token = data.get("refresh_token", "")
    client_id = data.get("client_id", "")
    if not token:
        return _token_error("invalid_request", "refresh_token is required")
    with _connect() as conn:
        row = _execute(
            conn,
            "SELECT * FROM oauth_tokens WHERE token_hash = ? AND kind = ? "
            "AND revoked = 0", (_hash(token), "refresh")).fetchone()
        if row is None:
            return _token_error("invalid_grant", "unknown refresh token")
        row = dict(row)
        if _parse_iso(row["expires_at"]) <= _now():
            return _token_error("invalid_grant", "refresh token expired")
        if row["client_id"] != client_id:
            return _token_error("invalid_grant", "client_id mismatch")
    # Rotation: the old family dies, a fresh pair is issued.
    _revoke_family(row["family"])
    scope = row["scope"]
    key_id = row["key_id"]
    refresh = _new_refresh_token(key_id, client_id, scope)
    access = _new_access_token(key_id, client_id, scope, _hash(refresh))
    return {
        "access_token": access, "token_type": "Bearer",
        "expires_in": int(ACCESS_TOKEN_TTL.total_seconds()),
        "refresh_token": refresh, "scope": scope,
    }


# ---- revocation (RFC 7009) ----

@router.post("/oauth/revoke")
async def revoke(request: Request):
    """Revoke an access or refresh token. Always 200 — unknown tokens
    are not an error (RFC 7009)."""
    data = await _token_params(request)
    token = data.get("token", "")
    if token:
        with _connect() as conn:
            row = _execute(conn,
                           "SELECT kind, family FROM oauth_tokens "
                           "WHERE token_hash = ?", (_hash(token),)).fetchone()
            if row is not None:
                row = dict(row)
                if row["kind"] == "refresh":
                    _revoke_family(row["family"])
                else:
                    _execute(conn, "UPDATE oauth_tokens SET revoked = 1 "
                                   "WHERE token_hash = ?", (_hash(token),))
    return {"ok": True}
