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

Claude + ChatGPT directory listings (added 2026-12-10, see
``claude/README.md`` and ``chatgpt/README.md``) need three things
HubSpot does not:
  * Dynamic Client Registration (DCR, RFC 7591) —
    ``POST /oauth/register``. Claude and ChatGPT register their own
    client instead of a pre-configured one. Registered clients are
    stored in ``oauth_clients`` (client_id, hashed secret, redirect
    URIs, grant types). Client secrets are optional: public clients
    register with ``token_endpoint_auth_method: "none"``.
  * Client ID Metadata Document (CIMD, RFC 7591 section 7 /
    RFC 9728) — when ``client_id`` is an HTTPS URL, the server fetches
    it (public IP only, 5 s timeout, 32 KiB cap, 10-minute cache) and
    validates its ``redirect_uris`` / ``grant_types`` /
    ``token_endpoint_auth_method``. Advertised in metadata as
    ``client_id_metadata_document_supported: true``.
  * Fixed platform redirect URIs (see Claude's "MCP" docs and
    OpenAI's "Integrate with ChatGPT" docs — both verified
    2026-12-10):
      Claude:  ``https://claude.ai/api/mcp/auth_callback``
      ChatGPT: ``https://chatgpt.com/connector_platform_oauth_redirect``
               (stable URI; used only when the server advertises
               ``authorization_response_iss_parameter_supported`` and
               returns ``iss`` in every authorization response —
               RFC 9207 — which this server does), plus the
               per-callback form
               ``https://chatgpt.com/connector/oauth/<callback_id>``.
    Loopback redirects (``http://localhost:<any-port>/...`` and
    ``http://127.0.0.1:<any-port>/...``) are also accepted, for
    Claude Code and MCP Inspector testing.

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
import ipaddress
import json
import os
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import billing

router = APIRouter()

# HubSpot's fixed MCP callback. Extra URIs (local testing) come from
# HUBSPOT_OAUTH_REDIRECT_URIS.
HUBSPOT_REDIRECT_URI = "https://oauth-redirect.hubspot.com/callback/mcp_server"

# Platform redirect URIs, verified against the official docs 2026-12-10.
# Claude (Claude docs, "MCP" — custom-connector OAuth): the hosted
# Claude surfaces redirect to this one fixed URI.
CLAUDE_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
# ChatGPT (OpenAI docs, "Integrate with ChatGPT" — OAuth):
# the stable platform redirect. ChatGPT uses it only when the
# authorization server advertises RFC 9207 issuer identification
# (authorization_response_iss_parameter_supported) and returns iss in
# every authorization response. ChatGPT also shows a callback-ID-
# specific URI, https://chatgpt.com/connector/oauth/<callback_id>,
# on the MCP server's management page when the stable URI cannot be
# used; that form is accepted below too. Both forms were verified
# against OpenAI's docs and the platform's published guidance
# 2026-12-10.
CHATGPT_REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_REDIRECT_PREFIX = "https://chatgpt.com/connector/oauth/"

# Dynamic Client Registration (RFC 7591): client IDs this server
# issues start with this prefix; secrets (when issued) with this one.
DCR_CLIENT_ID_PREFIX = "gate_dcr_"
DCR_CLIENT_SECRET_PREFIX = "gate_dcs_"
# Token endpoint auth methods this server actually implements.
TOKEN_AUTH_METHODS = ["none", "client_secret_post", "client_secret_basic"]

# CIMD fetch limits (RFC 7591 sec. 7): public HTTPS only, short
# timeout, small body, in-memory cache.
CIMD_TIMEOUT_SECONDS = 5
CIMD_MAX_BYTES = 32 * 1024
CIMD_CACHE_TTL_SECONDS = 600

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


def _configured_redirect_uris() -> list[str]:
    uris = []
    for part in os.environ.get("HUBSPOT_OAUTH_REDIRECT_URIS", "").split(","):
        part = part.strip()
        if part:
            uris.append(part)
    return uris


def _is_loopback_redirect(uri: str) -> bool:
    """Loopback redirect URIs (RFC 8252 sec. 7.3): any port, any path,
    HTTP only, on localhost / 127.0.0.1. Used by Claude Code and MCP
    Inspector. The port is intentionally not pinned — native apps pick
    a free ephemeral port per run."""
    try:
        p = urllib.parse.urlparse(uri)
    except ValueError:
        return False
    return p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1")


def _is_allowed_redirect_uri(uri: str) -> bool:
    """Global redirect-URI policy. A URI is allowed when it is one of
    the fixed platform callbacks (HubSpot, Claude, ChatGPT), a
    ChatGPT callback-ID URI, a loopback URI, or an env-configured
    extra. Everything else is rejected — never echo an arbitrary
    redirect back to a caller (open-redirector)."""
    if not uri:
        return False
    if uri in (HUBSPOT_REDIRECT_URI, CLAUDE_REDIRECT_URI,
               CHATGPT_REDIRECT_URI):
        return True
    if uri in _configured_redirect_uris():
        return True
    if uri.startswith(CHATGPT_REDIRECT_PREFIX) and \
            len(uri) > len(CHATGPT_REDIRECT_PREFIX):
        return True
    return _is_loopback_redirect(uri)


def _allowed_redirect_uris() -> list[str]:
    """The fixed + configured URIs, for error messages and the
    consent page. Loopback and ChatGPT callback-ID URIs are allowed
    by pattern (see _is_allowed_redirect_uri) and not listed here."""
    return [HUBSPOT_REDIRECT_URI, CLAUDE_REDIRECT_URI,
            CHATGPT_REDIRECT_URI] + _configured_redirect_uris()


# ---- CIMD (Client ID Metadata Document, RFC 7591 sec. 7) ----

_cimd_cache: dict[str, tuple[float, dict | None]] = {}


def _fetch_cimd(client_id: str) -> dict | None:
    """Fetch + validate a Client ID Metadata Document.

    ``client_id`` must be an HTTPS URL on a public host (no
    loopback / private / link-local IPs, no credentials in the URL).
    Returns the validated document dict, or None when the URL is not
    a CIMD URL or the document fails validation. Results are cached
    for CIMD_CACHE_TTL_SECONDS. Network failures also return None —
    callers fall back to the plain client_id rule.
    """
    if not (client_id.startswith("https://") and "://" in client_id):
        return None
    now = time.time()
    cached = _cimd_cache.get(client_id)
    if cached and now - cached[0] < CIMD_CACHE_TTL_SECONDS:
        return cached[1]
    doc: dict | None = None
    try:
        p = urllib.parse.urlparse(client_id)
        if p.username or p.password:
            raise ValueError("CIMD URL must not embed credentials")
        host = (p.hostname or "").lower()
        if not host or host in ("localhost",) or host.endswith(".local"):
            raise ValueError("non-public CIMD host")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None  # DNS name, not an IP literal
        if ip is not None and not ip.is_global:
            raise ValueError("non-public CIMD IP")
        req = urllib.request.Request(
            client_id, headers={"Accept": "application/json",
                                "User-Agent": "ai-code-security-gate-oauth/1.0"})
        with urllib.request.urlopen(req, timeout=CIMD_TIMEOUT_SECONDS) as resp:
            raw = resp.read(CIMD_MAX_BYTES + 1)
        if len(raw) > CIMD_MAX_BYTES:
            raise ValueError("CIMD too large")
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("CIMD is not a JSON object")
        redirect_uris = parsed.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris \
                or not all(isinstance(u, str) and u for u in redirect_uris):
            raise ValueError("CIMD redirect_uris missing/empty")
        grant_types = parsed.get("grant_types") or ["authorization_code"]
        if "authorization_code" not in grant_types:
            raise ValueError("CIMD grant_types lacks authorization_code")
        response_types = parsed.get("response_types") or ["code"]
        if "code" not in response_types:
            raise ValueError("CIMD response_types lacks code")
        auth_method = parsed.get("token_endpoint_auth_method") or "none"
        if auth_method not in TOKEN_AUTH_METHODS + ["private_key_jwt"]:
            raise ValueError("CIMD token_endpoint_auth_method unsupported")
        doc = parsed
    except Exception:
        doc = None
    _cimd_cache[client_id] = (now, doc)
    return doc


def _client_id_ok(client_id: str) -> bool:
    """A client_id is accepted when it is non-empty and one of:
      * the configured HubSpot app client ID;
      * a client registered via DCR (``gate_dcr_...``);
      * an HTTPS URL whose CIMD document fetches and validates;
      * (only when NO client ID is configured) any other non-empty
        ID — the pre-HubSpot test mode. When an ID IS configured,
        unregistered plain IDs are rejected.
    The configured ID is one recognized client among others, not
    the only one — otherwise setting it would break Claude/ChatGPT
    DCR + CIMD clients."""
    if not client_id:
        return False
    configured = _configured_client_id()
    if configured and hmac.compare_digest(client_id, configured):
        return True
    if client_id.startswith(DCR_CLIENT_ID_PREFIX):
        row = _fetchone(
            "SELECT client_id FROM oauth_clients WHERE client_id = ?",
            (client_id,))
        return row is not None
    if client_id.startswith("https://"):
        return _fetch_cimd(client_id) is not None
    return not configured


def _client_secret_ok(client_id: str, secret: str | None) -> bool:
    """Enforce a client secret only where one was actually issued:
    the configured HubSpot secret (for the HubSpot client), or a
    DCR-issued secret. Public clients (no secret issued) need none.
    Legacy mode: when a secret is configured but NO client ID is
    configured, the secret gates the token endpoint for every
    client (the single-client deployment the original tests cover)."""
    configured_id = _configured_client_id()
    configured_secret = _configured_client_secret()
    if configured_secret and not configured_id:
        return bool(secret) and hmac.compare_digest(secret, configured_secret)
    if configured_id and configured_secret \
            and hmac.compare_digest(client_id, configured_id):
        return bool(secret) and hmac.compare_digest(secret, configured_secret)
    if client_id.startswith(DCR_CLIENT_ID_PREFIX):
        row = _fetchone(
            "SELECT client_secret_hash FROM oauth_clients "
            "WHERE client_id = ?", (client_id,))
        if row and row["client_secret_hash"]:
            return bool(secret) and hmac.compare_digest(
                _hash(secret or ""), row["client_secret_hash"])
    return True


def _redirect_uri_ok(client_id: str, redirect_uri: str) -> bool:
    """A redirect is allowed when it passes the global policy AND,
    for registered clients, is one of the URIs that client registered
    (DCR) or declared (CIMD). Unregistered clients use the global
    policy alone."""
    if not _is_allowed_redirect_uri(redirect_uri):
        return False
    if client_id.startswith(DCR_CLIENT_ID_PREFIX):
        row = _fetchone(
            "SELECT redirect_uris FROM oauth_clients WHERE client_id = ?",
            (client_id,))
        if row:
            try:
                registered = json.loads(row["redirect_uris"])
            except (ValueError, TypeError):
                registered = []
            return redirect_uri in registered
        return False
    if client_id.startswith("https://"):
        doc = _fetch_cimd(client_id)
        if doc is None:
            return False
        return redirect_uri in doc.get("redirect_uris", [])
    return True


def _client_display_name(client_id: str) -> str:
    """Short friendly name for the consent page."""
    if _configured_client_id() and hmac.compare_digest(
            client_id, _configured_client_id()):
        return "HubSpot"
    if client_id.startswith("https://"):
        host = urllib.parse.urlparse(client_id).hostname or client_id
        return host
    return "the connecting app"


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
    resource TEXT,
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
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash TEXT,
    redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'mcp',
    created_at TEXT NOT NULL
);
"""


def _migrate(conn) -> None:
    """Add columns that older databases lack. CREATE TABLE IF NOT
    EXISTS only creates missing tables, it never alters existing
    ones — so the `resource` column (RFC 8707, added 2026-12-10)
    needs an explicit ALTER here."""
    try:
        if _backend() == "pg":
            with conn.cursor() as cur:
                cur.execute("ALTER TABLE oauth_codes "
                            "ADD COLUMN IF NOT EXISTS resource TEXT")
            conn.commit()
        else:
            cols = [r[1] for r in conn.execute(
                "PRAGMA table_info(oauth_codes)")]
            if "resource" not in cols:
                conn.execute("ALTER TABLE oauth_codes "
                             "ADD COLUMN resource TEXT")
                conn.commit()
    except Exception:
        # Migration must never break the OAuth server; a missing
        # column only means resource validation is skipped.
        pass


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
        _migrate(conn)
        return conn
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.executescript(_OAUTH_DDL)
    _migrate(conn)
    return conn


def _execute(conn, sql, params=()):
    if _backend() == "pg":
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def _fetchone(sql, params=()):
    """One row or None. Rows are dicts on Postgres (plain dict) and
    sqlite3.Row on SQLite — ALWAYS access by column name
    (row["col"]), never by index: psycopg's dict rows raise KeyError
    on row[0], which 500s the live server while SQLite tests pass."""
    with _connect() as conn:
        cur = _execute(conn, sql, params)
        return cur.fetchone()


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
                scope: str, code_challenge: str,
                resource: str | None = None) -> str:
    code = secrets.token_urlsafe(32)
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO oauth_codes (code_hash, key_id, client_id, "
                 "redirect_uri, scope, code_challenge, resource, "
                 "expires_at, created_at) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (_hash(code), key_id, client_id, redirect_uri, scope,
                  code_challenge, resource,
                  _iso(_now() + AUTH_CODE_TTL), _iso(_now())))
    return code


def _resource_ok(resource: str | None, base: str) -> bool:
    """RFC 8707 resource indicator: absent is fine; when present it
    must name this server's MCP resource (``{base}/mcp``) or the
    server root (``{base}``)."""
    if not resource:
        return True
    return resource in (f"{base}/mcp", base)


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
    """RFC 8414 authorization-server metadata — HubSpot, Claude and
    ChatGPT fetch this from the domain root of the mcpUrl."""
    base = _base_url(request)
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "revocation_endpoint": f"{base}/oauth/revoke",
        # Dynamic Client Registration (RFC 7591) — Claude and ChatGPT
        # register their own client here instead of a pre-configured one.
        "registration_endpoint": f"{base}/oauth/register",
        # Client ID Metadata Document (RFC 7591 sec. 7 / RFC 9728) —
        # a client_id that is an HTTPS URL is fetched and validated.
        "client_id_metadata_document_supported": True,
        # RFC 9207 issuer identification — ChatGPT uses its stable
        # redirect URI only when this is advertised AND iss is
        # returned in every authorization response (it is).
        "authorization_response_iss_parameter_supported": True,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": sorted(SUPPORTED_SCOPES),
        "token_endpoint_auth_methods_supported": TOKEN_AUTH_METHODS,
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
        "resource_documentation": base,
    }


# ---- authorization endpoint (browser consent) ----

_AUTHORIZE_FORM = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect to AI Code Security Gate</title>
<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:60px auto;padding:0 16px;line-height:1.6}
h1{font-size:22px}input[type=password]{width:100%;box-sizing:border-box;padding:10px;font-family:monospace;margin:8px 0}
button{background:#111;color:#fff;border:0;padding:12px 22px;font-size:16px;cursor:pointer;border-radius:8px}
.err{color:#b00020}.muted{color:#555;font-size:14px}code{word-break:break-all}</style></head><body>
<h1>🛡️ Connect to AI Code Security Gate</h1>
<p><b>__CLIENT_NAME__</b> wants to use your gate account to call
the MCP tools — scans and agent tools are billed from your key
(free scans first — 200 per new key until 31 Dec 2026, 20 after that;
then 5¢ per scan, tool prices as listed).</p>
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
<input type="hidden" name="resource" value="__RESOURCE__">
<label for="api_key">Your gate API key (sk-gate-…)</label>
<input id="api_key" name="api_key" type="password" autocomplete="off"
placeholder="sk-gate-…" required>
<button type="submit">Allow __CLIENT_NAME__ to use this key</button>
</form>
<p class="muted">Your key is never shown to __CLIENT_NAME__ — it stays on
this server, and only an opaque OAuth token is handed over. You can
revoke it any time (revocation endpoint: POST /oauth/revoke).</p>
</body></html>"""


def _authorize_form(client_id: str, redirect_uri: str, scope: str,
                    state: str, code_challenge: str,
                    error: str = "", resource: str = "") -> HTMLResponse:
    # Plain __TOKENS__ (not str.format) — the CSS braces would break .format.
    err = (f'<p class="err">{html.escape(error)}</p>' if error else "")
    page = (_AUTHORIZE_FORM
            .replace("__CLIENT_ID__", html.escape(client_id))
            .replace("__CLIENT_NAME__",
                     html.escape(_client_display_name(client_id)))
            .replace("__REDIRECT_URI__", html.escape(redirect_uri))
            .replace("__SCOPE__", html.escape(scope))
            .replace("__STATE__", html.escape(state or ""))
            .replace("__CODE_CHALLENGE__", html.escape(code_challenge))
            .replace("__RESOURCE__", html.escape(resource or ""))
            .replace("__ERROR__", err))
    return HTMLResponse(page)


def _redirect_error(redirect_uri: str, error: str, state: str | None,
                    description: str = "", iss: str = ""):
    """OAuth error redirect. RFC 9207: when the server advertises
    issuer identification, the authorization response (success AND
    error) carries ``iss`` — ChatGPT requires it for its stable
    redirect URI."""
    params = {"error": error}
    if description:
        params["error_description"] = description
    if state:
        params["state"] = state
    if iss:
        params["iss"] = iss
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
    resource = q.get("resource", "")
    base = _base_url(request)
    if q.get("response_type") != "code":
        return HTMLResponse(
            "<h1>Unsupported response_type — this server only issues "
            "authorization codes (response_type=code).</h1>", status_code=400)
    if not _client_id_ok(client_id):
        return HTMLResponse(
            "<h1>Unknown client_id.</h1>", status_code=400)
    if not _redirect_uri_ok(client_id, redirect_uri):
        return HTMLResponse(
            "<h1>Unknown redirect_uri — this server only redirects to "
            "the client's registered callback (HubSpot, Claude, "
            "ChatGPT, loopback, or a configured test URI).</h1>",
            status_code=400)
    if not _resource_ok(resource, base):
        return _redirect_error(redirect_uri, "invalid_target", state,
                               "resource must be this server's /mcp "
                               "endpoint", iss=base)
    scopes = _parse_scope(scope_raw)
    if scopes is None:
        return _redirect_error(redirect_uri, "invalid_scope", state,
                               "unsupported scope requested", iss=base)
    if not challenge or method != "S256":
        return _redirect_error(redirect_uri, "invalid_request", state,
                               "PKCE code_challenge with method S256 is "
                               "required", iss=base)
    return _authorize_form(client_id, redirect_uri, " ".join(scopes),
                           state, challenge, resource=resource)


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
    resource = str(form.get("resource", "") or "")
    api_key = str(form.get("api_key", "")).strip()
    base = _base_url(request)
    if not _client_id_ok(client_id):
        return HTMLResponse("<h1>Unknown client_id.</h1>", status_code=400)
    if not _redirect_uri_ok(client_id, redirect_uri):
        return HTMLResponse("<h1>Unknown redirect_uri.</h1>", status_code=400)
    if not _resource_ok(resource, base):
        return _redirect_error(redirect_uri, "invalid_target", state,
                               "resource must be this server's /mcp "
                               "endpoint", iss=base)
    scopes = _parse_scope(scope_raw)
    if scopes is None:
        return _redirect_error(redirect_uri, "invalid_scope", state,
                               "unsupported scope requested", iss=base)
    if not challenge:
        return _redirect_error(redirect_uri, "invalid_request", state,
                               "PKCE code_challenge is required", iss=base)
    key_row = billing.verify_key(api_key)
    if key_row is None:
        return _authorize_form(client_id, redirect_uri, " ".join(scopes),
                               state, challenge,
                               error="Invalid API key — check the key "
                                     "and try again.", resource=resource)
    code = _issue_code(key_row["id"], client_id, redirect_uri,
                       " ".join(scopes), challenge,
                       resource=resource or None)
    params = {"code": code, "iss": base}
    if state:
        params["state"] = state
    return RedirectResponse(
        redirect_uri + ("&" if "?" in redirect_uri else "?")
        + urllib.parse.urlencode(params), status_code=302)


# ---- Dynamic Client Registration (RFC 7591) ----

@router.post("/oauth/register")
async def register(request: Request):
    """Register a new OAuth client (Claude, ChatGPT, MCP Inspector,
    Claude Code). Public clients register with
    ``token_endpoint_auth_method: "none"``; confidential clients get
    a secret back (shown ONCE, stored only as a hash).

    Accepted metadata: ``redirect_uris`` (required, every URI must
    pass the global redirect policy), ``grant_types`` (default
    ``["authorization_code", "refresh_token"]``), ``response_types``
    (default ``["code"]``), ``token_endpoint_auth_method`` (default
    ``"none"`` — this server implements ``none``,
    ``client_secret_post`` and ``client_secret_basic``; it does NOT
    implement ``private_key_jwt``, so a client that can only do
    ``private_key_jwt`` must use a different auth method here),
    ``scope`` (default ``"mcp"``, must be a subset of the supported
    scopes). Unknown fields are ignored. Returns 201 with the
    registered metadata, per RFC 7591 sec. 3.2."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "request body must be a JSON object"},
            status_code=400)
    if not isinstance(body, dict):
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "request body must be a JSON object"},
            status_code=400)
    redirect_uris = body.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris \
            or not all(isinstance(u, str) and u for u in redirect_uris):
        return JSONResponse(
            {"error": "invalid_redirect_uri",
             "error_description": "redirect_uris must be a non-empty "
                                  "list of URIs"},
            status_code=400)
    for uri in redirect_uris:
        if not _is_allowed_redirect_uri(uri):
            return JSONResponse(
                {"error": "invalid_redirect_uri",
                 "error_description": f"redirect URI not allowed: {uri}"},
                status_code=400)
    grant_types = body.get("grant_types") or [
        "authorization_code", "refresh_token"]
    if not isinstance(grant_types, list) \
            or not set(grant_types) <= {"authorization_code", "refresh_token"} \
            or "authorization_code" not in grant_types:
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "grant_types must include "
                                  "authorization_code and only use "
                                  "authorization_code / refresh_token"},
            status_code=400)
    response_types = body.get("response_types") or ["code"]
    if not isinstance(response_types, list) \
            or not set(response_types) <= {"code"}:
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "response_types must be [\"code\"]"},
            status_code=400)
    auth_method = body.get("token_endpoint_auth_method") or "none"
    if auth_method not in TOKEN_AUTH_METHODS:
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "token_endpoint_auth_method must be "
                                  "one of: " + ", ".join(TOKEN_AUTH_METHODS)},
            status_code=400)
    scope_raw = str(body.get("scope") or DEFAULT_SCOPE)
    scopes = _parse_scope(scope_raw)
    if scopes is None:
        return JSONResponse(
            {"error": "invalid_client_metadata",
             "error_description": "unsupported scope requested"},
            status_code=400)

    client_id = DCR_CLIENT_ID_PREFIX + secrets.token_hex(12)
    secret = None
    secret_hash = None
    if auth_method != "none":
        secret = DCR_CLIENT_SECRET_PREFIX + secrets.token_urlsafe(32)
        secret_hash = _hash(secret)
    issued_at = int(time.time())
    with _connect() as conn:
        _execute(conn,
                 "INSERT INTO oauth_clients (client_id, "
                 "client_secret_hash, redirect_uris, grant_types, scope, "
                 "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                 (client_id, secret_hash, json.dumps(redirect_uris),
                  json.dumps(grant_types), " ".join(scopes),
                  _iso(_now())))
    resp = {
        "client_id": client_id,
        "client_id_issued_at": issued_at,
        "client_secret_expires_at": 0,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": response_types,
        "token_endpoint_auth_method": auth_method,
        "scope": " ".join(scopes),
    }
    if secret is not None:
        resp["client_secret"] = secret
    return JSONResponse(resp, status_code=201)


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
    # A secret is enforced only where one was actually issued
    # (configured HubSpot secret, or a DCR-issued secret). Public
    # clients — Claude, ChatGPT, Inspector — send none.
    if not _client_secret_ok(client_id, _client_secret(request, data) or None):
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
        # RFC 8707: when the code was bound to a resource, the token
        # request must name the same resource (or none).
        bound_resource = row.get("resource")
        requested_resource = data.get("resource", "")
        if bound_resource and requested_resource \
                and bound_resource != requested_resource:
            return _token_error("invalid_target",
                                "resource does not match the authorization request")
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
