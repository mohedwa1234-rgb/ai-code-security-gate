# Claude — custom-connector test + directory prep

PREP ONLY. Nothing here has been submitted to claude.ai/directory/manage.
Directory submission is the owner's step afterwards (needs Claude Pro
$20/month — he has none yet).

## What the gate server now supports (2026-12-10)

- **Dynamic Client Registration (DCR, RFC 7591)** —
  `POST /.well-known/oauth-authorization-server` advertises
  `registration_endpoint: /oauth/register`; Claude registers its own
  client instead of a pre-configured one. Public clients register
  with `token_endpoint_auth_method: "none"`.
- **CIMD** (`client_id_metadata_document_supported: true`) — a
  `client_id` that is an HTTPS URL is fetched and validated
  (public host only, 5 s timeout, 32 KiB cap, 10-minute cache).
- **Redirect URIs**: `https://claude.ai/api/mcp/auth_callback` for
  hosted Claude surfaces, plus loopback
  `http://localhost:<any-port>/...` and
  `http://127.0.0.1:<any-port>/...` for Claude Code / MCP Inspector.
- **PKCE S256** (required, advertised), 10-second limit on
  discovery/registration/token endpoints, RFC 8707 `resource`
  indicators (`{base}/mcp`), and a `WWW-Authenticate` header
  pointing at `/.well-known/oauth-protected-resource/mcp` on any
  HTTP 401 from `/mcp`.
- Tool annotations: every MCP tool already has a `title` plus
  `readOnlyHint` / `destructiveHint` (the `_ann()` helper in
  `mcp_server.py`) — what Claude requires.

Existing auth is untouched: X-API-Key still works exactly as before,
and Bearer OAuth is the last fallback in `mcp_server.py`.

## Test as a Claude custom connector (before any directory submission)

1. In Claude: Settings → Connectors (or Customize → Connectors) →
   **Add custom connector**.
2. Server URL: `https://ai-code-security-gate.onrender.com/mcp`
3. Authentication: **OAuth**. Claude discovers
   `/.well-known/oauth-authorization-server`, registers via DCR, and
   redirects to `/oauth/authorize` with PKCE.
4. On the consent page, paste your own gate API key (`sk-gate-…`)
   and approve. The key never leaves this server — Claude only gets
   an opaque OAuth token, billed from that key exactly like an
   X-API-Key (5¢/scan after 20 free scans; tools 1–13¢).
5. Back in Claude, ask: *"Scan this code before I merge it"* and
   paste a file with a leaked secret — expect a FAIL verdict naming
   the secret. Then a clean file — expect PASS.
6. If the connector fails to connect, check in order:
   `/.well-known/oauth-authorization-server` (must list
   `registration_endpoint` + `client_id_metadata_document_supported`),
   `/.well-known/oauth-protected-resource/mcp`, then `/health`.
   The consent page must show the client name (claude.ai for the
   hosted flow).

## Test the same flow without Claude (MCP Inspector)

```bash
npx @modelcontextprotocol/inspector
# Transport: Streamable HTTP
# URL: https://ai-code-security-gate.onrender.com/mcp
# Auth: OAuth 2.0 (DCR) — the Inspector registers itself and uses a
# loopback redirect, which the server accepts.
```

## Directory submission (owner's step, later)

Submit at claude.ai/directory/manage (needs Claude Pro). The form
will ask for the MCP server URL, OAuth details, 3 use cases, and
attestations. Keep the custom-connector test above passing first —
the directory reviewers test the same flow.
