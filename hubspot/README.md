# HubSpot MCP listing — what is ready and what is still needed

The gate's OAuth 2.1 wrapper (`gate/oauth.py`) is built, tested and
live — this folder is the HubSpot-side half: the component template
and the exact listing path. Nothing here contains a secret.

## Already done (in this repo)

- OAuth 2.1 authorization server with PKCE (S256), RFC 8414 metadata
  at `/.well-known/oauth-authorization-server`, RFC 9728 metadata at
  `/.well-known/oauth-protected-resource/mcp`, `/oauth/authorize`
  (browser key + consent), `/oauth/token` (authorization_code +
  refresh_token, rotation), `/oauth/revoke`.
- `Authorization: Bearer` tokens work on `/mcp` and spend from the
  linked gate key exactly like an X-API-Key; the X-API-Key path is
  unchanged (header → api_key arg → GATE_API_KEY env → Bearer).
- Official MCP Registry listing (io.github.mohedwa1234-rgb/ai-code-security-gate)
  and a Healthy Glama connector page — both required for HubSpot.
- `websiteUrl` (landing page) and `privacyPolicyUrl` (`/privacy`)
  are live.

## Template

`mcp-server-hsmeta.json` — copy into a HubSpot CLI project at
`src/app/mcp-server/<name>-hsmeta.json` and replace
`REPLACE_WITH_HUBSPOT_APP_CLIENT_ID` with the app's client ID (Auth
tab, after `hs project upload`). `requiredScopes` here are the
gate's own OAuth scopes (`mcp` + `offline_access` so HubSpot gets
the refresh token it requires), NOT HubSpot CRM scopes — the gate
never reads HubSpot data.

## Listing path (HubSpot side — NOT in this repo)

1. HubSpot developer account (free) + HubSpot CLI (`hs account auth`).
2. New standalone app in a CLI project, `platformVersion`
   `2027.03-beta` or newer in `hsproject.json`; top-level
   `app-hsmeta.json` with `isUserLevel: true` and `oauth` in scopes
   (required even though the gate never reads HubSpot data).
3. Add the `mcp-server` component from the template above.
4. `hs project upload`, install the app in a test account, **Test
   connection** from the MCP server component (the OAuth handshake
   runs against this server's `/oauth/authorize` + `/oauth/token`).
5. Use the feature-flags API to set `hs-release-mcp-server` to `ON`
   for up to 5 test accounts. Marketplace-distributed apps need
   Ecosystem review before installed customers can use the server.
6. **3 unaffiliated installs with OAuth activity in the last 30
   days** (production accounts, not test accounts or your own
   portals) — required before a listing can be submitted.
7. PromptArmor intake, a short demo video (component config +
   connection test + at least one successful tool invocation in
   Breeze), and the listing fields (`mcpUseCases` 1–5, `mcpTools` ≥1
   — both already in the template).
8. Optional hardening once the app exists: set
   `HUBSPOT_MCP_CLIENT_ID` (the app's client ID) and
   `HUBSPOT_MCP_CLIENT_SECRET` on Render so the OAuth server only
   accepts that client. Until then it accepts any non-empty
   client_id and no secret (documented in `gate/oauth.py`).

## Sources

- HubSpot docs: "Connect external MCP servers to HubSpot agents
  (BETA)" — developers.hubspot.com/docs/apps/developer-platform/add-features/mcp-server
- HubSpot docs: "MCP server listing requirements" —
  developers.hubspot.com/docs/apps/developer-platform/list-apps/mcp-server-listing-requirements
