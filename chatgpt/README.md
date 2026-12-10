# ChatGPT Plugin Directory — submission package

PREP ONLY. Nothing here has been submitted to OpenAI. Submission is
the owner's step afterwards (see "Owner steps" below).

## Layout

```
chatgpt/
  plugin.json            # manifest: listing fields + 5 positive / 3 negative test cases
  mcp.json               # the ONE remote MCP server (streamable HTTP) + OAuth declaration
  skills/scan-code/SKILL.md   # the skill the portal scans (required in the ZIP)
  assets/logo.svg        # 128x128 shield, copied from gate/static/icon.svg
```

Build the ZIP (contents at the archive root — never nested under a
`chatgpt/` folder):

```bash
python3 scripts/build_chatgpt_plugin.py
# writes dist/ai-code-security-gate-chatgpt-plugin.zip
```

The build script validates every portal limit first (name ≤64,
displayName ≤30, shortDescription ≤30, longDescription ≤4000,
description ≤1024, developerName ≤80, category in the verified list,
≤20 capabilities, ≤3 starter prompts ≤128 chars, exactly 5 positive +
3 negative test cases, HTTPS URLs, logo square + ≤5 MiB) and refuses
to build when one fails. `tests/test_chatgpt_package.py` runs the same
validation in the test suite.

## How the pieces were verified (2026-12-10, official docs)

- Plugin Directory + submission rules:
  developers.openai.com/plugins/deploy/ (submission-errors page —
  the category list and all limits above come from it).
- OAuth: the server implements Dynamic Client Registration (RFC 7591,
  `POST /oauth/register`) and advertises CIMD support; ChatGPT uses
  the stable redirect `https://chatgpt.com/connector_platform_oauth_redirect`
  only when the server advertises RFC 9207 issuer identification and
  returns `iss` in every authorization response — this server does
  both. The per-callback form
  `https://chatgpt.com/connector/oauth/<callback_id>` is accepted too.
- Domain verification: the portal issues a token when the owner
  starts verification; it must be served as PLAIN TEXT at
  `https://ai-code-security-gate.onrender.com/.well-known/openai-apps-challenge`.
  The endpoint exists in `gate/api.py` and reads the token from the
  Render env var `OPENAI_APPS_CHALLENGE_TOKEN` (404 until set — expected).
- Tool annotations: every MCP tool already sets `readOnlyHint`,
  `destructiveHint` and `openWorldHint` explicitly (the `_ann()`
  helper in `mcp_server.py`). The portal also requires a
  *justification* for each annotation value; that is derived from the
  tool descriptions during the portal's tool scan — if the scan flags
  any tool, the fix is a clearer description, not a code change.
- `mcp.json` note: the generic agent-plugins schema forbids extra
  keys on a server entry, but OpenAI's own guidance and shipped
  examples declare OAuth in `mcp.json` under
  `extensions.com.openai.auth` — and the portal requires the auth
  settings to be in the ZIP. This package follows the shipped
  examples. If the portal's validator rejects the `extensions` key,
  move the same auth object to `plugin.json` under
  `extensions.com.openai.auth` and rebuild.
- Supported auth for the connection is OAuth only. API-key / Basic /
  custom-header auth has no public submission flow — that is why the
  gate's X-API-Key stays a separate, unlisted path and the listing
  uses OAuth → gate key (same billing).

## Test cases

Exactly 5 positive + 3 negative, in
`plugin.json → extensions.com.openai.review.test_cases` (ids
`p1`–`p5`, `n1`–`n3`). They use real tool names (`scan_code`,
`prompt_gate`, `shadow_scan`, `brand_check`, `attack_simulator`) and
real expected outcomes, including the two honest limits: the attack
simulator is SIMULATED only, and a scan without a key must fail with
an auth error, never an invented verdict.

## Owner steps (his, after this prep)

1. **Identity verification** in the OpenAI portal
   (platform.openai.com/plugins) — developer/business identity +
   policy attestations. Required before any public submission.
2. **Domain verification**: in the portal, start "Verify Domain" for
   `ai-code-security-gate.onrender.com`, copy the issued token into
   the Render env var `OPENAI_APPS_CHALLENGE_TOKEN`, redeploy, and
   confirm `/.well-known/openai-apps-challenge` returns the token as
   plain text.
3. **Walkthrough video** (TODO — do not fake one): record a short
   demo showing the main use cases across supported platforms, put
   its URL in `plugin.json → extensions.com.openai.review.demo_recording_url`
   (the key is currently omitted on purpose), and rebuild the ZIP.
4. **Reviewer test account**: the portal's secure Review details
   form asks for demo credentials because the server uses OAuth.
   Create a funded gate key for reviewers (POST /billing/key, then
   top up / credit it) and paste the key ONLY in that secure form —
   never in the ZIP, the repo, or chat. No reviewer key has been
   created by this prep.
5. **Submit the ZIP** at platform.openai.com/plugins and answer the
   portal's checks. Review takes 2 weeks to 3+ months. The MCP
   server URL cannot change between versions without contacting
   OpenAI support.
