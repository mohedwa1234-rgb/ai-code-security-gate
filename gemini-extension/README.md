# AI Code Security Gate — Gemini CLI Extension

A Gemini CLI extension for the **AI Code Security Gate**: a pre-merge
security scanner for AI-generated code. It returns a **PASS / WARN /
FAIL** verdict per file, blocks leaked secrets and prompt injections,
and exposes 41 agent tools plus 5 pipelines (51 MCP tools in total)
through a hosted MCP server.

- Site: https://ai-code-security-gate.onrender.com
- MCP server: https://ai-code-security-gate.onrender.com/mcp
- Source: https://github.com/mohedwa1234-rgb/ai-code-security-gate
- Contact: Mohammed Edwan — MohEdwa1234@gmail.com

## Install

You need [Gemini CLI](https://geminicli.com) and `git` installed.

```bash
gemini extensions install https://github.com/mohedwa1234-rgb/ai-code-security-gate
```

During install, Gemini CLI asks for your **Gate API key**. It is stored
securely (system keychain when supported) and sent to the MCP server as
the `X-API-Key` header. Your key is never written into any file in this
repository.

Restart Gemini CLI after installing. Then check the server is connected:

```
/mcp list
```

You should see `ai-code-security-gate` listed as connected, with its
tools.

### Get a free API key

Get a free key from the free-key form on
https://ai-code-security-gate.onrender.com (email + name, no card, no
payment). Every new key created on or before **31 Dec 2026** gets **200
free scans** ($10 of value); new keys after that date get 20.

### Update or change the key later

```bash
gemini extensions config ai-code-security-gate
```

## Usage

### Scan code before merging

```
/scan-code
```

Scans the files changed in your working tree. Or name files explicitly:

```
/scan-code src/auth.py src/api.py
```

Each file gets a **PASS**, **WARN** or **FAIL** verdict, with reasons
and any secrets found. A FAIL means the file must not merge until it is
fixed — the gate can run a fix cycle (25 cents per file, paid-only,
confirmed with you first).

### Ask in plain language

The extension also ships a `scan-code` skill and context, so you can
just ask, for example:

- "Is this file safe to merge?"
- "Check this pull request for leaked secrets."
- "Scan the changed files before I commit."

### Other tools

Besides `scan_code`, the MCP server offers `prompt_gate` (check an
agent system prompt for injection and PII), `shadow_scan` (detect
unapproved agent tools), `brand_check`, memory, escrow, budgets, supply
chain verification, and more — 51 tools in total. Ask Gemini CLI what a
tool does, or run `/mcp list` to see them all.

## Pricing

- Scans cost **$0.05 each** after the free scans run out.
- The 41 tools cost 1–13 cents per call; the 5 pipelines cost 5–13
  cents. Fix cycles cost 25 cents per file and are paid-only — they
  never consume free scans.
- Payment is USDC on Base. Nothing is charged automatically: when free
  scans run out, calls return an out-of-credit error until you top up
  manually.

## What this extension installs

- `gemini-extension.json` — the manifest: the hosted MCP server
  (`https://ai-code-security-gate.onrender.com/mcp`, header
  `X-API-Key: $GATE_API_KEY`) and the `GATE_API_KEY` setting.
- `GEMINI.md` — context: when to scan, how to report verdicts, pricing.
- `commands/scan-code.toml` — the `/scan-code` command.
- `skills/scan-code/SKILL.md` — the `scan-code` skill.

The full extension lives in `gemini-extension/` in the repository. A
copy of the same manifest also sits at the repository root
(`gemini-extension.json`) so the one-command GitHub install above works
— Gemini CLI only reads the manifest at the repository root. Installing
from a local clone (`gemini extensions install ./gemini-extension`)
gives you the command and the skill as well.

## Uninstall / disable / update

```bash
gemini extensions uninstall ai-code-security-gate
gemini extensions disable ai-code-security-gate
gemini extensions update ai-code-security-gate
```

## Troubleshooting

- **Authentication error / out of credit**: the key is missing or out
  of credit. Get a free key from
  https://ai-code-security-gate.onrender.com and set it with
  `gemini extensions config ai-code-security-gate`.
- **Server not listed in `/mcp list`**: restart Gemini CLI after
  installing, and check the folder is trusted (`/permissions`).
- **A verdict is a point-in-time assessment** of the submitted code,
  not a guarantee the code is safe.
