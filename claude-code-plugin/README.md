# AI Code Security Gate — Claude Code plugin

Pre-merge security gate for AI-generated code, as a Claude Code
plugin. Scans files and pull requests for leaked secrets and prompt
injections and returns a **PASS / WARN / FAIL** verdict — before
the code merges.

- MCP server: `https://ai-code-security-gate.onrender.com/mcp`
  (41 tools, 5 pipelines, 51 MCP tools)
- Site: https://ai-code-security-gate.onrender.com
- Source: https://github.com/mohedwa1234-rgb/ai-code-security-gate

## Install (free — no Claude Pro needed)

In Claude Code:

```
/plugin marketplace add mohedwa1234-rgb/ai-code-security-gate
/plugin install ai-code-security-gate@ai-code-security-gate
```

Or from your shell:

```bash
claude plugin marketplace add mohedwa1234-rgb/ai-code-security-gate
claude plugin install ai-code-security-gate@ai-code-security-gate
```

## Get a free API key

The plugin's MCP server needs a gate API key. Get one free — no
card, no payment — from the free-key form on the landing page:

https://ai-code-security-gate.onrender.com

Every new key created on or before **31 Dec 2026** gets **200 free
scans**; new keys after that date get 20. Then set it:

```bash
export GATE_API_KEY="sk-gate-..."
```

## Use

- `/ai-code-security-gate:scan` — scan your changed/staged files,
  or the files you name: `/ai-code-security-gate:scan src/app.py`
- `/ai-code-security-gate:scan-code` — the scan-code skill: same
  check, invoked as a skill (also triggers automatically when you
  ask to check code before merging)

## Pricing

- Scans: $0.05 each after the free scans run out.
- Tools: 1–13¢ per call. Pipelines: 5–13¢.
- Fix cycles: 25¢ per file, paid-only (never consume free scans).
- Payment is USDC on Base. Nothing is charged automatically.

## Notes

- A verdict is a point-in-time assessment of the submitted code,
  not a guarantee the code is safe.
- Submitting this plugin to Anthropic's official plugin directory
  (claude.ai/directory) is a separate step and needs Claude Pro
  ($20/month) — not done here. This marketplace installs directly
  from GitHub and works without it.
