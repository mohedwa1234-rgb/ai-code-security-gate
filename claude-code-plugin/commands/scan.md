---
description: Scan code for leaked secrets and unsafe patterns with the AI Code Security Gate, before committing or opening a PR
argument-hint: [files...]
allowed-tools: Read, Bash(git status *), Bash(git diff *), mcp__ai-code-security-gate__scan_code
---

# Scan code with the AI Code Security Gate

Scan code for leaked secrets, prompt injection, and unsafe patterns
before it merges, and report the PASS / WARN / FAIL verdict.

## Which files to scan

- If the user named files ($ARGUMENTS), scan exactly those files.
- If no files were named, scan the files changed in this working
  tree: run `git status --porcelain` and `git diff --name-only`,
  plus staged files (`git diff --cached --name-only`), and scan
  those. If the working tree is clean, say so and scan nothing.
- Never scan files the user did not ask for or that are not changed.

## How to scan

For each file, read its contents and call the MCP tool
`scan_code` with `path` (the file path) and `content` (the full
file contents). One call per file.

## Report

Report the verdict exactly as returned — **PASS**, **WARN** or
**FAIL** — per file, with the reasons and the secrets list. A FAIL
means the file must not merge until it is fixed.

- If every file is PASS, say the code is clean and ready to
  commit / open the PR.
- If any file is FAIL or WARN, list the findings (rule, file,
  line, description) and offer to fix: the gate's fix cycle repairs
  the file and re-scans it. Fix cycles are paid-only — 25 cents per
  file, charged to the user's gate API key — so confirm with the
  user before running one.
- A verdict is a point-in-time assessment of the submitted code,
  not a guarantee the code is safe. Say so if the user treats PASS
  as proof of safety.

## If the scan fails

If `scan_code` returns an authentication error, the gate API key is
missing or out of credit. Tell the user to get a free key from the
free-key form on https://ai-code-security-gate.onrender.com and set
it as the `GATE_API_KEY` environment variable, then retry. Never
invent a verdict.
