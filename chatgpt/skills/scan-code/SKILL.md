---
name: scan-code
description: Scan code for leaked secrets, prompt injection and unsafe patterns before merging, using the AI Code Security Gate. Use when the user asks to check code, review a file or pull request, verify a file is safe to merge, or get a PASS / WARN / FAIL verdict.
---

# Scan code before merging

Use this skill whenever the user wants code checked before it merges —
a file, a snippet, or a pull request.

## How to scan

1. Call `scan_code` with the file(s) the user provided. Do not scan
   code the user did not provide, and never invent file contents.
2. Report the verdict exactly as returned: **PASS**, **WARN** or
   **FAIL**, with the reasons and the secrets list. A FAIL means the
   file must not merge until it is fixed.
3. If the verdict is FAIL or WARN, offer to fix it: the gate's fix
   cycle repairs the file and re-scans it. Report the new verdict
   after the fix.
4. For agent system prompts, call `prompt_gate` instead — it detects
   prompt-injection attempts and sanitizes or blocks them.
5. For unapproved tools an agent can call, use `shadow_scan`. For
   brand voice, use `brand_check`.

## Rules

- Never invent a verdict. If `scan_code` returns an authentication
  error, say the key is missing and explain how to get one (20 free
  scans per key) — do not make up a PASS.
- A verdict is a point-in-time assessment of the submitted code, not
  a guarantee the code is safe. Say so when the user treats PASS as
  proof of safety.
- The attack simulator is SIMULATED only. It never sends requests to
  a real target and never attempts a real intrusion — say that
  explicitly if the user asks it to attack something.
- Pricing (so you can answer cost questions): scans cost $0.05 after
  the first 20 free scans per key; tools cost 1–13 cents per call;
  fix cycles cost 25 cents per file. Payment is USDC on Base.
- Do not book travel, send email, or do anything outside scanning
  and agent-tool safety. If the user asks for that, decline and offer
  a scan instead.
