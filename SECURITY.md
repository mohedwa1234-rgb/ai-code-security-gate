# Security Policy

## Reporting a Vulnerability

If you find a security vulnerability in AI Code Security Gate, please report it
responsibly. Do **not** open a public GitHub issue for a vulnerability.

- **Email:** MohEdwa1234@gmail.com
- **GitHub Security Advisories:** use the "Report a vulnerability" button on the
  repository's Security tab
  (https://github.com/mohedwa1234-rgb/ai-code-security-gate/security/advisories/new).

Please include as much detail as you can: what you found, where it is (endpoint,
tool, file, or configuration), steps to reproduce, and the impact you believe it
has. Reports are reviewed promptly, and we will keep you updated while a fix is
prepared. We ask that you do not disclose the issue publicly until a fix has
been released.

## Scope

This policy covers the AI Code Security Gate server and its public interfaces:

- The REST API (scan, batch scan, fix cycle, agent tools, pipelines)
- The MCP server (`/mcp`)
- The GitHub webhook and PR bot
- The landing page and tools store

Issues in third-party dependencies should also be reported here if they affect
this project; we will coordinate the fix or the dependency update.

## Supported Versions

Only the latest release on the `main` branch (and the live deployment at
https://ai-code-security-gate.onrender.com) is supported with security fixes.
