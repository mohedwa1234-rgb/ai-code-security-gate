# AI Code Security Gate — VS Code Extension

Pre-merge security scanner for AI-generated code, inside VS Code. Scans the
current file or the whole workspace for leaked secrets and prompt injections
and returns a **PASS / WARN / FAIL** verdict — before you merge.

- **PASS** — code is clean, ready to ship.
- **WARN** — passes with warnings (for example a High-severity finding).
- **FAIL** — blocked: a leaked secret or a Critical finding. Do not merge yet.

Every scan calls the live gate API — nothing is mocked or simulated.

- Site: https://ai-code-security-gate.onrender.com
- MCP server: `https://ai-code-security-gate.onrender.com/mcp` (41 tools, 5 pipelines, 51 MCP tools)
- Source: https://github.com/mohedwa1234-rgb/ai-code-security-gate (public, MIT)
- Contact: Mohammed Edwan — MohEdwa1234@gmail.com

## Install

Until the extension is published on the VS Code Marketplace, install it
from the `.vsix` file:

1. Download the latest `ai-code-security-gate-0.1.0.vsix` from the
   [releases page](https://github.com/mohedwa1234-rgb/ai-code-security-gate/releases)
   (or build it yourself — see below).
2. In VS Code: **Extensions** view → `...` menu → **Install from VSIX…**
   and pick the file. Or from the command line:
   `code --install-extension ai-code-security-gate-0.1.0.vsix`
3. Reload VS Code if asked.

## Setup — get a free API key

1. Open https://ai-code-security-gate.onrender.com and use the free-key
   form on the landing page (name + email, no card, no payment).
   Every new key created on or before **31 Dec 2026** gets **200 free
   scans**; new keys after that date get 20.
2. In VS Code, open **Settings** and search for
   `aiCodeSecurityGate.apiKey`, then paste your key.
   The key is stored only in your own VS Code user settings and is sent
   only to the gate API — it is never written to the workspace.
3. Optional: change `aiCodeSecurityGate.apiUrl` if you run your own
   gate instance. Default: `https://ai-code-security-gate.onrender.com`.

## Usage

- **Command Palette** (`Ctrl+Shift+P` / `Cmd+Shift+P`):
  - `AI Code Security Gate: Scan Current File` — scans the open file.
  - `AI Code Security Gate: Scan Workspace` — scans your changed/staged
    files (via `git status`) if the folder is a git repo, otherwise all
    supported files in the workspace (up to 50 files, 200 KB each).
- Results appear in the **Output** panel (`AI Code Security Gate`
  channel) and as diagnostics in the editor: Critical/High findings are
  errors, Medium are warnings, Low are information. A notification shows
  the verdict.
- Scanned file types: `.py .js .ts .jsx .tsx .java .go .rb .php .yaml
  .yml .json .env .sh .tf` and `Dockerfile`.

## Pricing

- Scans: **$0.05 each** after the free scans run out.
- Fix cycles: 25¢ per file, paid-only (never consume free scans).
- Payment is USDC on Base. Nothing is charged automatically — if your
  free scans and balance run out, the extension reports "out of credit"
  and asks you to top up from the gate site.

## Build from source

```bash
cd vscode-extension
npm install
npm run compile
npx @vscode/vsce package   # produces ai-code-security-gate-0.1.0.vsix
```

Requires Node.js 18+ and npm. `node_modules/`, `dist/` and `*.vsix`
are git-ignored and are never committed.

## Privacy

The extension sends the content of the files you choose to scan to the
configured gate API (`aiCodeSecurityGate.apiUrl`) with your API key in
the `X-API-Key` header, only when you run a scan command. It sends
nothing else, stores nothing outside your own VS Code settings, and
never scans automatically.
