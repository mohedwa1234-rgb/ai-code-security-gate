# AI Code Security Gate - Continue

Pre-merge security scanner for AI-generated code, as a Continue MCP
server. Scans files and pull requests for leaked secrets and prompt
injections and returns a **PASS / WARN / FAIL** verdict - before the
code merges.

- MCP server: `https://ai-code-security-gate.onrender.com/mcp`
  (41 tools, 5 pipelines, 51 MCP tools)
- Site: https://ai-code-security-gate.onrender.com
- Source: https://github.com/mohedwa1234-rgb/ai-code-security-gate

## Pricing

- **200 free scans** per new key until 31 Dec 2026 (then 20 free scans).
- After the free scans: **$0.05 per scan**, paid in USDC on Base.
- Get a free key at https://ai-code-security-gate.onrender.com - no card needed.

## Use it locally (no Hub account needed)

1. Get a free API key at https://ai-code-security-gate.onrender.com
2. In Continue, save it as a secret named `GATE_API_KEY`
   (Continue -> Settings -> Secrets).
3. Copy `mcpServers/ai-code-security-gate.yaml` into your workspace at
   `.continue/mcpServers/ai-code-security-gate.yaml`.
4. Switch Continue to **Agent mode** - MCP tools only work in agent mode.
5. Ask Continue to scan your code, e.g.:
   "Scan the changed files with the AI Code Security Gate before I merge."

Or copy `config.yaml` to `~/.continue/config.yaml` for the same setup
plus a built-in rule that blocks merges on a FAIL verdict.

## Publish it on Continue Hub (your step)

There is no public PR or file-based route to the Hub - publishing needs
a Continue account in the Hub web UI:

1. Sign in at https://hub.continue.dev
2. Click **New block** in the top bar, or open
   https://hub.continue.dev/new?type=block&blockType=mcpServers
3. Paste the contents of `ai-code-security-gate.yaml` as the block YAML.
4. Name: `AI Code Security Gate`
   Description: `Pre-merge security scanner for AI-generated code
   (PASS/WARN/FAIL). Blocks leaked secrets and prompt injections.
   41 tools, 5 pipelines, 51 MCP tools.`
5. Publish publicly under your namespace
   (e.g. `mohedwa1234-rgb/ai-code-security-gate`).

Once published, users add it to any assistant with:

```yaml
mcpServers:
  - uses: mohedwa1234-rgb/ai-code-security-gate
    with:
      GATE_API_KEY: ${{ secrets.GATE_API_KEY }}
```

## Files

| File | Purpose |
| --- | --- |
| `ai-code-security-gate.yaml` | Hub block YAML - paste into hub.continue.dev |
| `mcpServers/ai-code-security-gate.yaml` | Local block for `.continue/mcpServers/` |
| `config.yaml` | Example full assistant config |
| `README.md` | This file |

## Contact

Mohammed Edwan - MohEdwa1234@gmail.com
