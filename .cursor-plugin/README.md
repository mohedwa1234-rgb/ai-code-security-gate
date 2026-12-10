# AI Code Security Gate - Cursor Plugin

Pre-merge security scanner for AI-generated code, inside Cursor. It gives every
scan a PASS / WARN / FAIL verdict and blocks leaked secrets and prompt injections
before code is merged.

- **41 tools + 5 pipelines** (secret scanning, injection detection, SBOM, supply
  chain, compliance, red team, and more)
- **51 MCP tools** exposed through one MCP server
- **Live MCP firewall** that inspects tool calls and blocks poisoned requests
- **Attestation badges** that prove a repo was scanned at a point in time

Website: https://ai-code-security-gate.onrender.com
Source: https://github.com/mohedwa1234-rgb/ai-code-security-gate (public, MIT)

## Install

### From the Cursor Marketplace (once listed)

1. Open **Customize** in the Cursor sidebar.
2. Find **AI Code Security Gate** and click **Install**.
3. Open **Plugins -> Configure** and paste your gate API key into
   `GATE_API_KEY`.

### Install locally (works today, no marketplace listing needed)

1. Copy this plugin folder into Cursor's local plugin directory:

   ```text
   ~/.cursor/plugins/local/ai-code-security-gate
   ```

2. Restart Cursor, or run **Developer: Reload Window**.
3. Open **Customize** and confirm the plugin and its MCP server are listed.
4. Set your API key: open **Plugins -> Configure** on the plugin and paste
   your key into `GATE_API_KEY`.

### Manual MCP setup (without the plugin)

Add this to your Cursor MCP config (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "ai-code-security-gate": {
      "url": "https://ai-code-security-gate.onrender.com/mcp",
      "headers": {
        "X-API-Key": "YOUR_GATE_API_KEY"
      }
    }
  }
}
```

Or use the one-click install link format from the Cursor docs:

```text
cursor://anysphere.cursor-deeplink/mcp/install?name=ai-code-security-gate&config=<base64-encoded-config>
```

## Get an API key

1. Go to https://ai-code-security-gate.onrender.com
2. Create a free key from the landing page (email + name, no card, no payment).
3. Every new key includes **200 free scans until 31 Dec 2026** (20 free scans
   per new key after that date).

## Usage

Once installed, ask the Cursor agent to scan code before merging, for example:

- "Scan the changed files in this PR with the security gate"
- "Check this file for leaked secrets before I commit"
- "Run the Zero-Trust pipeline on the new auth module"

The agent calls the gate's MCP tools (`scan_code` and the 41 tools / 5
pipelines) and reports the PASS / WARN / FAIL verdict, the issues found, and
the suggested fix.

## Pricing

The plugin itself is free and open source (MIT). The API behind it is metered:

- **$0.05 per scan** after the free allowance is used up.
- **$0.30 per fix cycle** (applies a suggested fix to a file).
- Top-ups are paid in **USDC on Base**; nothing is ever charged automatically.

## Privacy

- The plugin sends only the code you ask it to scan to the gate's MCP server.
- API keys are stored by Cursor in your own configuration, never in this repo.
- Privacy policy: https://ai-code-security-gate.onrender.com/privacy
- Terms: https://ai-code-security-gate.onrender.com/terms

## Support

- Email: MohEdwa1234@gmail.com
- Issues: https://github.com/mohedwa1234-rgb/ai-code-security-gate/issues
