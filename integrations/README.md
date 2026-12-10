# AI Code Security Gate — MCP setup for editors and agents

Connect your AI coding tool to the AI Code Security Gate over MCP and let it scan
AI-generated code before it merges. The gate returns a PASS / WARN / FAIL verdict
and blocks leaked secrets and prompt injections.

- **MCP endpoint (Streamable HTTP):** `https://ai-code-security-gate.onrender.com/mcp`
- **Auth:** send your gate API key in the `X-API-Key` header on every request.
  `Authorization: Bearer <key>` is also accepted as a fallback.
- **What you get:** 41 tools + 5 pipelines exposed as 51 MCP tools
  (`scan_code` plus the full tool catalog — secrets, injection, SBOM, fix cycles
  and more). Every scan is metered the same as the REST API.
- **Pricing:** $0.05 per scan. **200 free scans per new key until 31 Dec 2026**
  (20 free scans per new key after that). Top up with USDC on Base.
- **Site:** https://ai-code-security-gate.onrender.com
- **Repo:** https://github.com/mohedwa1234-rgb/ai-code-security-gate

## Get a free key first

1. Open https://ai-code-security-gate.onrender.com and use the free-key form
   on the landing page (email + name, no card, no payment).
2. Save the key somewhere safe. It is shown once.
3. In every snippet below, replace `YOUR_GATE_API_KEY` with that key.
   Never commit a real key to version control — prefer your tool's
   user-level (global) config file, not a project file you might commit.

## Try it

Once connected, ask your agent something like:

> Scan the files I just changed with the ai-code-security-gate server and tell
> me the verdict before I commit. If it FAILs, show me the findings.

---

## Windsurf (now Devin Desktop) — verified

Windsurf was renamed Devin Desktop in 2026. Cascade reads MCP servers from
`mcp_config.json`. Open it from inside the app — Cascade panel `...` menu →
**Open MCP config file** — so you edit the file your install actually reads.

- **Current path:** `~/.config/devin/mcp_config.json`
  (Windows: `%APPDATA%\devin\mcp_config.json`)
- **Older installs:** `~/.codeium/windsurf/mcp_config.json`
  (Windows: `%USERPROFILE%\.codeium\windsurf\mcp_config.json`)

Windsurf uses `serverUrl` for remote servers, **not** `url` — a config copied
from Cursor will silently fail. Add the server, save, then press **Refresh**
in the MCP panel.

```json
{
  "mcpServers": {
    "ai-code-security-gate": {
      "serverUrl": "https://ai-code-security-gate.onrender.com/mcp",
      "headers": {
        "X-API-Key": "YOUR_GATE_API_KEY"
      }
    }
  }
}
```

Caveats:

- Older Windsurf builds only speak stdio. If the remote entry never connects,
  bridge it with `mcp-remote` (needs Node 18+):
  `command: npx`, `args: ["-y", "mcp-remote",
  "https://ai-code-security-gate.onrender.com/mcp", "--header",
  "X-API-Key: YOUR_GATE_API_KEY"]`.
- Windsurf caps the total number of active MCP tools (100). The gate exposes
  51, so it fits — but disable servers you do not use if tools go missing.

Reference: https://www.mcpbundles.com/guides/windsurf

## Zed — verified

Zed calls MCP servers **context servers** and stores them in `settings.json`
under the `context_servers` key (not `mcpServers`). Open it with
`zed: open settings file` from the command palette, or use
**Settings → AI → MCP Servers → Add Server → Add Remote Server**.

- **macOS / Linux:** `~/.config/zed/settings.json`
- **Windows:** `%APPDATA%\Zed\settings.json`

```json
{
  "context_servers": {
    "ai-code-security-gate": {
      "url": "https://ai-code-security-gate.onrender.com/mcp",
      "headers": {
        "X-API-Key": "YOUR_GATE_API_KEY"
      }
    }
  }
}
```

Recent Zed versions connect to a remote `url` directly. On an older build
that does not accept a remote `url`, bridge it with `mcp-remote` instead:

```json
{
  "context_servers": {
    "ai-code-security-gate": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://ai-code-security-gate.onrender.com/mcp",
        "--header",
        "X-API-Key: YOUR_GATE_API_KEY"
      ]
    }
  }
}
```

Zed asks before each MCP tool call by default. Pick **Always for** the tool
on its card to stop the approval prompts.

Note on extensions: Zed extensions are written in Rust and submitted as a PR
to the `zed-industries/extensions` registry repo. A full Zed extension for
the gate is a separate, larger project and is not covered here — the MCP
setup above is the way to use the gate in Zed today.

Reference: https://grafana.com/docs/grafana/latest/ai-tools/mcp/clients/zed/

## Trae — verified

Trae supports stdio, SSE and Streamable HTTP servers. Add it globally from
**Settings → MCP → Add → Create Manually** and paste the JSON, or scope it
to one project with a `.trae/mcp.json` file (enable the **Enable Project
MCP** toggle in Settings → MCP first).

Global (Settings → MCP → Add → Create Manually) and project
(`.trae/mcp.json` at the project root) use the same shape:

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

Notes:

- Trae scopes tools per agent — attach the server to the agent you actually
  use after adding it.
- Do not commit a real key in `.trae/mcp.json`; use the global manual setup
  for personal keys.

Reference: https://docs.trae.ai/ide/add-mcp-servers

## Void — verified (from Void source)

Void is an open-source VS Code fork. It reads MCP servers from a `mcp.json`
file that it creates automatically, with a required `mcpServers` object.
Entries support `url` + `headers` directly, and Void tries Streamable HTTP
first, falling back to SSE.

- **Config file:** `~/Void/mcp.json` on macOS/Linux (the file lives in a
  folder named after the app under your home directory). The reliable way to
  open it is from inside Void — use the command that reveals the MCP config
  file — rather than guessing the path.
- **Entry format:**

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

Save the file and Void picks the server up (new servers start enabled).
Confirm it in Void's MCP server list; a server that fails to connect shows
an error status there.

Reference: https://github.com/voideditor/void (see
`src/vs/workbench/contrib/void/common/mcpService.ts`)

## OpenAI Codex — verified

Codex (CLI, IDE extension and ChatGPT desktop app) shares one config file.
Each server is a `[mcp_servers.<name>]` table. A remote server needs `url`;
headers come from `env_http_headers` (recommended — the key stays out of
the file) or `http_headers` (static value in the file).

- **Config file:** `~/.codex/config.toml`
  (or `.codex/config.toml` in a trusted project; set `CODEX_HOME` to move it)

```toml
[mcp_servers.ai-code-security-gate]
url = "https://ai-code-security-gate.onrender.com/mcp"

[mcp_servers.ai-code-security-gate.env_http_headers]
X-API-Key = "GATE_API_KEY"
```

Export the key in the shell you launch Codex from:

```bash
export GATE_API_KEY="YOUR_GATE_API_KEY"
codex
```

Static alternative (key written in the file — only do this in your private
user config, never in a committed project file):

```toml
[mcp_servers.ai-code-security-gate]
url = "https://ai-code-security-gate.onrender.com/mcp"

[mcp_servers.ai-code-security-gate.http_headers]
X-API-Key = "YOUR_GATE_API_KEY"
```

You can also add the server from the CLI (`codex mcp add
ai-code-security-gate --url https://ai-code-security-gate.onrender.com/mcp`),
then edit `config.toml` by hand to add the headers — `codex mcp add` has no
header flag. Restart Codex after editing the file.

Reference: https://www.syncdev.com/blogs/codex-add-mcp-servers

## Aider — partially verified, experimental

Aider's MCP client support is recent and experimental, and it only speaks
**stdio**: Aider spawns a command. There is no native remote-HTTP option,
so bridge the gate's remote endpoint with `mcp-remote` (needs Node.js).
Check what your build accepts first — versions up to v0.86 (September 2026)
had no MCP client at all:

```bash
aider --help | grep -i mcp
```

If your Aider lists MCP flags, connect the gate with:

```bash
export GATE_API_KEY="YOUR_GATE_API_KEY"
aider --mcp-server "npx -y mcp-remote https://ai-code-security-gate.onrender.com/mcp --header \"X-API-Key: $GATE_API_KEY\""
```

To make it permanent, put the equivalent option in `~/.aider.conf.yml`
(the key name follows the CLI flag; the exact `mcp-servers` YAML shape
varies by Aider version, so confirm it against `aider --help` on your
build). Aider lists the server's tools at startup; reference them in chat
with `/tool ai-code-security-gate__<tool> ...`.

Status: the `--mcp-server` + `mcp-remote` route is confirmed by recent
third-party integration guides, but it is **not** confirmed from Aider's
own docs — treat this section as experimental.

Reference: https://foldr.space/integrations/mcp/aider

## OpenHands — verified

OpenHands supports Streamable HTTP (SHTTP) natively — no bridge needed.
Use the UI; the legacy `config.toml` `[mcp]` section is **not** read by
current (1.x) releases.

1. In Agent Canvas, open **Customize → MCP Servers** (or **Settings →
   MCP Servers**).
2. Click **Add custom server**.
3. Set **Server Type** to **SHTTP**.
4. **Name:** `ai-code-security-gate`
5. **URL:** `https://ai-code-security-gate.onrender.com/mcp`
6. **Authentication:** choose **Header** and enter one line:
   `X-API-Key=YOUR_GATE_API_KEY`
   (or choose **Bearer token** and paste the key — the gate also accepts
   `Authorization: Bearer <key>`.)
7. Save. New servers load in new conversations.

The CLI manages the same servers in `~/.openhands/mcp.json`
(`openhands mcp add`); the SDK takes an `mcp_config` argument. If you
edit `~/.openhands/mcp.json` by hand, keep the key out of any shared file.

Reference: https://docs.openhands.dev/openhands/usage/settings/mcp-settings

## Amazon Q Developer — verified

Amazon Q Developer (Q CLI and the Q Developer IDE extension for VS Code
and JetBrains) reads MCP servers from `mcp.json`. The file supports both
stdio (`command` + `args`) and HTTP (`url` + `headers`), and `${VAR}`
references are resolved from the process environment.

- **Global:** `~/.aws/amazonq/mcp.json` (legacy file, still supported;
  the GUI stores the same settings in `~/.aws/amazonq/default.json`)
- **Project:** `.amazonq/mcp.json` at the workspace root
  (GUI equivalent: `.amazonq/default.json`)

```json
{
  "mcpServers": {
    "ai-code-security-gate": {
      "url": "https://ai-code-security-gate.onrender.com/mcp",
      "headers": {
        "X-API-Key": "${GATE_API_KEY}"
      }
    }
  }
}
```

Export the key before starting Q, or set it in your shell profile:

```bash
export GATE_API_KEY="YOUR_GATE_API_KEY"
```

You can also add the server from the GUI: open the Q Developer panel →
Chat → tools icon → `+` → choose scope (global or local) → transport
`http` → URL → Headers (`X-API-Key` = your key). Restart the IDE/CLI
after editing the file by hand, then ask Q Chat to use the gate's tools.

Reference: https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/mcp-ide.html

## JetBrains — Junie / JetBrains AI — verified

Junie and JetBrains AI Assistant keep **separate** MCP server lists. Use
**Junie** for the gate: its docs show a `headers` field for remote servers,
while the AI Assistant docs show no header field for remote servers.

### Junie (recommended)

Edit `~/.junie/mcp/mcp.json` for a global server (all projects, private to
your account) or `.junie/mcp/mcp.json` in a project (project scope).
In the IDE the same file opens from **Settings → Tools → Junie →
MCP Settings**. In Junie CLI, `/mcp` opens the server list and the MCP
Installation Assistant.

```json
{
  "mcpServers": {
    "ai-code-security-gate": {
      "url": "https://ai-code-security-gate.onrender.com/mcp",
      "headers": {
        "X-API-Key": "YOUR_GATE_API_KEY"
      },
      "timeout": 120000
    }
  }
}
```

Keep the key in the user file (`~/.junie/mcp/mcp.json`), not in a project
file you might commit.

### JetBrains AI Assistant

**Settings → Tools → AI Assistant → Model Context Protocol (MCP)** →
**Add** → HTTP connection → paste the server JSON. The documented fields
are `url` for a remote server and `command` + `args` for a local one, with
no `headers` field — so a keyed server like the gate is not documented to
work here. Use Junie instead.

Caveat: older Junie IDE plugin docs stated that security tokens in MCP
configs were not supported. The current Junie CLI docs (December 2026)
document `headers` as shown above — if your IDE build rejects the header,
use Junie CLI, which follows the same `mcp.json`.

Reference: https://junie.jetbrains.com/docs/junie-cli-mcp-configuration.html

---

## Verification status

| Environment | Remote MCP config | Source |
| --- | --- | --- |
| Windsurf / Devin Desktop | Verified — `serverUrl` + `headers` in `mcp_config.json` | Vendor docs via third-party guides |
| Zed | Verified — `url` + `headers` under `context_servers` | Vendor docs via third-party guides |
| Trae | Verified — `url` + `headers` under `mcpServers` | Official Trae docs |
| Void | Verified — `url` + `headers` under `mcpServers` in `mcp.json` | Void source code |
| OpenAI Codex | Verified — `url` + `env_http_headers` in `config.toml` | Codex MCP docs |
| Aider | Partially verified — experimental, stdio only, needs `mcp-remote` bridge | Third-party integration guides only |
| OpenHands | Verified — SHTTP + Header auth in the UI | Official OpenHands docs |
| Amazon Q Developer | Verified — `url` + `headers` in `mcp.json` | Official AWS docs |
| JetBrains Junie | Verified — `url` + `headers` in `mcp.json` | Official JetBrains docs |
| JetBrains AI Assistant | Verified as **not documented** for keyed servers (no `headers` field) | Official JetBrains docs |

No config above was tested end-to-end against a live client in this
session; each snippet follows the vendor's documented format. If a vendor
renames a key, their docs win — please open an issue in the repo.

## Directory / extension submission routes

No submission was made from this guide — every route below needs an account,
a sign-in, or a larger build, so none of them was attempted here.

| Route | Status |
| --- | --- |
| Zed extensions registry (`zed-industries/extensions` PR) | Exists — free PR route, but a Zed extension is a Rust project; out of scope for this guide |
| Windsurf / Trae / Void / Codex / Aider / OpenHands / Amazon Q / JetBrains marketplaces | No free, no-account PR route found for listing an MCP server; submissions go through the vendor's marketplace or account flow |
| Official MCP Registry (modelcontextprotocol.io) | Publishing needs the registry publisher flow with GitHub auth — not attempted here |

## Support

Questions about the gate itself: Mohammed Edwan — MohEdwa1234@gmail.com —
or open an issue at https://github.com/mohedwa1234-rgb/ai-code-security-gate.
