# app-to-mcp

> Show it an app once, get a typed MCP server for it.

**Status:** M0 foundations + M1 web compiler on the fork; M2 runtime `serve` (stdio) in progress. Roadmap: [`app-to-mcp` issues](https://github.com/xoriors/experimental/issues?q=label%3Aapp-to-mcp).

Most apps have no MCP server. Today an agent works with them by computer use: take a screenshot, have a vision model read it, guess where to click, repeat. Each step takes seconds and burns tokens, and it breaks whenever the layout changes.

`app-to-mcp` is a **compiler**. You (or an agent) do a task in the app once while it records. It turns what it saw into a versioned **app spec**: tools with names, input/output schemas and how to call them. A small Rust runtime then serves that spec as an ordinary MCP server, so Claude, Cursor, Codex or any other MCP client gets tools such as `invoices.create(customer, amount)` that run in milliseconds and need no screenshots.

| Source | How it records | How the generated tool runs |
| --- | --- | --- |
| Web apps | CDP network capture in a dedicated Chromium profile | Calls the app's internal HTTP / GraphQL API directly |
| Electron apps | Same as web, via `--remote-debugging-port` | Same as web |
| Native desktop apps | Accessibility tree (AX / UI Automation / AT-SPI) | Replays stable element paths |
| Anything else | Screenshots + vision | Fallback only |

When a call breaks, the runtime falls back to driving the UI, learns the endpoint again and proposes a patch. The patch only applies once a person approves it in the **cockpit**, an [MCP App](https://modelcontextprotocol.io/docs/extensions/apps) rendered inside the chat.

```mermaid
flowchart LR
    subgraph Record["1 · Record"]
        U([You / agent]) -->|do the task once| B[Dedicated Chromium<br/>or desktop app]
        B -->|CDP network + DOM<br/>a11y events| R[Recorder]
    end
    subgraph Compile["2 · Compile"]
        R --> C[Cluster endpoints<br/>infer schemas<br/>detect auth]
        C --> L[LLM: name, describe,<br/>classify risk]
        L --> S[(app spec<br/>YAML, versioned)]
    end
    subgraph Serve["3 · Serve"]
        S --> RT[Rust runtime<br/>rmcp]
        RT <-->|tools/call| H[Any MCP host]
        RT -.->|ui:// cockpit| H
    end
    RT -.->|on failure| F[UI fallback +<br/>re-learn] -.->|patch, needs approval| S
```

More diagrams: [`docs/architecture.md`](./docs/architecture.md) · Spec example: [`docs/spec-example.yaml`](./docs/spec-example.yaml)

## Cockpit mockups

| Record | Review tools |
| --- | --- |
| ![Record](./mockups/01-record.svg) | ![Review](./mockups/02-review-tools.svg) |
| **Approve action** | **Repair diff** |
| ![Approve](./mockups/03-approve-action.svg) | ![Repair](./mockups/04-repair-diff.svg) |

## Planned stack (Rust)

- MCP: [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk), plus the ext-apps `_meta.ui.resourceUri` convention for the cockpit
- Web: `chromiumoxide` (CDP)
- Desktop: `uiautomation` (Windows), `atspi` (Linux), `objc2` + AX (macOS); `enigo`, `xcap`
- Secrets: the OS keychain via `keyring`. Specs never hold credentials.

## Scope and limits

Aimed at internal tools, B2B apps and the user's own accounts. Not a scraper. Respect each site's terms of service. Screen and page content is treated as untrusted input (prompt injection), and destructive tools need an explicit approval.

## Development

```bash
cd app-to-mcp
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p app-to-mcp -- --help
```

### Record → compile → lint → test → serve

```bash
cargo run -p app-to-mcp -- record https://example.com
cargo run -p app-to-mcp -- compile trace.json
# Writes app-spec.yaml and traces/<tool>.0.json (replay fixtures).
cargo run -p app-to-mcp -- lint app-spec.yaml
# Offline: mock each test.replay fixture and check request shape (#74).
cargo run -p app-to-mcp -- test app-spec.yaml
# Live: read-only tools against the real origin; drift sets status: degraded.
# cargo run -p app-to-mcp -- test app-spec.yaml --live
# Blocks on stdio as an MCP server (issue #73). Destructive tools need:
# APP_TO_MCP_ALLOW_DESTRUCTIVE=1
cargo run -p app-to-mcp -- serve app-spec.yaml
```

`test` writes `test-results.json` next to the spec (mode, per-tool pass/fail, `degraded`). The cockpit (#76) will read that file for passing/failing pills; this slice only ships the JSON. Schedule live runs yourself (cron / CI) — there is no built-in scheduler yet. GraphQL and UI tools are skipped with a message, same as `serve`.

Workspace layout: `crates/{spec,record,compile,llm,secrets,runtime,verify,…}` + `cli/`.

### Connect `serve` in Cursor (stdio)

Add an MCP server entry (absolute paths):

```json
{
  "mcpServers": {
    "app-to-mcp": {
      "command": "/absolute/path/to/target/debug/app-to-mcp",
      "args": ["serve", "/absolute/path/to/app-spec.yaml"]
    }
  }
}
```

Build the binary first with `cargo build -p app-to-mcp`. Then in Cursor: confirm the tools from the spec appear, call a `read` tool, and check the projected JSON. Repeat smoke checks in Claude Desktop / Claude Code with the same stdio command when you are ready to tick the #73 client checklist.

Streamable HTTP transport and the full security policy (#82) are not in this slice yet.
