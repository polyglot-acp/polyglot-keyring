# `keyring-core::mcp` — Streamable HTTP MCP Upstream Client

## Domain Scope & Admission Boundary

Owns the vendor-neutral remote MCP Streamable HTTP client (Track 1D):
- `initialize`, `notifications/initialized`, `tools/list`, and `tools/call` over Streamable HTTP (JSON and `text/event-stream` SSE responses, `Mcp-Session-Id` tracking, `MCP-Protocol-Version` header).
- Last-hop `Authorization` / custom API-key header attachment strictly in memory.
- Redirect safety (disables cross-origin redirect auth forwarding) and HTTPS enforcement.
- Secret redaction on errors and tracing diagnostics.

### Explicitly Excluded

- **No credential storage or OAuth flows** (callers supply ephemeral `Zeroizing` auth headers).
- **No local daemon listeners or vendor-specific workarounds.**

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `mcp` integration tests.
- **Downstream callees:** `reqwest`, `futures-util`, `config::KeyringConfig`.
