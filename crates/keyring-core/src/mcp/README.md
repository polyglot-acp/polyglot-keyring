# `keyring-core::mcp` — Streamable HTTP MCP Upstream Client

## Domain Scope & Admission Boundary

Owns the vendor-neutral remote MCP Streamable HTTP client (Track 1D):
- `initialize`, `notifications/initialized`, paginated `tools/list` (`nextCursor` loop with duplicate-cursor and page-cap guards), and `tools/call` over Streamable HTTP (JSON and `text/event-stream` SSE responses, `Mcp-Session-Id` tracking with single bounded 404 re-initialization, `MCP-Protocol-Version` header).
- Last-hop `Authorization` / custom API-key header attachment strictly in zeroized memory (`AuthHeader`).
- Redirect safety (`reqwest::redirect::Policy::none()`, 3xx -> `KeyringError::UnsafeEndpoint`), HTTPS enforcement (`validate_mcp_endpoint_url`), and streaming `max_upstream_response_bytes` enforcement.
- Secret redaction on `Debug`, errors, and tracing diagnostics.

### Explicitly Excluded

- **No credential storage or OAuth flows** (callers supply ephemeral `Zeroizing` auth headers).
- **No local daemon listeners or vendor-specific workarounds.**

## File Index

- `mod.rs`: Public API surface re-exporting `AuthHeader`, `McpCallError`, `ToolCallResult`, `StreamableHttpMcpClient`, and `validate_mcp_endpoint_url`.
- `client.rs`: Streamable HTTP transport implementation, endpoint security validation, bounded FIFO `(url, auth_fingerprint)`-isolated session caching with synchronous endpoint eviction and compare-and-remove 404 eviction, bounded streaming JSON/SSE reads, and secret-redacted 401/404/3xx handling.
- `sse.rs`: Pure incremental WHATWG `text/event-stream` and JSON-RPC 2.0 response frame extraction.

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `mcp_gate_tests`.
- **Downstream callees:** `reqwest`, `futures-util`, `url`, `zeroize`, `config::KeyringConfig`, `protocol::{ToolDescriptor, ToolAnnotations, CallToolOutcome}`.
