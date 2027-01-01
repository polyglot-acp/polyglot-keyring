# `keyring-core::catalog` — Local Tool Directory Cache & On-Demand Search

## Domain Scope & Admission Boundary

Owns compact local indexing and ranked keyword/filter search over cached external MCP tool descriptors (`external_mcp.search`, Track 1D), keeping agent context windows compact without touching secret storage.

### Explicitly Excluded

- **No secret material or OAuth tokens.**
- **No network I/O.**

## Upstream / Downstream Map

- **Upstream callers:** `gateway`.
- **Downstream callees:** `protocol::ToolDescriptor`, `config::KeyringConfig`.
