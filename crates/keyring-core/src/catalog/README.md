# `keyring-core::catalog` — Local Tool Directory Cache & On-Demand Search

## Domain Scope & Admission Boundary

Owns compact local indexing and ranked keyword/filter search over cached external MCP tool descriptors (`external_mcp.search`, Track 1D), keeping agent context windows compact without touching secret storage.

### Explicitly Excluded

- **No secret material or OAuth tokens.**
- **No network I/O.**

## File Index

- `mod.rs`: `search_catalog` filtering (`connector_id`, `read_only_only`), multi-term relevance scoring (`tool.name` exact/prefix/segment/substring > `connector_name`/`connector_id` > `description`), deterministic `(connector_id, name)` tie-breaking, and `KeyringConfig` limit clamping.

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `mcp_gate_tests`.
- **Downstream callees:** `protocol::{SearchToolsRequest, SearchToolsResponse, ToolDescriptor}`, `vault::CatalogCacheSnapshot`, `config::KeyringConfig`.
