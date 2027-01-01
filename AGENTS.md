# Agent Guidelines (`polyglot-keyring`)

Engineering charter and mandatory conventions for human contributors and coding agents working in `polyglot-keyring`. Aligned 1:1 with `polyglot-acpd`.

## 1. Security & Vendor-Neutrality Invariants (Hard Red Lines)

- **Zero Vendor Hardcoding:** Source code under `crates/` MUST NOT contain vendor-specific domains, paths, scopes, or branching logic (no hardcoded SaaS endpoints or vendor names). All OAuth 2.1 discovery, registration, revocation, and MCP transport behavior MUST follow open IETF / MCP standards dynamically.
- **Zero Plaintext Secret Persistence or Env Injection:** Plaintext access tokens, refresh tokens, API keys, and OAuth client secrets MUST NEVER be written to disk unencrypted, logged via `tracing` / `Debug` / `Display`, embedded in error strings, or injected into agent process environments.
- **Fail-Closed Root Trust:** If the configured `RootKeyProvider` cannot unlock or wrap the local KEK (e.g., unavailable OS keyring), operations MUST fail closed with `ErrorCode::VaultUnavailable` and NEVER silently fall back to plaintext storage.
- **AAD Endpoint Pinning:** Every encrypted credential envelope MUST bind `(connector_id, canonical_endpoint_url, credential_epoch)` as AES-256-GCM AAD. Changing a connector's endpoint URL MUST advance `credential_epoch` and invalidate prior credentials.
- **Zero Background Polling:** Token refresh MUST be strictly on-demand with per-connector single-flight coalescing. Never spawn background refresh ticker loops.
- **Safe Redirect & Last-Hop Auth:** Never forward `Authorization` headers across cross-origin redirects; enforce `https://` for remote MCP endpoints (loopback `http://127.0.0.1` permitted only when explicitly opted in via `KeyringConfig`).

## 2. Documentation, Wire Ownership & Entity Provenance

- **Single-Writer Ownership Rule:** Every wire protocol field in `crates/keyring-core/src/protocol/` MUST have a single clear authoritative writer (Gateway, Host Control Plane, or Agent Data Plane). Non-owning peers treat the field as read-only.
- **Compiler-Enforced Doc Comments:** `crates/keyring-core/src/protocol/mod.rs` enforces `#![deny(missing_docs)]`. Every public item, struct field, and enum variant MUST carry a concise Subject-Verb-Object (SVO) `///` doc comment stating origin, writer, and invariant.
- **No Manual Enumeration by Default:** Prefer strong types, exhaustive `match`, compiler lints, and JSON Schema validation over hand-maintained keyword blacklists or filename allowlists.
- **FFI Safety Gate:** `crates/keyring-ffi/src/lib.rs` enforces `#![deny(unsafe_op_in_unsafe_fn)]`. Every `unsafe` block must document its pointer lifetime and UTF-8 / alignment preconditions.

## 3. Two-Tier Directory README Contract

Every crate root under `crates/` and every top-level domain directory under `crates/keyring-core/src/` MUST maintain a `README.md`:

- **Read directory `README.md` first** before editing files in that directory.
- **Top-level domain `README.md`:** Defines domain scope, explicit exclusion boundaries, and upstream/downstream call graph.
- **Subdirectory `README.md`:** Indexes concrete files and exact responsibilities; update it in the same PR whenever files are added, renamed, split, or removed.

## 4. Centralized Configuration

- Never hardcode arbitrary timeouts, refresh margins, response size limits, or search caps in business logic.
- All operational bounds live in `crates/keyring-core/src/config.rs` (`KeyringConfig`) with explicit physical/protocol rationale.

## 5. Deterministic Testing & Public Repo Hygiene

- **Zero flaky wall-clock tests:** Never rely on arbitrary `sleep` races. Use deterministic channels, barriers, and local loopback mock servers (`127.0.0.1:0`).
- **Required test pillars:**
  1. Spec schema & golden fixture parity (`spec/keyring-protocol-v1.schema.json` + `spec/fixtures/`).
  2. Cryptographic & vault invariants (AAD tampering rejection, endpoint-change invalidation, atomic write fault recovery).
  3. Concurrency fault injection (single-flight refresh under concurrent callers + refresh token rotation).
  4. Protocol & gate invariants (RFC 9728/8414/7591/7009, Streamable HTTP JSON & SSE, redirect auth stripping, two-tier permission gate).
- **Public repo hygiene:** Use only RFC-reserved placeholders (`example.com`, `192.0.2.x`, `test-token-placeholder`) in fixtures, tests, and docs. Never commit real credentials or local filesystem paths.
- **Pre-commit gates:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. Never pass `--no-verify`.
