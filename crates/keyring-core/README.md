# `keyring-core` — Pure Rust External MCP Gateway Core

## Domain Scope & Admission Boundary

`keyring-core` owns all platform-agnostic, vendor-neutral gateway logic:
- Wire protocol contracts and SoT types (`protocol/`, compiler-enforced `#![deny(missing_docs)]`).
- Centralized operational limits and timeouts (`config.rs`).
- Structured, secret-safe error hierarchy (`error.rs`).
- Two-axis provider-agnostic vault abstraction (`vault/`: `RootKeyProvider` x `VaultStore`) and unified AES-256-GCM + AAD envelope crypto.
- Standard OAuth 2.1 discovery, registration, PKCE, loopback callback, true revocation, and single-flight on-demand refresh (`oauth/`).
- Standard MCP Streamable HTTP transport (`mcp/`), local tool catalog search (`catalog/`), and two-tier permission gate (`gate/`).
- Unified two-plane gateway facade (`gateway.rs`).

### Explicitly Excluded from `keyring-core`

- **No OS/hardware-specific APIs** (Win32 DPAPI, macOS Security.framework, Linux D-Bus, Android JNI) — those live exclusively in `keyring-platform` and `keyring-ffi`.
- **No UDS/HTTP daemon listeners or CLI parsing** — those live in `keyring-daemon`.
- **No embedded SQLite or C FFI libraries.**
- **No vendor-specific URLs, scopes, or branching logic.**

## Upstream / Downstream Map

- **Upstream callers:** `keyring-daemon`, `keyring-ffi`, future `polyglot-acpd` integration bridges, and contract test suites.
- **Downstream callees:** Host/platform implementations of `RootKeyProvider` and `VaultStore`, plus upstream remote HTTPS MCP servers.
