# polyglot-keyring

Local-first, provider-agnostic external MCP connector and credential isolation gateway for the Polyglot ecosystem (Desktop daemon + Android embedded FFI from a single Rust core).

## Key Guarantees

- **Equal Local-First Encryption (Desktop & Mobile):** OS/hardware-backed root key (`RootKeyProvider`: Windows DPAPI, macOS Keychain, Linux Secret Service, Android Keystore StrongBox/TEE via FFI callback) paired with unified pure-Rust **AES-256-GCM + AAD** credential envelopes (`VaultStore`: zero-SQLite atomic encrypted file by default).
- **Zero Exposure Surface:** Plaintext tokens never touch unencrypted disk files, logs, or agent environment variables; `Authorization` headers are attached only on the final HTTPS hop to the pinned upstream MCP endpoint.
- **Endpoint Pinning & True Revocation:** Changing a connector's endpoint URL advances `credential_epoch` and cryptographically invalidates prior envelopes via GCM AAD. Revocation calls RFC 7009 `revocation_endpoint` (when advertised) and atomically destroys local ciphertext regardless of remote reachability.
- **Standard OAuth 2.1 + API Key (Zero Vendor Hardcoding):** RFC 9728 Protected Resource Metadata -> RFC 8414 Authorization Server Metadata (with OIDC fallback) -> RFC 7591 Dynamic Client Registration or static client -> PKCE `S256` + RFC 9207 `iss` + RFC 8707 `resource` -> ephemeral `127.0.0.1:0/callback` listener, plus on-demand single-flight refresh (strictly zero background polling).
- **Two-Plane Isolation & Permission Gate:** Host Control Plane (UI-only credential management) is strictly separated from Agent Data Plane (`polyglot_external_mcp_search` / `polyglot_external_mcp_call`), with two-tier write protection (`standard` integrated into host approval / `bypassPermissions`, plus optional `read_only` hard lock).

## Repository Layout

```text
polyglot-keyring/
├── spec/
│   ├── keyring-protocol-v1.schema.json  # Control Plane + Data Plane contract SoT
│   └── fixtures/                        # Golden fixtures validated by CI
├── crates/
│   ├── keyring-core/        # Pure Rust protocol, vault envelopes, OAuth 2.1, MCP HTTP, catalog & gate
│   ├── keyring-platform/    # OS/hardware RootKeyProvider backends (DPAPI, Keychain, Secret Service, Android FFI callback)
│   ├── keyring-ffi/         # C-ABI shared/static library for Android & embedded hosts
│   └── keyring-daemon/      # Desktop AF_UNIX UDS / loopback sidecar daemon & CLI
└── docs/
    └── adr/                 # Architecture Decision Records
```

## Quick Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p keyring-daemon -- --check
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
