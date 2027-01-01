# ADR 0001: Local-First External MCP Gateway Architecture & Security Boundary

- **Status:** Accepted
- **Date:** 2027-01-01
- **Tracking:** `P-PLG-2`, `PLG-7`, `PLG-8`, `PLG-9`
- **Repositories:** `polyglot-keyring` (this repo), `polyglot-acpd`, `polyglot-client`, `polyglot-mobile`

## Context

Agents running inside Polyglot (across Desktop and Android PDA) need to call external remote MCP servers without:
1. Writing plaintext API keys or OAuth tokens into config files or injecting them into agent subprocess environment variables.
2. Re-authenticating separately per provider or per device.
3. Flooding agent context windows with hundreds of raw external tool schemas.
4. Hosting user third-party credentials on `polyglot-server` (zero cloud credential storage).

## Decision

Build `polyglot-keyring` as an independent, vendor-neutral, local-first Rust workspace aligned with `polyglot-acpd` conventions (`edition = "2021"`, MSRV `1.80`, Apache-2.0, zero embedded SQLite):

### 1. Four-Crate Workspace Topology
- `keyring-core`: Pure Rust domain engine (protocol SoT, AES-256-GCM+AAD envelope crypto, OAuth 2.1 + single-flight refresh, Streamable HTTP MCP client, local tool catalog search, two-tier permission gate, and `KeyringGateway` facade).
- `keyring-platform`: OS/hardware `RootKeyProvider` implementations (Windows DPAPI, macOS Keychain, Linux Secret Service fail-closed, Android Keystore callback adapter, deterministic test mock).
- `keyring-ffi`: C-ABI (`rlib`, `cdylib`, `staticlib`) mirror of `acpd-ffi` for zero-hop embedding on Android (`libkeyring_ffi.so`) and native hosts.
- `keyring-daemon`: Desktop sidecar binary (`polyglot-keyring`) serving `AF_UNIX` UDS (with optional high-entropy loopback HTTP debug mode), `--exit-on-stdin-eof` watchdog, and verification CLI.

### 2. Two-Axis Provider-Agnostic Vault Architecture
- **Axis 1 — `RootKeyProvider` (root trust abstraction):** Supplies/wraps only a single 32-byte local KEK (`load_or_create_kek`, `delete_kek`). Platform backends never duplicate business encryption logic.
  - Windows: Win32 DPAPI (`CryptProtectData` CurrentUser) wraps the 32-byte KEK (avoiding Credential Manager's 2560-byte per-entry ceiling).
  - macOS: File-based Login Keychain (`login.keychain-db`) stores one 32-byte local KEK (`kSecAttrSynchronizable = false`, avoiding iCloud sync and repeated prompts on refresh). Note per Apple TN3137: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` is also attached for forward compatibility, and becomes actively enforced once a codesigned macOS App bundle opts into `kSecUseDataProtectionKeychain = true`.
  - Android: Host Kotlin wraps/unwraps the 32-byte KEK via AndroidKeyStore (StrongBox-first, automatic TEE fallback) through FFI callbacks.
  - Linux: Pure-Rust D-Bus Secret Service (`fail-closed` when unavailable; never silently degrades to plaintext).
- **Axis 2 — `VaultStore` (persistence abstraction):** Persists the versioned ciphertext snapshot and wrapped KEK slot atomically.
  - Default MVP backend: `AtomicFileVaultStore` (`.tmp` + `fsync` + `0600`/current-user ACL + atomic `rename`) with zero C/SQLite dependency (clean Android NDK builds, clean erasure on revoke without SQLite freelist/WAL residue).
  - Test backend: `InMemoryVaultStore` with fault injection.
- **Unified Ciphertext Envelope (`keyring-core`):** Every credential payload (including OAuth routing endpoints `token_endpoint`, `revocation_endpoint`, `issuer`, and `client_id`) is encrypted with AES-256-GCM (128-bit post-quantum symmetric security margin) using length-prefixed AAD bound to `(v=1, alg, key_id, connector_id, canonical_endpoint_url, credential_epoch)`. Changing an endpoint URL advances `credential_epoch`, deletes old credentials, and cryptographically prevents replaying old ciphertext against a different endpoint; token refreshes must commit via `store_secret_if_epoch` inside the cross-process `.vault.lock` to reject stale writes after concurrent revoke or URL change.

### 3. Standard OAuth 2.1, Single-Flight Refresh & True Revocation
- Strictly vendor-neutral: RFC 9728 Protected Resource Metadata -> RFC 8414 Authorization Server Metadata (with OIDC Discovery fallback) -> RFC 7591 Dynamic Client Registration or static client credentials -> PKCE `S256` + `state` + RFC 9207 `iss` + RFC 8707 `resource` -> ephemeral `127.0.0.1:0/callback` listener (closed immediately after callback or timeout; plus `CompleteOAuthCallback` for mobile Custom Tabs fallback).
- Strictly zero background polling: Token refresh executes only on demand when a call encounters an expiring token or an upstream `401`, coalesced per connector via a single-flight lock that safely persists rotated refresh tokens.
- True revocation: Attempts RFC 7009 revocation against the dynamically discovered `revocation_endpoint` (if advertised) and always atomically destroys local ciphertext and catalog cache, honestly returning `remoteRevoked: bool`.

### 4. Two-Plane Isolation & Two-Tier Permission Gate
- **Host Control Plane (UI-only, never exposed to agents):** Connector CRUD, OAuth lifecycle, API key entry, policy toggles, catalog sync, revocation.
- **Agent Data Plane (forwarded by `polyglot-acpd` in `PLG-8`):** `polyglot_external_mcp_search` and `polyglot_external_mcp_call` carrying `CallerContext { nodeId, sessionId, providerId, bypassPermissions, approvalToken }`.
- **Two-Tier Permission Policy:**
  - `standard` (default): Tools declaring `annotations.readOnlyHint == true` run immediately; all other tools integrate into Polyglot's existing approval flow (return structured `ApprovalRequired` unless `bypassPermissions == true` or a valid `approvalToken` is presented).
  - `read_only`: Hard safety lock rejecting all non-read-only calls even when `bypassPermissions == true`.

## Non-Goals (Deferred Post-MVP)
- Hosted CIMD (Client ID Metadata Documents) static domain hosting.
- Cross-device C2C credential borrowing / E2EE vault sync (deferred until remote transport abstraction lands).
- Vendor-specific OAuth quirks or hardcoded provider presets.
