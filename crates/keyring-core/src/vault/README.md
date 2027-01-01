# `keyring-core::vault` — Provider-Agnostic Vault, Envelopes & Atomic Storage

## Domain Scope & Admission Boundary

Owns:
- `traits.rs`: Frozen two-axis provider traits (`RootKeyProvider`, `WrappedKeySlot`, `VaultStore`, `SecretPayload`, `VaultSnapshot`).
- AES-256-GCM + AAD(`connector_id | canonical_endpoint_url | credential_epoch`) envelope encryption/decryption (Track 1A).
- `AtomicFileVaultStore` (zero-SQLite `.tmp` + `fsync` + `0600`/ACL + atomic `rename`) and `InMemoryVaultStore` (Track 1A).
- Connector CRUD state transitions including endpoint URL canonicalization and automatic epoch advancement / credential invalidation on URL change (Track 1A).

### Explicitly Excluded

- **No OS/hardware keystore APIs** (those live in `keyring-platform` or FFI host callbacks).
- **No network/HTTP/OAuth logic.**

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `oauth`, `keyring-platform` (implements `RootKeyProvider`), `keyring-daemon`, `keyring-ffi`.
- **Downstream callees:** `aes-gcm`, `zeroize`, `rand`, `base64`, `url`.
