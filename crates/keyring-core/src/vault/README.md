# `keyring-core::vault` — Provider-Agnostic Vault, Envelopes & Atomic Storage

## Domain Scope & Admission Boundary

Owns:
- `traits.rs`: Frozen two-axis provider traits (`RootKeyProvider`, `WrappedKeySlot`, `VaultStore`, `SecretPayload`, `VaultSnapshot`, `CatalogCacheSnapshot`).
- `envelope.rs`: Endpoint URL validation & canonicalization (`canonicalize_endpoint_url`), length-prefixed AAD construction (`build_envelope_aad`), and pure-Rust AES-256-GCM envelope crypto (`seal_secret`, `unseal_secret`).
- `atomic_store.rs`: Zero-SQLite `AtomicFileVaultStore` persisting `vault.json`, `kek.wrapped.json`, and `catalog.cache.json` via same-directory `.tmp` + `sync_all()` + Unix `0o600` + atomic `rename`.
- `memory_store.rs`: Deterministic `InMemoryVaultStore` with one-shot write fault injection (`fail_next_vault_write`, `fail_next_kek_write`, `fail_next_catalog_write`) for crash-recovery testing.
- `manager.rs`: Synchronized `VaultManager` coordinating fail-closed `vault_status`, connector CRUD with vault-wide monotonic `next_credential_epoch` (never reused across delete-and-recreate), URL-change epoch advancement & automatic credential/catalog invalidation, epoch-guarded secret seal/unseal (`store_secret_if_epoch` for refresh, `install_secret_if_epoch` for fresh/re-login credentials advancing `credential_epoch`), epoch-guarded catalog writes (`save_connector_tools_if_epoch`), epoch-guarded deletion (`delete_connector_if_epoch`), atomic `(config, tool)` reads (`get_connector_and_tool`), revocation-oriented `clear_credentials` / `clear_credentials_returning_epoch`, plus cross-process single-instance `ExclusiveFileLock` and shared owner-only file/directory permission & secret-file helpers (Unix `0o600`/`0o700`, Windows protected current-user-SID DACL).
- `mod.rs`: Public module facade re-exporting all vault contracts, crypto helpers, stores, and `VaultManager`.

### Explicitly Excluded

- **No OS/hardware keystore APIs** (those live in `keyring-platform` or FFI host callbacks).
- **No network/HTTP/OAuth logic.**
- **No embedded SQLite or plaintext credential persistence.**

## Upstream / Downstream Map

- **Upstream callers:** `gateway`, `oauth`, `keyring-platform` (implements `RootKeyProvider`), `keyring-daemon`, `keyring-ffi`.
- **Downstream callees:** `aes-gcm`, `zeroize`, `rand`, `base64`, `url`, `uuid`, `chrono`, `serde`, `serde_json`.
