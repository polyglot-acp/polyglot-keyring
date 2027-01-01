# `keyring-platform` — OS & Hardware `RootKeyProvider` Backends

## Domain Scope & Admission Boundary

Implements `keyring_core::vault::RootKeyProvider` for every supported platform (Track 1B):
- **Windows:** Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`, CurrentUser scope) wrapping a 32-byte KEK persisted via `WrappedKeySlot`.
- **macOS:** Security.framework Keychain storing a single 32-byte KEK (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
- **Android:** `CallbackKeyWrapProvider` invoking host Kotlin `AndroidKeyStore` (StrongBox-first with TEE fallback) over C-ABI hooks.
- **Linux:** Pure-Rust D-Bus Secret Service (`fail-closed` when unavailable; never silently degrades to plaintext).
- **Test-only:** `EphemeralMemoryProvider` for deterministic offline test suites.

### Explicitly Excluded

- **No AES-256-GCM business envelope logic or AAD assembly** (owned exclusively by `keyring-core::vault`).
- **No network/OAuth/MCP logic.**

## Upstream / Downstream Map

- **Upstream callers:** `keyring-daemon`, `keyring-ffi`, integration test suites.
- **Downstream callees:** `keyring-core::vault::traits`, OS security APIs.
