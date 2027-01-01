# `keyring-platform` — OS & Hardware `RootKeyProvider` Backends

## Domain Scope & Admission Boundary

Implements `keyring_core::vault::RootKeyProvider` for every supported platform (Track 1B):
- **Windows:** Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`, CurrentUser scope with `CRYPTPROTECT_UI_FORBIDDEN`) wrapping a 32-byte KEK persisted via `WrappedKeySlot`.
- **macOS:** Security.framework Keychain storing a single 32-byte KEK under `(service, account)`.
- **Android / Custom Host:** `CallbackKeyWrapProvider` invoking host-provided wrap/unwrap callbacks (e.g., Kotlin `AndroidKeyStore` StrongBox-first with TEE fallback over C-ABI hooks).
- **Linux:** Pure-Rust D-Bus Secret Service (`EncryptionType::Dh`, default collection; strictly `fail-closed` when unavailable or locked, never silently degrades to plaintext).
- **Test-only:** `EphemeralMemoryProvider` for deterministic offline test suites.

### Explicitly Excluded

- **No AES-256-GCM business envelope logic or AAD assembly** (owned exclusively by `keyring-core::vault`).
- **No network/OAuth/MCP logic.**

## File Index

- `src/lib.rs`: Public crate entrypoint, `default_platform_provider(namespace)`, shared KEK generation/validation helpers, and `EphemeralMemoryProvider`.
- `src/windows_dpapi.rs` (`#[cfg(windows)]`): `WindowsDpapiProvider` (`backend_id = "win-dpapi"`) using `windows-sys` DPAPI with RAII `LocalFree` and plaintext zeroization.
- `src/macos_keychain.rs` (`#[cfg(target_os = "macos")]`): `MacOsKeychainProvider` (`backend_id = "macos-keychain"`) using `security-framework = "2.11"`.
- `src/linux_secret_service.rs` (`#[cfg(target_os = "linux")]`): `LinuxSecretServiceProvider` (`backend_id = "linux-secret-service"`) using `secret-service` over Tokio with safe in-runtime thread isolation and fail-closed semantics.
- `src/callback.rs` (all targets): `CallbackKeyWrapProvider` (default `backend_id = "android-keystore"`) delegating wrap/unwrap to host closures paired with `WrappedKeySlot`.
- `tests/platform_tests.rs`: Deterministic unit and OS integration test suite covering callback wrapping, Windows DPAPI round-trip/tamper/rotation, Linux fail-closed checks, and `EphemeralMemoryProvider` concurrency.

## Upstream / Downstream Map

- **Upstream callers:** `keyring-daemon`, `keyring-ffi`, integration test suites.
- **Downstream callees:** `keyring-core::vault::traits`, OS security APIs.
