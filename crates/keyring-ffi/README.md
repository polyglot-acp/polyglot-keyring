# `keyring-ffi` — C-ABI FFI Boundary for Android & Embedded Hosts

## Domain Scope & Admission Boundary

Mirrors `polyglot-acpd/crates/acpd-ffi` (`#![deny(unsafe_op_in_unsafe_fn)]`) to embed `keyring-core` into Android (`polyglot-mobile` `jniLibs/arm64-v8a/libkeyring_ffi.so`) and native desktop hosts with zero extra IPC hops (`ADR 0001`, Track 2B):
- Bridges host-provided C callbacks (`KeyringKeyWrapCallbacks`) into `keyring_platform::CallbackKeyWrapProvider` so Android Keystore StrongBox/TEE roots remain inside Kotlin/AndroidKeyStore while all AEAD envelope crypto, OAuth 2.1, MCP HTTP, catalog search, and two-tier permission gates execute in Rust. Requires hosts to declare `securityLevel` explicitly in `config_json` (never silently defaults to a hardware tier).
- Provides `keyring_create_default` for native desktop embedding over `keyring_platform::default_platform_provider` (fail-closed on platforms without a built-in OS root provider).
- Enforces single-owner cross-process vault exclusivity via `keyring_core::vault::ExclusiveFileLock::try_acquire_vault_owner(&vault_dir)` (`<vaultDir>/.daemon.lock`), shared identically with `keyring-daemon` and CLI commands.
- Enforces strict two-plane isolation at the C-ABI boundary (`keyring_call_control_json` vs `keyring_call_data_json`); `KeyringGateway::dispatch_wire_request` is never exported.
- Wraps every `extern "C"` entrypoint in `std::panic::catch_unwind` and handles interior NUL bytes without panicking.

### Explicitly Excluded from `keyring-ffi`

- **No OS/hardware keystore API calls** (those live in `keyring-platform` or the Android host).
- **No UDS/HTTP daemon listeners or CLI parsing** (those live in `keyring-daemon`).
- **No vendor-specific domains, paths, or branching logic.**

## File Index

- `src/lib.rs`: C-ABI `KeyringKeyWrapCallbacks`, `FfiCallbackRootKeyProvider` adapter over `CallbackKeyWrapProvider` (with stack volatile-zeroized unwrap scratch buffers and shared `callback_gate`), opaque `KeyringHandle` holding `ExclusiveFileLock`, JSON config parser, panic-safe FFI entrypoints, and unit tests.
- `include/keyring_ffi.h`: C99/C++ header aligned 1:1 with `src/lib.rs` exports for Dart `dart:ffi` / `ffigen` and Kotlin JNI consumers.
- `tests/ffi_tests.rs`: Deterministic end-to-end C-ABI integration tests covering simulated Android StrongBox wrap/unwrap persistence across handle restarts, disk zero-plaintext verification, single-owner vault lock contention & release, `keyring_destroy` draining in-flight cross-thread callbacks, strict Control/Data plane isolation, required `securityLevel`, and null/UTF-8/JSON/callback-failure safety boundaries.

## Exported C-ABI Symbols

| Symbol | Purpose |
| --- | --- |
| `keyring_protocol_version()` | Returns wire protocol version (`1`). |
| `keyring_create_with_callbacks(config_json, callbacks, out_error_json)` | Acquires `<vaultDir>/.daemon.lock` and creates a `KeyringHandle` backed by host KEK wrap/unwrap/delete callbacks (`vaultDir` and `securityLevel` required). |
| `keyring_create_default(config_json, out_error_json)` | Acquires `<vaultDir>/.daemon.lock` and creates a `KeyringHandle` backed by the target OS default `RootKeyProvider`. |
| `keyring_call_control_json(handle, request_json)` | Synchronously dispatches a Host Control Plane JSON request strictly via `dispatch_control_json` (blocking; off UI thread). |
| `keyring_call_data_json(handle, request_json)` | Synchronously dispatches an Agent Data Plane JSON request strictly via `dispatch_data_json` (blocking; off UI thread). |
| `keyring_free_string(ptr)` | Releases any UTF-8 JSON C string allocated by `keyring-ffi` (null-safe no-op). |
| `keyring_destroy(handle)` | Disarms/drains callbacks, drops gateway, shuts down runtime, and finally releases the vault owner lock (null-safe no-op). |

## Memory Ownership, Threading, Blocking & Plane Isolation Contract

1. **String Ownership:** Every non-null `*mut c_char` returned by `keyring_call_control_json`, `keyring_call_data_json`, or written to `*out_error_json` is owned by the caller and MUST be freed exactly once via `keyring_free_string`.
2. **Handle Ownership, Single-Owner Lock & Teardown Order:** Every live `KeyringHandle` exclusively owns `<vaultDir>/.daemon.lock` (shared with `keyring-daemon` and CLI commands); opening a second owner on the same `vaultDir` fails closed with `vault_unavailable`. Concurrent `keyring_call_control_json` and `keyring_call_data_json` calls on the same handle are thread-safe. Call `keyring_destroy` exactly once after all `keyring_call_*` calls return; teardown strictly executes `disarm callback_gate` -> `drop(gateway)` -> `runtime.shutdown_timeout` -> `drop(owner_lock)`.
3. **Cross-FFI Allocator Safety:** `wrap_kek` and `unwrap_kek` write into Rust-allocated fixed-capacity output buffers (`out_buf`, `out_cap`, `out_len`), eliminating cross-allocator frees. Temporary unwrap scratch buffers live on the stack and are deterministically wiped via volatile writes on drop.
4. **Callback Threading & Non-Reentrancy Rules:**
   - `wrap_kek`, `unwrap_kek`, and `delete_kek` **may be invoked from any native OS thread**, including caller threads and internal `keyring-ffi-rt` Tokio worker threads (e.g., background OAuth completion persisting encrypted tokens).
   - Android JNI implementations **must call `AttachCurrentThread`** at callback entry to obtain a valid `JNIEnv` (never assume the thread is already attached).
   - Dart hosts **must not** register isolate-bound synchronous callbacks (`Pointer.fromFunction` / `NativeCallable.isolateLocal`), as cross-thread invocation from Tokio worker threads will abort the process; route callbacks via native C/Kotlin glue or a thread-safe bridge.
   - Callbacks **must not re-enter any `keyring_*` FFI function** and **must not wait on a thread executing `keyring_destroy`** (`keyring_destroy` holds the callback gate mutex while draining active callbacks, so waiting on it deadlocks).
   - `user_data` and callback function pointers must remain valid and thread-safe until `keyring_destroy` returns; returning any non-zero status or invalid output length fails closed with `vault_unavailable`.
5. **Blocking I/O Contract:** `keyring_call_control_json` and `keyring_call_data_json` **block synchronously** until network, OAuth, MCP, and vault I/O complete; hosts **must never** call them on a UI main thread.
6. **Strict Two-Plane Separation:** `keyring_call_data_json` accepts only `plane:"data"` operations (`external_mcp.search`, `external_mcp.call`) and rejects Control Plane operations with `plane_forbidden`; `keyring_call_control_json` rejects `plane:"data"` requests with `plane_forbidden`.

## Upstream / Downstream Map

- **Upstream callers:** `polyglot-mobile` (Dart `dart:ffi` + Kotlin `SecretStoreHelper`), Desktop native embedders.
- **Downstream callees:** `keyring-core`, `keyring-platform`.
