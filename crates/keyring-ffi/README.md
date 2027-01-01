# `keyring-ffi` — C-ABI FFI Boundary for Android & Embedded Hosts

## Domain Scope & Admission Boundary

Mirrors `polyglot-acpd/crates/acpd-ffi` (`#![deny(unsafe_op_in_unsafe_fn)]`) to embed `keyring-core` into Android (`polyglot-mobile` `jniLibs/arm64-v8a/libkeyring_ffi.so`) and native hosts with zero extra IPC hops (Track 2B):
- Accepts host-provided C callbacks for Android Keystore (`wrap_kek` / `unwrap_kek`) so hardware StrongBox/TEE roots remain inside Kotlin/AndroidKeyStore while all AEAD envelope, OAuth 2.1, MCP HTTP, and gate logic execute in Rust.
- Exposes strict plane-separated entrypoints (`keyring_call_control_json` vs `keyring_call_data_json`) and deterministic string freeing (`keyring_free_string`).

## Upstream / Downstream Map

- **Upstream callers:** `polyglot-mobile` (Dart `dart:ffi` + Kotlin `SecretStoreHelper`), Desktop native embedders.
- **Downstream callees:** `keyring-core`, `keyring-platform`.
