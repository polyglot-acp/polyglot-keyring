/*
 * polyglot-keyring C-ABI FFI Header (Protocol v1)
 *
 * Strictly mirrors Rust exports in `crates/keyring-ffi/src/lib.rs` for direct
 * consumption by Dart `dart:ffi` / `ffigen`, Kotlin/Android JNI, and native
 * desktop embedders with zero extra IPC hops.
 *
 * Ownership, Single-Owner Lock & Threading/Blocking Contract:
 * - Every non-null `char*` returned by `keyring_call_control_json`,
 *   `keyring_call_data_json`, or written to `*out_error_json` MUST be freed
 *   exactly once via `keyring_free_string`.
 * - Every non-null `KeyringHandle*` returned by `keyring_create_with_callbacks`
 *   or `keyring_create_default` holds the cross-process vault owner lock
 *   (`<vaultDir>/.daemon.lock`) shared with `keyring-daemon` and CLI commands;
 *   at most one active owner may open a given `vaultDir` at a time. The handle
 *   MUST be destroyed exactly once via `keyring_destroy` after all in-flight
 *   `keyring_call_*` calls on that handle have returned.
 * - `keyring_destroy` tears down in strict order: disarm/drain host callbacks
 *   -> drop gateway -> shut down embedded Tokio runtime -> release owner lock.
 * - Concurrent calls to `keyring_call_control_json` and `keyring_call_data_json`
 *   on the same live `KeyringHandle*` are thread-safe.
 * - BLOCKING CONTRACT: `keyring_call_control_json` and `keyring_call_data_json`
 *   block synchronously until network, OAuth, MCP, and vault I/O complete;
 *   hosts MUST NOT invoke them on a UI main thread.
 * - CALLBACK THREADING CONTRACT (`wrap_kek`, `unwrap_kek`, `delete_kek`):
 *   1. Callbacks MAY be invoked from ANY native OS thread, including both
 *      caller threads and internal `keyring-ffi-rt` Tokio worker threads
 *      (e.g., background OAuth login completion persisting encrypted tokens).
 *   2. Android JNI implementations MUST call `AttachCurrentThread` at callback
 *      entry to obtain a valid `JNIEnv*` (never assume an already-attached
 *      thread).
 *   3. Dart hosts MUST NOT pass isolate-bound synchronous callbacks
 *      (`Pointer.fromFunction` / `NativeCallable.isolateLocal`), as cross-thread
 *      invocation from Tokio worker threads will abort the process; use native
 *      C/Kotlin glue or a thread-safe bridge.
 *   4. Callbacks MUST NOT re-enter any `keyring_*` FFI function and MUST NOT
 *      wait on a thread executing `keyring_destroy` (`keyring_destroy` holds
 *      the callback gate lock while waiting for in-flight callbacks to return,
 *      so waiting on it causes deadlock).
 * - Host callbacks in `KeyringKeyWrapCallbacks` use caller-allocated fixed-size
 *   output buffers (`out_buf`, `out_cap`, `out_len`) so Rust and host allocators
 *   are never mixed across the FFI boundary.
 */

#ifndef POLYGLOT_KEYRING_FFI_H
#define POLYGLOT_KEYRING_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle owning an embedded Tokio runtime, `KeyringGateway`, and vault owner lock. */
typedef struct KeyringHandle KeyringHandle;

/**
 * Host callback that wraps a plaintext 32-byte KEK into an opaque ciphertext
 * blob (e.g., via AndroidKeyStore StrongBox or TEE).
 *
 * Threading: May be invoked from any native OS thread (including internal
 * `keyring-ffi-rt` Tokio worker threads). Android JNI callbacks MUST call
 * `AttachCurrentThread`; Dart hosts MUST NOT use isolate-bound callbacks
 * (`Pointer.fromFunction` / `NativeCallable.isolateLocal`); callbacks MUST NOT
 * re-enter any `keyring_*` function or wait on `keyring_destroy`.
 *
 * @param user_data     Opaque host context pointer from `KeyringKeyWrapCallbacks`.
 * @param plaintext_ptr Pointer to the plaintext KEK bytes (valid only during the call).
 * @param plaintext_len Byte length of the plaintext KEK (32 bytes for AES-256-GCM).
 * @param out_buf       Caller-allocated destination buffer for wrapped ciphertext.
 * @param out_cap       Capacity in bytes of `out_buf`.
 * @param out_len       Output pointer receiving the written ciphertext byte length.
 * @return 0 on success; any non-zero value fails closed with `vault_unavailable`.
 */
typedef int32_t (*KeyringWrapKekFn)(
    void* user_data,
    const uint8_t* plaintext_ptr,
    size_t plaintext_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);

/**
 * Host callback that unwraps a previously wrapped KEK ciphertext blob back into
 * plaintext bytes. Rust deterministically zeroizes `out_buf` immediately after
 * copying the unwrapped key into zeroizing memory.
 *
 * Threading: Same native-thread, JNI `AttachCurrentThread`, non-isolate-bound
 * Dart, and non-reentrancy rules as `KeyringWrapKekFn`.
 *
 * @param user_data   Opaque host context pointer from `KeyringKeyWrapCallbacks`.
 * @param wrapped_ptr Pointer to wrapped ciphertext bytes.
 * @param wrapped_len Byte length of wrapped ciphertext.
 * @param out_buf     Caller-allocated destination buffer for plaintext KEK bytes.
 * @param out_cap     Capacity in bytes of `out_buf`.
 * @param out_len     Output pointer receiving the written plaintext byte length.
 * @return 0 on success; any non-zero value fails closed with `vault_unavailable`.
 */
typedef int32_t (*KeyringUnwrapKekFn)(
    void* user_data,
    const uint8_t* wrapped_ptr,
    size_t wrapped_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_len);

/**
 * Optional host callback that deletes the host keystore's wrapping key material.
 *
 * Threading: Same native-thread, JNI `AttachCurrentThread`, non-isolate-bound
 * Dart, and non-reentrancy rules as `KeyringWrapKekFn`.
 *
 * @param user_data Opaque host context pointer from `KeyringKeyWrapCallbacks`.
 * @return 0 on success; any non-zero value fails closed with `vault_unavailable`.
 */
typedef int32_t (*KeyringDeleteKekFn)(void* user_data);

/**
 * Cross-platform callback table passed to `keyring_create_with_callbacks`.
 *
 * Host guarantees:
 * - `user_data` remains valid and thread-safe across arbitrary native OS threads
 *   until `keyring_destroy` returns.
 * - `wrap_kek` and `unwrap_kek` are non-null and remain valid until
 *   `keyring_destroy` returns.
 * - `delete_kek` is optional and may be NULL.
 * - Callbacks may execute on any native thread (including `keyring-ffi-rt`
 *   Tokio workers), must attach JNI via `AttachCurrentThread` on Android, must
 *   never use isolate-bound Dart callbacks (`Pointer.fromFunction` /
 *   `NativeCallable.isolateLocal`), and must never re-enter `keyring_*` or
 *   wait on `keyring_destroy`.
 */
typedef struct KeyringKeyWrapCallbacks {
    void* user_data;
    KeyringWrapKekFn wrap_kek;
    KeyringUnwrapKekFn unwrap_kek;
    KeyringDeleteKekFn delete_kek;
} KeyringKeyWrapCallbacks;

/** Returns the supported `polyglot-keyring` wire protocol version (`1`). */
uint32_t keyring_protocol_version(void);

/**
 * Creates a new `KeyringHandle` backed by host KEK wrap/unwrap callbacks and
 * acquires the shared cross-process vault owner lock (`<vaultDir>/.daemon.lock`).
 *
 * `config_json` is a UTF-8 JSON object:
 *   {
 *     "vaultDir": "/path/to/vault",              // required, non-empty
 *     "securityLevel": "android_strongbox",      // required ("android_strongbox" | "android_tee" | "ephemeral_test" | ...)
 *     "backendId": "android-keystore",           // optional, default "android-keystore"
 *     "allowInsecureLoopback": false             // optional, default false
 *   }
 *
 * On failure (including missing `securityLevel` -> `invalid_request`, or
 * contended vault owner lock -> `vault_unavailable`), returns NULL and (if
 * `out_error_json != NULL`) stores a newly allocated `WireResponse` error JSON
 * string into `*out_error_json` which the caller MUST release with
 * `keyring_free_string`.
 */
KeyringHandle* keyring_create_with_callbacks(
    const char* config_json,
    const KeyringKeyWrapCallbacks* callbacks,
    char** out_error_json);

/**
 * Creates a new `KeyringHandle` backed by the target OS's native default
 * `RootKeyProvider` (Windows DPAPI, macOS Keychain, Linux Secret Service) and
 * acquires the shared cross-process vault owner lock (`<vaultDir>/.daemon.lock`).
 * Fails closed with `vault_unavailable` on platforms without a built-in provider
 * (such as Android, which must call `keyring_create_with_callbacks`) or when
 * another daemon/CLI/handle already owns `vaultDir`.
 *
 * `config_json` is a UTF-8 JSON object:
 *   {
 *     "vaultDir": "/path/to/vault",              // required, non-empty
 *     "serviceNamespace": "dev.polyglot.keyring",// optional
 *     "allowInsecureLoopback": false             // optional, default false
 *   }
 */
KeyringHandle* keyring_create_default(
    const char* config_json,
    char** out_error_json);

/**
 * Dispatches a Host Control Plane `WireRequest` JSON string strictly through
 * `KeyringGateway::dispatch_control_json`.
 *
 * BLOCKING: Blocks synchronously until network/OAuth/MCP/vault I/O completes;
 * MUST NOT be called on a UI main thread.
 *
 * Returns a newly allocated UTF-8 `WireResponse` JSON string that the caller
 * MUST free via `keyring_free_string`.
 */
char* keyring_call_control_json(
    KeyringHandle* handle,
    const char* request_json);

/**
 * Dispatches an Agent Data Plane `WireRequest` JSON string strictly through
 * `KeyringGateway::dispatch_data_json`. Control-plane ops and `plane:"control"`
 * requests are always rejected with `plane_forbidden`.
 *
 * BLOCKING: Blocks synchronously until network/OAuth/MCP/vault I/O completes;
 * MUST NOT be called on a UI main thread.
 *
 * Returns a newly allocated UTF-8 `WireResponse` JSON string that the caller
 * MUST free via `keyring_free_string`.
 */
char* keyring_call_data_json(
    KeyringHandle* handle,
    const char* request_json);

/** Frees a UTF-8 C string allocated by `keyring-ffi`. NULL is a safe no-op. */
void keyring_free_string(char* ptr);

/**
 * Destroys a `KeyringHandle` in strict teardown order:
 * 1. Disarm and drain any in-flight host keystore callbacks.
 * 2. Drop the gateway.
 * 3. Shut down the embedded Tokio runtime.
 * 4. Release the cross-process vault owner lock (`<vaultDir>/.daemon.lock`).
 *
 * NULL is a safe no-op. Host callbacks MUST NOT block waiting on the thread
 * calling `keyring_destroy`.
 */
void keyring_destroy(KeyringHandle* handle);

#ifdef __cplusplus
}
#endif

#endif /* POLYGLOT_KEYRING_FFI_H */
