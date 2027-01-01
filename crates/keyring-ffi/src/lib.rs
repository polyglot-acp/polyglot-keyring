//! C-ABI FFI boundary over `keyring-core` for Android and native host embedding (`ADR 0001`).
//!
//! Exposes a zero-IPC-hop embedded [`KeyringHandle`] (Tokio runtime + [`KeyringGateway`]) with:
//! - Host-provided C callbacks ([`KeyringKeyWrapCallbacks`]) bridging Android Keystore
//!   (StrongBox / TEE) or custom native key-wrapping roots into
//!   [`keyring_platform::CallbackKeyWrapProvider`].
//! - Native OS root-trust embedding via [`keyring_create_default`] backed by
//!   [`keyring_platform::default_platform_provider`].
//! - Strict two-plane dispatch isolation: [`keyring_call_control_json`] invokes only
//!   [`KeyringGateway::dispatch_control_json`], and [`keyring_call_data_json`] invokes only
//!   [`KeyringGateway::dispatch_data_json`]. `dispatch_wire_request` is never exposed over FFI.
//! - Panic-safe FFI boundaries (`std::panic::catch_unwind`) and NUL-safe JSON string serialization
//!   released deterministically with [`keyring_free_string`].
//! - Single-owner cross-process vault locking via
//!   [`keyring_core::vault::ExclusiveFileLock::try_acquire_vault_owner`] shared with
//!   `keyring-daemon` and CLI commands.
//!
//! # Threading & Blocking Contract
//!
//! - Host callbacks (`wrap_kek`, `unwrap_kek`, `delete_kek`) **may be invoked from any native OS
//!   thread**, including both the caller thread and internal `keyring-ffi-rt` Tokio worker threads
//!   (for example, when a background OAuth login completion task persists encrypted tokens).
//! - Android JNI implementations **must call `AttachCurrentThread`** at callback entry to obtain a
//!   valid `JNIEnv` and never assume the invoking thread is already attached to the JVM.
//! - Dart hosts **must not** register isolate-bound synchronous callbacks
//!   (`Pointer.fromFunction` / `NativeCallable.isolateLocal`), because cross-thread invocation
//!   from a Tokio worker thread will abort the process; route callbacks through native C/Kotlin
//!   glue or a thread-safe bridge.
//! - Host callbacks **must not re-enter any `keyring_*` FFI function** and **must not wait on a
//!   thread executing [`keyring_destroy`]** (`keyring_destroy` acquires the internal callback gate
//!   lock while draining in-flight callbacks, so waiting on it deadlocks).
//! - [`keyring_call_control_json`] and [`keyring_call_data_json`] **block synchronously** until
//!   network, OAuth, MCP, and vault I/O complete; hosts **must not** call them on a UI main
//!   thread.

#![deny(unsafe_op_in_unsafe_fn)]

use std::collections::BTreeSet;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use keyring_core::config::KeyringConfig;
use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::gateway::KeyringGateway;
use keyring_core::protocol::{SecurityLevel, WireResponse};
use keyring_core::vault::{
    AtomicFileVaultStore, ExclusiveFileLock, LoadedMasterKey, RootKeyProvider, WrappedKeySlot,
};
use keyring_core::KEYRING_PROTOCOL_VERSION;
use keyring_platform::{
    default_platform_provider, CallbackKeyWrapProvider, ANDROID_KEYSTORE_BACKEND_ID,
    DEFAULT_SERVICE_NAMESPACE,
};
use serde::Deserialize;
use tokio::runtime::Runtime;

/// Maximum wrapped KEK ciphertext size accepted from a host `wrap_kek` callback.
///
/// Rationale: Hardware keystore wrappers (Android Keystore AES-GCM / RSA-OAEP, Win32 DPAPI)
/// typically emit 60–512 bytes when wrapping a 32-byte KEK; 4 KiB provides ample headroom for
/// wrapped-blob metadata while keeping FFI scratch buffers tightly bounded.
const MAX_WRAPPED_KEK_BYTES: usize = 4096;

/// Fixed stack scratch buffer capacity passed to host `unwrap_kek` callbacks.
///
/// Rationale: A valid local master KEK is strictly 32 bytes (256-bit AES-GCM); a 256-byte stack
/// buffer avoids heap allocation on every unwrap while allowing `keyring-platform` to surface
/// exact length-mismatch `VaultCryptoError` diagnostics and deterministically wiping on drop.
const MAX_UNWRAPPED_KEK_BYTES: usize = 256;

/// Maximum byte length of a custom `backendId` supplied via FFI JSON config.
///
/// Combined with [`MAX_INTERNED_BACKEND_IDS`], caps total interned `'static` string storage across
/// the process lifetime to at most `64 * 64 = 4 KiB`.
const MAX_BACKEND_ID_LEN: usize = 64;

/// Upper bound on distinct custom `backendId` strings interned into `'static` storage across the
/// process lifetime (`MAX_BACKEND_ID_LEN * MAX_INTERNED_BACKEND_IDS <= 4 KiB`).
const MAX_INTERNED_BACKEND_IDS: usize = 64;

/// Worker thread count for the embedded Tokio runtime inside each [`KeyringHandle`].
///
/// Rationale: Keeps thread footprint compact on mobile/embedded hosts while supporting concurrent
/// Control Plane and Data Plane dispatch plus background OAuth loopback callback tasks.
const EMBEDDED_RUNTIME_WORKER_THREADS: usize = 2;

/// Bounded wait duration for Tokio runtime teardown inside [`keyring_destroy`].
///
/// Rationale: Bounds teardown of idle `reqwest` connection-pool tasks after in-flight FFI calls
/// return. Host callback safety never depends on this timeout because [`keyring_destroy`] disarms
/// and drains `callback_gate` before calling `shutdown_timeout`.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Host callback that wraps a plaintext 32-byte KEK into an opaque hardware/OS ciphertext blob.
///
/// Contract:
/// - Writes the wrapped ciphertext into `out_buf[..*out_len]` where `*out_len <= out_cap`.
/// - Returns `0` on success; returns a non-zero error code on failure (fail-closed as
///   `vault_unavailable`).
/// - Must never retain or log `plaintext_ptr` beyond the duration of the call.
pub type KeyringWrapKekFn = extern "C" fn(
    user_data: *mut c_void,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32;

/// Host callback that unwraps a previously wrapped KEK ciphertext blob back into plaintext bytes.
///
/// Contract:
/// - Writes the unwrapped plaintext bytes into `out_buf[..*out_len]` where `*out_len <= out_cap`.
/// - Returns `0` on success; returns a non-zero error code on failure (fail-closed as
///   `vault_unavailable`).
/// - Rust immediately zeroizes `out_buf` on drop after copying into `Zeroizing` key memory.
pub type KeyringUnwrapKekFn = extern "C" fn(
    user_data: *mut c_void,
    wrapped_ptr: *const u8,
    wrapped_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32;

/// Optional host callback that deletes the host keystore's wrapping key material.
///
/// Returns `0` on success or a non-zero error code on failure (fail-closed as `vault_unavailable`).
pub type KeyringDeleteKekFn = extern "C" fn(user_data: *mut c_void) -> i32;

/// Cross-platform C-ABI callback table bridging a host keystore (e.g., Android Keystore
/// StrongBox / TEE) into `keyring-ffi`.
///
/// # Safety contract for hosts
/// - `user_data` must remain valid (or null if unused by the callbacks) for the entire lifetime of
///   the [`KeyringHandle`] returned by [`keyring_create_with_callbacks`] until [`keyring_destroy`]
///   completes, and must be thread-safe to pass from any native OS thread.
/// - `wrap_kek`, `unwrap_kek`, and `delete_kek` may be invoked from **any native OS thread**
///   (caller threads or internal `keyring-ffi-rt` Tokio worker threads such as background OAuth
///   completion tasks).
///   - Android JNI implementations **must call `AttachCurrentThread`** at callback entry rather
///     than assuming an already-attached thread.
///   - Dart hosts **must not** use isolate-bound synchronous callbacks
///     (`Pointer.fromFunction` / `NativeCallable.isolateLocal`), which abort on cross-thread calls.
///   - Callbacks **must not** re-enter any `keyring_*` FFI function or block waiting on a thread
///     calling [`keyring_destroy`] (deadlock, because [`keyring_destroy`] drains active callbacks
///     under the callback gate lock).
/// - `wrap_kek` and `unwrap_kek` must be valid, non-null C function pointers that remain loaded
///   for the lifetime of the [`KeyringHandle`].
/// - `delete_kek` is optional and may be `None` (`NULL` in C).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KeyringKeyWrapCallbacks {
    /// Opaque host context pointer passed verbatim to every callback invocation.
    pub user_data: *mut c_void,
    /// Required KEK wrap callback (uses caller-provided output buffer to avoid cross-FFI allocators).
    pub wrap_kek: KeyringWrapKekFn,
    /// Required KEK unwrap callback (uses caller-provided output buffer that Rust zeroizes on drop).
    pub unwrap_kek: KeyringUnwrapKekFn,
    /// Optional KEK deletion callback invoked on [`RootKeyProvider::delete_kek`].
    pub delete_kek: Option<KeyringDeleteKekFn>,
}

/// Thread-safe wrapper around the host-supplied opaque `user_data` pointer.
///
/// # Safety invariant
/// The host explicitly guarantees that `user_data` outlives the owning [`KeyringHandle`] and is
/// safe to use across threads. [`FfiCallbackRootKeyProvider`] additionally serializes and gates
/// every callback invocation under `callback_gate` so no callback can run after
/// [`keyring_destroy`] returns.
#[derive(Clone, Copy)]
struct SendSyncUserData(*mut c_void);

// SAFETY: Host contract documented on `KeyringKeyWrapCallbacks` requires `user_data` to be
// thread-safe and valid for the entire lifetime of `KeyringHandle`.
unsafe impl Send for SendSyncUserData {}
// SAFETY: Same host lifetime and thread-safety contract as `Send` above.
unsafe impl Sync for SendSyncUserData {}

impl SendSyncUserData {
    fn as_ptr(self) -> *mut c_void {
        self.0
    }
}

/// Fixed-size stack scratch buffer whose bytes are deterministically wiped via volatile writes on
/// drop. Constructed in-place before `unwrap_kek` and never moved by value after plaintext is
/// written.
struct ZeroizedScratch([u8; MAX_UNWRAPPED_KEK_BYTES]);

impl Drop for ZeroizedScratch {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable reference in `self.0`.
            unsafe {
                ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// [`RootKeyProvider`] adapter wrapping [`CallbackKeyWrapProvider`] with an optional host
/// `delete_kek` callback and a lifecycle gate disarmed by [`keyring_destroy`].
struct FfiCallbackRootKeyProvider {
    inner: CallbackKeyWrapProvider,
    delete_cb: Option<(SendSyncUserData, KeyringDeleteKekFn)>,
    /// Shared lifecycle gate (`true` = active, `false` = destroyed). Held across every host
    /// callback invocation so [`keyring_destroy`] deterministically drains any in-flight callback
    /// and prevents detached background tasks from invoking host pointers after teardown.
    callback_gate: Arc<Mutex<bool>>,
}

impl FfiCallbackRootKeyProvider {
    fn new(
        backend_id: &'static str,
        security_level: SecurityLevel,
        user_data: SendSyncUserData,
        wrap_kek: KeyringWrapKekFn,
        unwrap_kek: KeyringUnwrapKekFn,
        delete_kek: Option<KeyringDeleteKekFn>,
        callback_gate: Arc<Mutex<bool>>,
    ) -> Self {
        let wrap_fn = move |plaintext: &[u8]| -> Result<Vec<u8>, String> {
            let mut out_buf = vec![0u8; MAX_WRAPPED_KEK_BYTES];
            let mut out_len: usize = 0;
            let rc = (wrap_kek)(
                user_data.as_ptr(),
                plaintext.as_ptr(),
                plaintext.len(),
                out_buf.as_mut_ptr(),
                out_buf.len(),
                &mut out_len,
            );
            if rc != 0 {
                return Err(format!("host wrap_kek callback returned status {rc}"));
            }
            if out_len == 0 || out_len > out_buf.len() {
                return Err(format!(
                    "host wrap_kek callback produced invalid output length {out_len} (capacity {})",
                    out_buf.len()
                ));
            }
            out_buf.truncate(out_len);
            Ok(out_buf)
        };

        let unwrap_fn = move |wrapped: &[u8]| -> Result<Vec<u8>, String> {
            let mut scratch = ZeroizedScratch([0u8; MAX_UNWRAPPED_KEK_BYTES]);
            let mut out_len: usize = 0;
            let rc = (unwrap_kek)(
                user_data.as_ptr(),
                wrapped.as_ptr(),
                wrapped.len(),
                scratch.0.as_mut_ptr(),
                scratch.0.len(),
                &mut out_len,
            );
            if rc != 0 {
                return Err(format!("host unwrap_kek callback returned status {rc}"));
            }
            if out_len == 0 || out_len > scratch.0.len() {
                return Err(format!(
                    "host unwrap_kek callback produced invalid output length {out_len} (capacity {})",
                    scratch.0.len()
                ));
            }
            // Copy slice out for `CallbackKeyWrapProvider` (which immediately moves it into
            // `Zeroizing` inside `decode_master_key_bytes`); `scratch` is volatile-wiped on drop.
            Ok(scratch.0[..out_len].to_vec())
        };

        let inner = CallbackKeyWrapProvider::with_backend_id(
            backend_id,
            security_level,
            wrap_fn,
            unwrap_fn,
        );

        Self {
            inner,
            delete_cb: delete_kek.map(|cb| (user_data, cb)),
            callback_gate,
        }
    }

    fn lock_active(&self) -> KeyringResult<std::sync::MutexGuard<'_, bool>> {
        let guard = self.callback_gate.lock().map_err(|_| {
            KeyringError::VaultUnavailable("FFI callback provider lock poisoned".into())
        })?;
        if !*guard {
            return Err(KeyringError::VaultUnavailable(
                "KeyringHandle has been destroyed; host keystore callbacks are disarmed".into(),
            ));
        }
        Ok(guard)
    }
}

impl RootKeyProvider for FfiCallbackRootKeyProvider {
    fn backend_id(&self) -> &'static str {
        self.inner.backend_id()
    }

    fn security_level(&self) -> SecurityLevel {
        self.inner.security_level()
    }

    fn load_existing_kek(
        &self,
        slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        let _guard = self.lock_active()?;
        self.inner.load_existing_kek(slot)
    }

    fn load_or_create_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let _guard = self.lock_active()?;
        self.inner.load_or_create_kek(slot)
    }

    fn delete_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let _guard = self.lock_active()?;
        self.inner.delete_kek(slot)?;
        if let Some((user_data, delete_fn)) = self.delete_cb {
            let rc = (delete_fn)(user_data.as_ptr());
            if rc != 0 {
                return Err(KeyringError::VaultUnavailable(format!(
                    "host delete_kek callback returned status {rc}"
                )));
            }
        }
        Ok(())
    }
}

/// JSON initialization configuration passed to [`keyring_create_with_callbacks`] and
/// [`keyring_create_default`].
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FfiConfig {
    /// Directory where `AtomicFileVaultStore` persists `vault.json`, `kek.wrapped.json`,
    /// `catalog.cache.json`, and `.vault.lock`.
    vault_dir: String,
    /// Optional backend identifier for callback-backed vaults (defaults to `"android-keystore"`).
    #[serde(default)]
    backend_id: Option<String>,
    /// Hardware/OS security tier for callback-backed vaults (required for
    /// [`keyring_create_with_callbacks`], e.g., `"android_strongbox"`, `"android_tee"`,
    /// `"ephemeral_test"`; ignored by [`keyring_create_default`]).
    #[serde(default)]
    security_level: Option<SecurityLevel>,
    /// Optional opt-in allowing `http://127.0.0.1` / `http://[::1]` connector endpoints for local
    /// loopback tests or development servers (defaults to `false`).
    #[serde(default)]
    allow_insecure_loopback: bool,
    /// Optional OS keychain / DPAPI service namespace for [`keyring_create_default`]
    /// (defaults to `"dev.polyglot.keyring"`).
    #[serde(default)]
    service_namespace: Option<String>,
}

/// Opaque embedded handle owning a dedicated Tokio runtime, [`KeyringGateway`], and the
/// single-owner cross-process vault lock (`<vault_dir>/.daemon.lock`).
///
/// Thread safety: concurrent calls to [`keyring_call_control_json`] and [`keyring_call_data_json`]
/// on the same handle are safe (both block synchronously until I/O completes and must never be
/// called on a UI main thread). The caller must ensure all in-flight calls have returned before
/// calling [`keyring_destroy`].
pub struct KeyringHandle {
    runtime: Runtime,
    gateway: KeyringGateway,
    /// Shared lifecycle gate for callback-backed handles; disarmed before runtime shutdown so
    /// detached background tasks can never invoke host callbacks after [`keyring_destroy`] returns.
    callback_gate: Option<Arc<Mutex<bool>>>,
    /// Single-owner cross-process vault lock (`<vault_dir>/.daemon.lock`), declared **last** so
    /// destruction always releases ownership only after `gateway` and `runtime` finish teardown.
    owner_lock: ExclusiveFileLock,
}

fn into_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new(
            r#"{"version":1,"ok":false,"error":{"code":"invalid_request","message":"FFI response contained an interior NUL byte"}}"#,
        )
        .expect("static fallback JSON contains no interior NUL bytes")
        .into_raw(),
    }
}

fn serialize_wire_response(resp: &WireResponse) -> *mut c_char {
    match serde_json::to_string(resp) {
        Ok(encoded) => into_c_string(encoded),
        Err(_) => into_c_string(
            r#"{"version":1,"ok":false,"error":{"code":"invalid_request","message":"failed to serialize WireResponse"}}"#
                .to_string(),
        ),
    }
}

fn error_response_c_string(err: &KeyringError) -> *mut c_char {
    serialize_wire_response(&WireResponse::err(None, err))
}

fn panic_error() -> KeyringError {
    KeyringError::VaultUnavailable("internal panic caught at FFI boundary".to_string())
}

/// Clears `*out_error_json` to null if `out_error_json` is non-null and properly aligned.
///
/// # Safety
/// If non-null, `out_error_json` must be valid for a single write of `*mut c_char`.
unsafe fn clear_out_error(out_error_json: *mut *mut c_char) {
    if out_error_json.is_null() || !out_error_json.is_aligned() {
        return;
    }
    // SAFETY: Non-null and alignment were checked above; caller guarantees writability.
    unsafe {
        *out_error_json = ptr::null_mut();
    }
}

/// Writes a structured `WireResponse` error JSON string into `*out_error_json` if non-null.
///
/// # Safety
/// If non-null, `out_error_json` must be valid for a single write of `*mut c_char`.
unsafe fn write_out_error(out_error_json: *mut *mut c_char, err: &KeyringError) {
    if out_error_json.is_null() || !out_error_json.is_aligned() {
        return;
    }
    let ptr = error_response_c_string(err);
    // SAFETY: Non-null and alignment were checked above; caller guarantees writability.
    unsafe {
        *out_error_json = ptr;
    }
}

/// Reads a required, non-null, NUL-terminated UTF-8 C string.
///
/// # Safety
/// If non-null, `ptr` must point to a valid, NUL-terminated byte sequence readable for the
/// duration of this call.
unsafe fn read_required_c_str(ptr: *const c_char, arg_name: &str) -> KeyringResult<String> {
    if ptr.is_null() {
        return Err(KeyringError::InvalidRequest(format!(
            "{arg_name} must not be null"
        )));
    }
    // SAFETY: `ptr` was verified non-null above and caller guarantees NUL-terminated validity.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let text = cstr
        .to_str()
        .map_err(|_| KeyringError::InvalidRequest(format!("{arg_name} must be valid UTF-8")))?;
    Ok(text.to_string())
}

fn parse_ffi_config(raw: &str) -> KeyringResult<FfiConfig> {
    let cfg: FfiConfig = serde_json::from_str(raw).map_err(|_| {
        KeyringError::InvalidRequest(
            "invalid config_json: malformed JSON or schema mismatch".to_string(),
        )
    })?;
    if cfg.vault_dir.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "config_json vaultDir must not be empty".to_string(),
        ));
    }
    Ok(cfg)
}

fn resolve_backend_id(requested: Option<&str>) -> KeyringResult<&'static str> {
    let Some(raw) = requested else {
        return Ok(ANDROID_KEYSTORE_BACKEND_ID);
    };
    if raw == ANDROID_KEYSTORE_BACKEND_ID {
        return Ok(ANDROID_KEYSTORE_BACKEND_ID);
    }
    if raw.is_empty()
        || raw.len() > MAX_BACKEND_ID_LEN
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(KeyringError::InvalidRequest(format!(
            "config_json backendId must be 1..={MAX_BACKEND_ID_LEN} bytes with no whitespace or control characters"
        )));
    }

    static INTERNED: OnceLock<Mutex<BTreeSet<&'static str>>> = OnceLock::new();
    let mut cache = INTERNED
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .map_err(|_| KeyringError::VaultUnavailable("backendId cache lock poisoned".into()))?;
    if let Some(&existing) = cache.get(raw) {
        return Ok(existing);
    }
    if cache.len() >= MAX_INTERNED_BACKEND_IDS {
        return Err(KeyringError::InvalidRequest(
            "too many distinct custom backendId values registered in this process".to_string(),
        ));
    }
    let leaked: &'static str = Box::leak(raw.to_string().into_boxed_str());
    cache.insert(leaked);
    Ok(leaked)
}

/// Extracts and validates callback fields from a raw `KeyringKeyWrapCallbacks` pointer without
/// materializing a Rust reference to potentially-null required function pointers.
///
/// # Safety
/// If non-null and aligned, `callbacks` must point to a readable `KeyringKeyWrapCallbacks` struct.
unsafe fn read_validated_callbacks(
    callbacks: *const KeyringKeyWrapCallbacks,
) -> KeyringResult<(
    SendSyncUserData,
    KeyringWrapKekFn,
    KeyringUnwrapKekFn,
    Option<KeyringDeleteKekFn>,
)> {
    if callbacks.is_null() {
        return Err(KeyringError::InvalidRequest(
            "callbacks must not be null".to_string(),
        ));
    }
    if !callbacks.is_aligned() {
        return Err(KeyringError::InvalidRequest(
            "callbacks pointer must be properly aligned".to_string(),
        ));
    }

    // SAFETY: `callbacks` is verified non-null and aligned, and caller guarantees it points to a
    // readable `KeyringKeyWrapCallbacks` struct. Reading `wrap_kek` and `unwrap_kek` via
    // `*const Option<extern "C" fn(...)>` relies on Rust's guaranteed null-pointer optimization
    // for `Option<extern "C" fn(...)>` so a C caller passing NULL function pointers is rejected
    // cleanly without undefined behavior.
    let (user_data, wrap_opt, unwrap_opt, delete_opt) = unsafe {
        let user_data = ptr::addr_of!((*callbacks).user_data).read();
        let wrap_opt = ptr::addr_of!((*callbacks).wrap_kek)
            .cast::<Option<KeyringWrapKekFn>>()
            .read();
        let unwrap_opt = ptr::addr_of!((*callbacks).unwrap_kek)
            .cast::<Option<KeyringUnwrapKekFn>>()
            .read();
        let delete_opt = ptr::addr_of!((*callbacks).delete_kek).read();
        (user_data, wrap_opt, unwrap_opt, delete_opt)
    };

    let wrap_kek = wrap_opt.ok_or_else(|| {
        KeyringError::InvalidRequest("callbacks.wrap_kek must not be null".to_string())
    })?;
    let unwrap_kek = unwrap_opt.ok_or_else(|| {
        KeyringError::InvalidRequest("callbacks.unwrap_kek must not be null".to_string())
    })?;

    Ok((
        SendSyncUserData(user_data),
        wrap_kek,
        unwrap_kek,
        delete_opt,
    ))
}

fn build_handle(
    vault_dir: PathBuf,
    allow_insecure_loopback: bool,
    provider: Arc<dyn RootKeyProvider>,
    callback_gate: Option<Arc<Mutex<bool>>>,
) -> KeyringResult<KeyringHandle> {
    let owner_lock = ExclusiveFileLock::try_acquire_vault_owner(&vault_dir)?.ok_or_else(|| {
        KeyringError::VaultUnavailable(
            "another polyglot-keyring owner (daemon, CLI, or embedded handle) already holds the vault owner lock for this vaultDir"
                .to_string(),
        )
    })?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(EMBEDDED_RUNTIME_WORKER_THREADS)
        .thread_name("keyring-ffi-rt")
        .enable_all()
        .build()
        .map_err(|err| {
            KeyringError::VaultUnavailable(format!("failed to build embedded Tokio runtime: {err}"))
        })?;

    let config = KeyringConfig {
        allow_insecure_loopback,
        ..KeyringConfig::default()
    };
    let store = Arc::new(AtomicFileVaultStore::new(vault_dir));
    let gateway = KeyringGateway::new(provider, store, config)?;

    Ok(KeyringHandle {
        runtime,
        gateway,
        callback_gate,
        owner_lock,
    })
}

/// Shared panic-safe constructor wrapper that clears/populates `out_error_json` consistently.
///
/// # Safety
/// `out_error_json` must be null or a properly aligned writable pointer to `*mut c_char`.
unsafe fn finish_create(
    out_error_json: *mut *mut c_char,
    builder: impl FnOnce() -> KeyringResult<KeyringHandle>,
) -> *mut KeyringHandle {
    match catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Forwarded from function safety preconditions.
        unsafe {
            clear_out_error(out_error_json);
        }
        builder()
    })) {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        Ok(Err(err)) => {
            // SAFETY: Forwarded from function safety preconditions.
            unsafe {
                write_out_error(out_error_json, &err);
            }
            ptr::null_mut()
        }
        Err(_) => {
            // SAFETY: Forwarded from function safety preconditions.
            unsafe {
                write_out_error(out_error_json, &panic_error());
            }
            ptr::null_mut()
        }
    }
}

#[derive(Clone, Copy)]
enum DispatchPlane {
    Control,
    Data,
}

/// Shared panic-safe plane dispatcher validating `handle` and `request_json` before delegating to
/// the hardwired Control or Data gateway method.
///
/// # Safety
/// - `handle` must be null or a live [`KeyringHandle`] pointer for the duration of this call.
/// - `request_json` must be null or a valid, NUL-terminated UTF-8 C string.
unsafe fn call_plane_json(
    handle: *mut KeyringHandle,
    request_json: *const c_char,
    plane: DispatchPlane,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || !handle.is_aligned() {
            return error_response_c_string(&KeyringError::InvalidRequest(
                "handle must be a valid non-null KeyringHandle".to_string(),
            ));
        }
        // SAFETY: `handle` was checked non-null and aligned; caller guarantees liveness for the
        // duration of this call. Using a shared `&KeyringHandle` reference allows safe concurrent
        // dispatch across host threads.
        let handle_ref = unsafe { &*handle };

        // SAFETY: Forwarded from function safety preconditions.
        let raw_req = match unsafe { read_required_c_str(request_json, "request_json") } {
            Ok(s) => s,
            Err(err) => return error_response_c_string(&err),
        };

        let response = handle_ref.runtime.block_on(async {
            match plane {
                DispatchPlane::Control => handle_ref.gateway.dispatch_control_json(&raw_req).await,
                DispatchPlane::Data => handle_ref.gateway.dispatch_data_json(&raw_req).await,
            }
        });
        serialize_wire_response(&response)
    }))
    .unwrap_or_else(|_| error_response_c_string(&panic_error()))
}

/// Returns the supported `polyglot-keyring` wire protocol version (`1`).
#[no_mangle]
pub extern "C" fn keyring_protocol_version() -> u32 {
    catch_unwind(|| KEYRING_PROTOCOL_VERSION).unwrap_or(0)
}

/// Creates a new embedded [`KeyringHandle`] backed by host-provided KEK wrap/unwrap callbacks
/// (for Android Keystore StrongBox/TEE or custom native keystores).
///
/// Requires `vaultDir` and an explicit `securityLevel` (e.g., `"android_strongbox"`,
/// `"android_tee"`, `"ephemeral_test"`) in `config_json` so the library never silently claims a
/// hardware security tier on behalf of the host. Also acquires the shared cross-process vault
/// owner lock (`<vaultDir>/.daemon.lock`) and fails closed with `vault_unavailable` if another
/// daemon, CLI command, or embedded handle already owns `vaultDir`.
///
/// On success, sets `*out_error_json` (if non-null) to `NULL` and returns a non-null handle owned
/// by the caller (release via [`keyring_destroy`]).
/// On failure, returns `NULL` and (if `out_error_json` is non-null) writes a freshly allocated
/// `WireResponse` error JSON string into `*out_error_json` (release via [`keyring_free_string`]).
///
/// # Safety
/// - `config_json` must be a valid, NUL-terminated UTF-8 C string (or null, which fails cleanly).
/// - `callbacks` must be null (which fails cleanly) or a properly aligned pointer to a valid
///   [`KeyringKeyWrapCallbacks`] whose `user_data` and function pointers remain valid and
///   thread-safe across arbitrary native OS threads until [`keyring_destroy`] returns.
/// - `out_error_json` must be null or a properly aligned writable pointer to `*mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn keyring_create_with_callbacks(
    config_json: *const c_char,
    callbacks: *const KeyringKeyWrapCallbacks,
    out_error_json: *mut *mut c_char,
) -> *mut KeyringHandle {
    // SAFETY: Forwarded from function safety preconditions.
    unsafe {
        finish_create(out_error_json, || {
            // SAFETY: Forwarded from function safety preconditions.
            let raw_cfg = read_required_c_str(config_json, "config_json")?;
            let cfg = parse_ffi_config(&raw_cfg)?;
            // SAFETY: Forwarded from function safety preconditions.
            let (user_data, wrap_kek, unwrap_kek, delete_kek) =
                read_validated_callbacks(callbacks)?;
            let backend_id = resolve_backend_id(cfg.backend_id.as_deref())?;
            let security_level = cfg.security_level.ok_or_else(|| {
                KeyringError::InvalidRequest(
                    "config_json securityLevel is required for keyring_create_with_callbacks"
                        .to_string(),
                )
            })?;

            let callback_gate = Arc::new(Mutex::new(true));
            let provider: Arc<dyn RootKeyProvider> = Arc::new(FfiCallbackRootKeyProvider::new(
                backend_id,
                security_level,
                user_data,
                wrap_kek,
                unwrap_kek,
                delete_kek,
                Arc::clone(&callback_gate),
            ));

            build_handle(
                PathBuf::from(cfg.vault_dir),
                cfg.allow_insecure_loopback,
                provider,
                Some(callback_gate),
            )
        })
    }
}

/// Creates a new embedded [`KeyringHandle`] using the target OS's default native
/// [`RootKeyProvider`] (`keyring_platform::default_platform_provider`).
///
/// Intended for native desktop embedding (Windows DPAPI, macOS Keychain, Linux Secret Service).
/// Fails closed with `vault_unavailable` on platforms without a built-in OS provider (such as
/// Android, which must use [`keyring_create_with_callbacks`]).
///
/// # Safety
/// - `config_json` must be a valid, NUL-terminated UTF-8 C string (or null, which fails cleanly).
/// - `out_error_json` must be null or a properly aligned writable pointer to `*mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn keyring_create_default(
    config_json: *const c_char,
    out_error_json: *mut *mut c_char,
) -> *mut KeyringHandle {
    // SAFETY: Forwarded from function safety preconditions.
    unsafe {
        finish_create(out_error_json, || {
            // SAFETY: Forwarded from function safety preconditions.
            let raw_cfg = read_required_c_str(config_json, "config_json")?;
            let cfg = parse_ffi_config(&raw_cfg)?;
            let namespace = cfg
                .service_namespace
                .as_deref()
                .unwrap_or(DEFAULT_SERVICE_NAMESPACE);
            let provider = default_platform_provider(namespace)?;
            build_handle(
                PathBuf::from(cfg.vault_dir),
                cfg.allow_insecure_loopback,
                provider,
                None,
            )
        })
    }
}

/// Dispatches a Host Control Plane JSON [`keyring_core::protocol::WireRequest`] strictly through
/// [`KeyringGateway::dispatch_control_json`].
///
/// **Blocking contract:** Blocks the calling thread synchronously until network, OAuth, MCP, and
/// vault I/O complete; hosts **must not** call this on a UI main thread.
///
/// Always returns a freshly allocated UTF-8 JSON [`WireResponse`] string that the caller must
/// release via [`keyring_free_string`].
///
/// # Safety
/// - `handle` must be null (fails cleanly) or a valid, live [`KeyringHandle`] pointer created by
///   [`keyring_create_with_callbacks`] or [`keyring_create_default`].
/// - `request_json` must be null (fails cleanly) or a valid, NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn keyring_call_control_json(
    handle: *mut KeyringHandle,
    request_json: *const c_char,
) -> *mut c_char {
    // SAFETY: Forwarded from function safety preconditions.
    unsafe { call_plane_json(handle, request_json, DispatchPlane::Control) }
}

/// Dispatches an Agent Data Plane JSON [`keyring_core::protocol::WireRequest`] strictly through
/// [`KeyringGateway::dispatch_data_json`].
///
/// **Blocking contract:** Blocks the calling thread synchronously until network, OAuth refresh,
/// MCP, and vault I/O complete; hosts **must not** call this on a UI main thread.
///
/// Always returns a freshly allocated UTF-8 JSON [`WireResponse`] string that the caller must
/// release via [`keyring_free_string`]. Control plane operations and `plane:"control"` requests
/// are always rejected with `plane_forbidden`.
///
/// # Safety
/// - `handle` must be null (fails cleanly) or a valid, live [`KeyringHandle`] pointer created by
///   [`keyring_create_with_callbacks`] or [`keyring_create_default`].
/// - `request_json` must be null (fails cleanly) or a valid, NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn keyring_call_data_json(
    handle: *mut KeyringHandle,
    request_json: *const c_char,
) -> *mut c_char {
    // SAFETY: Forwarded from function safety preconditions.
    unsafe { call_plane_json(handle, request_json, DispatchPlane::Data) }
}

/// Releases a UTF-8 C string previously allocated by `keyring-ffi`.
///
/// Passing a null pointer is a guaranteed safe no-op.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by a `keyring-ffi` function (including via
/// `out_error_json`) that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn keyring_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Caller guarantees `ptr` was produced by `CString::into_raw` within this library
        // and is freed at most once.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }));
}

/// Destroys a [`KeyringHandle`] using an explicit Tokio runtime shutdown `timeout`.
///
/// Extracted for unit testing so tests can pass `Duration::ZERO` and verify that in-flight host
/// callbacks are drained deterministically by `callback_gate` alone (never relying on Tokio worker
/// shutdown grace periods).
///
/// # Safety
/// Identical to [`keyring_destroy`].
unsafe fn destroy_handle_with_timeout(handle: *mut KeyringHandle, timeout: Duration) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || !handle.is_aligned() {
            return;
        }
        // SAFETY: Caller guarantees exclusive ownership of a live `Box<KeyringHandle>` produced by
        // `keyring_create_with_callbacks` or `keyring_create_default`, freed at most once.
        let boxed = unsafe { Box::from_raw(handle) };
        let KeyringHandle {
            runtime,
            gateway,
            callback_gate,
            owner_lock,
        } = *boxed;

        // 1. Disarm host callbacks BEFORE runtime teardown so any currently running callback
        //    finishes deterministically and no detached background task can invoke `user_data`
        //    after return.
        if let Some(gate) = callback_gate {
            let mut active = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            *active = false;
        }

        // 2. Drop gateway prior to runtime shutdown.
        drop(gateway);

        // 3. Drain and shut down the embedded Tokio runtime before relinquishing vault ownership.
        runtime.shutdown_timeout(timeout);

        // 4. Release the single-owner vault lock LAST after runtime teardown completes.
        drop(owner_lock);
    }));
}

/// Destroys a [`KeyringHandle`], disarms and drains any in-flight host keystore callbacks, shuts
/// down its embedded Tokio runtime, and finally releases the cross-process vault owner lock.
///
/// Teardown order is strictly:
/// 1. Lock and disarm `callback_gate` (`*active = false`), draining any active callback.
/// 2. Drop `gateway`.
/// 3. Shut down the embedded Tokio runtime (`shutdown_timeout`).
/// 4. Drop `owner_lock` (`<vault_dir>/.daemon.lock`) last so no new owner can race with teardown.
///
/// Passing a null pointer is a guaranteed safe no-op.
///
/// # Safety
/// `handle` must either be null or a valid pointer previously returned by
/// [`keyring_create_with_callbacks`] or [`keyring_create_default`] that has not already been
/// destroyed, with no concurrent [`keyring_call_control_json`] or [`keyring_call_data_json`]
/// calls still in flight. Host callbacks must not block waiting on the thread calling
/// `keyring_destroy`.
#[no_mangle]
pub unsafe extern "C" fn keyring_destroy(handle: *mut KeyringHandle) {
    // SAFETY: Forwarded from function safety preconditions.
    unsafe {
        destroy_handle_with_timeout(handle, RUNTIME_SHUTDOWN_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    use keyring_core::error::ErrorCode;
    use keyring_core::vault::WrappedKekRecord;

    use super::*;

    #[derive(Default)]
    struct MemorySlot {
        record: Mutex<Option<WrappedKekRecord>>,
    }

    impl WrappedKeySlot for MemorySlot {
        fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>> {
            Ok(self.record.lock().expect("slot lock").clone())
        }

        fn save_wrapped_kek(&self, record: &WrappedKekRecord) -> KeyringResult<()> {
            *self.record.lock().expect("slot lock") = Some(record.clone());
            Ok(())
        }

        fn delete_wrapped_kek(&self) -> KeyringResult<()> {
            *self.record.lock().expect("slot lock") = None;
            Ok(())
        }
    }

    struct UnitCallbackState {
        wrap_calls: AtomicUsize,
        unwrap_calls: AtomicUsize,
        delete_calls: AtomicUsize,
        delete_rc: AtomicI32,
    }

    impl UnitCallbackState {
        fn new(delete_rc: i32) -> Self {
            Self {
                wrap_calls: AtomicUsize::new(0),
                unwrap_calls: AtomicUsize::new(0),
                delete_calls: AtomicUsize::new(0),
                delete_rc: AtomicI32::new(delete_rc),
            }
        }
    }

    extern "C" fn unit_wrap(
        user_data: *mut c_void,
        plaintext_ptr: *const u8,
        plaintext_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: `user_data` points to a live `UnitCallbackState` for the duration of the test.
        let state = unsafe { &*(user_data.cast::<UnitCallbackState>()) };
        state.wrap_calls.fetch_add(1, Ordering::SeqCst);
        if plaintext_len > out_cap {
            return -1;
        }
        // SAFETY: Slices lie within caller-provided bounds.
        let src = unsafe { std::slice::from_raw_parts(plaintext_ptr, plaintext_len) };
        let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, plaintext_len) };
        for (i, &b) in src.iter().enumerate() {
            dst[i] = b ^ 0xA5;
        }
        // SAFETY: `out_len` is valid for a single write.
        unsafe { *out_len = plaintext_len };
        0
    }

    extern "C" fn unit_unwrap(
        user_data: *mut c_void,
        wrapped_ptr: *const u8,
        wrapped_len: usize,
        out_buf: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: `user_data` points to a live `UnitCallbackState` for the duration of the test.
        let state = unsafe { &*(user_data.cast::<UnitCallbackState>()) };
        state.unwrap_calls.fetch_add(1, Ordering::SeqCst);
        if wrapped_len > out_cap {
            return -1;
        }
        // SAFETY: Slices lie within caller-provided bounds.
        let src = unsafe { std::slice::from_raw_parts(wrapped_ptr, wrapped_len) };
        let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, wrapped_len) };
        for (i, &b) in src.iter().enumerate() {
            dst[i] = b ^ 0xA5;
        }
        // SAFETY: `out_len` is valid for a single write.
        unsafe { *out_len = wrapped_len };
        0
    }

    extern "C" fn unit_delete(user_data: *mut c_void) -> i32 {
        // SAFETY: `user_data` points to a live `UnitCallbackState` for the duration of the test.
        let state = unsafe { &*(user_data.cast::<UnitCallbackState>()) };
        state.delete_calls.fetch_add(1, Ordering::SeqCst);
        state.delete_rc.load(Ordering::SeqCst)
    }

    #[test]
    fn protocol_version_matches_core() {
        assert_eq!(keyring_protocol_version(), KEYRING_PROTOCOL_VERSION);
    }

    #[test]
    fn into_c_string_handles_interior_nul_without_panicking() {
        let ptr = into_c_string("broken\0payload".to_string());
        assert!(!ptr.is_null());
        // SAFETY: `ptr` was just allocated by `into_c_string`.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("valid UTF-8")
            .to_string();
        // SAFETY: `ptr` was allocated by `into_c_string` and is freed once.
        unsafe { keyring_free_string(ptr) };

        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid fallback JSON");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "invalid_request");
    }

    #[test]
    fn resolve_backend_id_validates_and_reuses_interned_ids() {
        assert_eq!(
            resolve_backend_id(None).expect("default"),
            ANDROID_KEYSTORE_BACKEND_ID
        );
        assert_eq!(
            resolve_backend_id(Some(ANDROID_KEYSTORE_BACKEND_ID)).expect("exact default"),
            ANDROID_KEYSTORE_BACKEND_ID
        );
        assert!(resolve_backend_id(Some("")).is_err());
        assert!(resolve_backend_id(Some(" leading-space")).is_err());
        assert!(resolve_backend_id(Some("has\nnewline")).is_err());

        let first = resolve_backend_id(Some("test-kms.v1")).expect("first intern");
        let second = resolve_backend_id(Some("test-kms.v1")).expect("reused intern");
        assert_eq!(first, "test-kms.v1");
        assert_eq!(first.as_ptr(), second.as_ptr());
    }

    #[test]
    fn callback_provider_delete_kek_handles_ok_error_and_none() {
        let slot = MemorySlot::default();
        let state = UnitCallbackState::new(0);
        let user_data = SendSyncUserData((&state as *const UnitCallbackState).cast_mut().cast());

        // 1. Optional delete_kek == None clears slot cleanly.
        let no_delete = FfiCallbackRootKeyProvider::new(
            ANDROID_KEYSTORE_BACKEND_ID,
            SecurityLevel::AndroidStrongbox,
            user_data,
            unit_wrap,
            unit_unwrap,
            None,
            Arc::new(Mutex::new(true)),
        );
        let _ = no_delete.load_or_create_kek(&slot).expect("create kek");
        assert!(slot.load_wrapped_kek().expect("load").is_some());
        no_delete.delete_kek(&slot).expect("slot-only delete");
        assert!(slot.load_wrapped_kek().expect("load").is_none());
        assert_eq!(state.delete_calls.load(Ordering::SeqCst), 0);

        // 2. delete_kek returning 0 invokes callback and succeeds.
        let with_delete = FfiCallbackRootKeyProvider::new(
            ANDROID_KEYSTORE_BACKEND_ID,
            SecurityLevel::AndroidStrongbox,
            user_data,
            unit_wrap,
            unit_unwrap,
            Some(unit_delete),
            Arc::new(Mutex::new(true)),
        );
        let _ = with_delete.load_or_create_kek(&slot).expect("create kek");
        with_delete.delete_kek(&slot).expect("delete ok");
        assert!(slot.load_wrapped_kek().expect("load").is_none());
        assert_eq!(state.delete_calls.load(Ordering::SeqCst), 1);

        // 3. delete_kek returning non-zero fails closed with VaultUnavailable.
        state.delete_rc.store(-7, Ordering::SeqCst);
        let err = with_delete
            .delete_kek(&slot)
            .expect_err("non-zero delete_kek must fail closed");
        assert_eq!(err.code(), ErrorCode::VaultUnavailable);
        assert_eq!(state.delete_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn disarmed_callback_gate_fails_closed_with_zero_host_invocations() {
        let slot = MemorySlot::default();
        let state = UnitCallbackState::new(0);
        let user_data = SendSyncUserData((&state as *const UnitCallbackState).cast_mut().cast());
        let gate = Arc::new(Mutex::new(true));

        let provider = FfiCallbackRootKeyProvider::new(
            ANDROID_KEYSTORE_BACKEND_ID,
            SecurityLevel::AndroidStrongbox,
            user_data,
            unit_wrap,
            unit_unwrap,
            Some(unit_delete),
            Arc::clone(&gate),
        );
        let _ = provider.load_or_create_kek(&slot).expect("initial create");
        assert_eq!(state.wrap_calls.load(Ordering::SeqCst), 1);

        // Simulate `keyring_destroy` disarming the shared callback gate.
        *gate.lock().expect("gate lock") = false;

        let err_existing = provider
            .load_existing_kek(&slot)
            .expect_err("disarmed load_existing_kek must fail closed");
        assert_eq!(err_existing.code(), ErrorCode::VaultUnavailable);

        let err_create = provider
            .load_or_create_kek(&slot)
            .expect_err("disarmed load_or_create_kek must fail closed");
        assert_eq!(err_create.code(), ErrorCode::VaultUnavailable);

        let err_delete = provider
            .delete_kek(&slot)
            .expect_err("disarmed delete_kek must fail closed");
        assert_eq!(err_delete.code(), ErrorCode::VaultUnavailable);

        assert_eq!(state.wrap_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.unwrap_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.delete_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn destroy_handle_with_zero_timeout_drains_in_flight_callback_via_callback_gate() {
        use std::sync::{mpsc, Condvar};
        use std::time::{SystemTime, UNIX_EPOCH};

        struct BlockingCallbackState {
            entered: (Mutex<bool>, Condvar),
            release: (Mutex<bool>, Condvar),
            seq: AtomicUsize,
            wrap_exit_seq: AtomicUsize,
            wrap_calls: AtomicUsize,
            unwrap_calls: AtomicUsize,
        }

        impl BlockingCallbackState {
            fn new() -> Self {
                Self {
                    entered: (Mutex::new(false), Condvar::new()),
                    release: (Mutex::new(false), Condvar::new()),
                    seq: AtomicUsize::new(0),
                    wrap_exit_seq: AtomicUsize::new(0),
                    wrap_calls: AtomicUsize::new(0),
                    unwrap_calls: AtomicUsize::new(0),
                }
            }

            fn wait_entered(&self) {
                let (lock, cv) = &self.entered;
                let mut g = lock.lock().expect("entered lock");
                while !*g {
                    g = cv.wait(g).expect("entered wait");
                }
            }

            fn release(&self) {
                let (lock, cv) = &self.release;
                let mut g = lock.lock().expect("release lock");
                *g = true;
                cv.notify_all();
            }
        }

        extern "C" fn blocking_wrap(
            user_data: *mut c_void,
            plaintext_ptr: *const u8,
            plaintext_len: usize,
            out_buf: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            // SAFETY: `user_data` points to a live `BlockingCallbackState` for this test.
            let state = unsafe { &*(user_data.cast::<BlockingCallbackState>()) };
            state.wrap_calls.fetch_add(1, Ordering::SeqCst);

            {
                let (lock, cv) = &state.entered;
                let mut g = lock.lock().expect("entered lock");
                *g = true;
                cv.notify_all();
            }
            {
                let (lock, cv) = &state.release;
                let mut g = lock.lock().expect("release lock");
                while !*g {
                    g = cv.wait(g).expect("release wait");
                }
            }

            if plaintext_len > out_cap {
                return -1;
            }
            // SAFETY: Slices lie within caller-provided bounds.
            let src = unsafe { std::slice::from_raw_parts(plaintext_ptr, plaintext_len) };
            let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, plaintext_len) };
            for (i, &b) in src.iter().enumerate() {
                dst[i] = b ^ 0x5A;
            }
            // SAFETY: `out_len` is valid for a single write.
            unsafe { *out_len = plaintext_len };
            let exit_order = state.seq.fetch_add(1, Ordering::SeqCst) + 1;
            state.wrap_exit_seq.store(exit_order, Ordering::SeqCst);
            0
        }

        extern "C" fn counting_unwrap(
            user_data: *mut c_void,
            wrapped_ptr: *const u8,
            wrapped_len: usize,
            out_buf: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            // SAFETY: `user_data` points to a live `BlockingCallbackState` for this test.
            let state = unsafe { &*(user_data.cast::<BlockingCallbackState>()) };
            state.unwrap_calls.fetch_add(1, Ordering::SeqCst);
            if wrapped_len > out_cap {
                return -1;
            }
            // SAFETY: Slices lie within caller-provided bounds.
            let src = unsafe { std::slice::from_raw_parts(wrapped_ptr, wrapped_len) };
            let dst = unsafe { std::slice::from_raw_parts_mut(out_buf, wrapped_len) };
            for (i, &b) in src.iter().enumerate() {
                dst[i] = b ^ 0x5A;
            }
            // SAFETY: `out_len` is valid for a single write.
            unsafe { *out_len = wrapped_len };
            0
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir().join(format!(
            "pk-ffi-zero-timeout-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp vault dir");

        let state = Arc::new(BlockingCallbackState::new());
        let user_data = SendSyncUserData(Arc::as_ptr(&state).cast_mut().cast::<c_void>());
        let callback_gate = Arc::new(Mutex::new(true));
        let provider: Arc<dyn RootKeyProvider> = Arc::new(FfiCallbackRootKeyProvider::new(
            ANDROID_KEYSTORE_BACKEND_ID,
            SecurityLevel::AndroidStrongbox,
            user_data,
            blocking_wrap,
            counting_unwrap,
            None,
            Arc::clone(&callback_gate),
        ));

        let handle = build_handle(
            temp_dir.clone(),
            false,
            Arc::clone(&provider),
            Some(Arc::clone(&callback_gate)),
        )
        .expect("build handle");
        let handle_ptr = Box::into_raw(Box::new(handle));

        // Spawn a background blocking task inside the handle's runtime that enters `wrap_kek` and
        // holds `callback_gate` while paused.
        let slot = Arc::new(MemorySlot::default());
        let provider_bg = Arc::clone(&provider);
        let slot_bg = Arc::clone(&slot);
        // SAFETY: `handle_ptr` is live and not destroyed yet.
        unsafe {
            (*handle_ptr).runtime.spawn_blocking(move || {
                let _ = provider_bg.load_or_create_kek(slot_bg.as_ref());
            });
        }
        state.wait_entered();

        // Destroy with `Duration::ZERO` so `runtime.shutdown_timeout(Duration::ZERO)` NEVER waits
        // on background tasks: ONLY `callback_gate` can block return until `blocking_wrap` exits.
        let (done_tx, done_rx) = mpsc::channel();
        let state_for_destroy = Arc::clone(&state);
        let handle_addr = handle_ptr as usize;
        let destroyer = std::thread::spawn(move || {
            // SAFETY: `handle_addr` is valid and destroyed once.
            unsafe {
                destroy_handle_with_timeout(handle_addr as *mut KeyringHandle, Duration::ZERO);
            }
            let destroy_order = state_for_destroy.seq.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = done_tx.send(destroy_order);
        });

        // Confirm `destroy_handle_with_timeout(..., Duration::ZERO)` does NOT return early while
        // the callback is still executing.
        assert!(
            matches!(
                done_rx.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "destroy_handle_with_timeout(Duration::ZERO) returned before in-flight wrap_kek exited"
        );

        // Release the paused callback and verify strict happens-before drain order.
        state.release();
        let destroy_order = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("destroyer should finish promptly once callback exits");
        destroyer.join().expect("join destroyer");

        let wrap_order = state.wrap_exit_seq.load(Ordering::SeqCst);
        assert!(
            wrap_order > 0 && destroy_order > wrap_order,
            "callback_gate must hold destroy until wrap_kek returns (wrap={wrap_order}, destroy={destroy_order})"
        );

        // Post-destroy callback attempts must fail closed without touching host pointers.
        let post_err = provider
            .load_existing_kek(slot.as_ref())
            .expect_err("post-destroy unwrap must fail closed");
        assert_eq!(post_err.code(), ErrorCode::VaultUnavailable);
        assert_eq!(state.wrap_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.unwrap_calls.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
