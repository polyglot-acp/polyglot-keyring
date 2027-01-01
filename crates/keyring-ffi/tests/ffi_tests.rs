//! High-signal deterministic C-ABI integration tests for `keyring-ffi` (`ADR 0001` Track 2B).

use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::MaybeUninit;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keyring_ffi::{
    keyring_call_control_json, keyring_call_data_json, keyring_create_default,
    keyring_create_with_callbacks, keyring_destroy, keyring_free_string, keyring_protocol_version,
    KeyringHandle, KeyringKeyWrapCallbacks,
};
use serde_json::{json, Value};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Deterministic RAII temporary directory without adding extra Cargo dependencies.
struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "polyglot-keyring-ffi-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp vault dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic pause/release hook used to hold a host callback in flight across threads.
struct CallbackPauseGate {
    entered: (Mutex<bool>, Condvar),
    release: (Mutex<bool>, Condvar),
    exit_seq: AtomicUsize,
}

impl CallbackPauseGate {
    fn new() -> Self {
        Self {
            entered: (Mutex::new(false), Condvar::new()),
            release: (Mutex::new(false), Condvar::new()),
            exit_seq: AtomicUsize::new(0),
        }
    }

    fn signal_entered(&self) {
        let (lock, cv) = &self.entered;
        let mut guard = lock.lock().expect("entered lock");
        *guard = true;
        cv.notify_all();
    }

    fn wait_until_entered(&self) {
        let (lock, cv) = &self.entered;
        let mut guard = lock.lock().expect("entered lock");
        while !*guard {
            guard = cv.wait(guard).expect("entered wait");
        }
    }

    fn wait_until_released(&self) {
        let (lock, cv) = &self.release;
        let mut guard = lock.lock().expect("release lock");
        while !*guard {
            guard = cv.wait(guard).expect("release wait");
        }
    }

    fn release(&self) {
        let (lock, cv) = &self.release;
        let mut guard = lock.lock().expect("release lock");
        *guard = true;
        cv.notify_all();
    }
}

/// Simulated Android Keystore StrongBox host state bridged over C-ABI `user_data`.
struct MockStrongBoxHost {
    mask: [u8; 32],
    fail_wrap: AtomicBool,
    fail_unwrap: AtomicBool,
    corrupt_out_len: AtomicBool,
    wrap_calls: AtomicUsize,
    unwrap_calls: AtomicUsize,
    pause_wrap: Option<(Arc<CallbackPauseGate>, Arc<AtomicUsize>)>,
}

impl MockStrongBoxHost {
    fn new(seed: u8) -> Self {
        let mut mask = [0u8; 32];
        for (i, slot) in mask.iter_mut().enumerate() {
            *slot = seed.wrapping_add((i as u8).wrapping_mul(17));
        }
        Self {
            mask,
            fail_wrap: AtomicBool::new(false),
            fail_unwrap: AtomicBool::new(false),
            corrupt_out_len: AtomicBool::new(false),
            wrap_calls: AtomicUsize::new(0),
            unwrap_calls: AtomicUsize::new(0),
            pause_wrap: None,
        }
    }

    fn with_wrap_pause(seed: u8, gate: Arc<CallbackPauseGate>, seq: Arc<AtomicUsize>) -> Self {
        let mut host = Self::new(seed);
        host.pause_wrap = Some((gate, seq));
        host
    }

    fn callbacks(&self) -> KeyringKeyWrapCallbacks {
        KeyringKeyWrapCallbacks {
            user_data: (self as *const Self).cast_mut().cast::<c_void>(),
            wrap_kek: mock_wrap_kek,
            unwrap_kek: mock_unwrap_kek,
            delete_kek: None,
        }
    }
}

const WRAP_MAGIC_HEADER: &[u8; 4] = b"SBX1";

extern "C" fn mock_wrap_kek(
    user_data: *mut c_void,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if user_data.is_null() || plaintext_ptr.is_null() || out_buf.is_null() || out_len.is_null() {
        return -10;
    }
    // SAFETY: `user_data` points to a live `MockStrongBoxHost` for the duration of the test.
    let host = unsafe { &*(user_data.cast::<MockStrongBoxHost>()) };
    host.wrap_calls.fetch_add(1, Ordering::SeqCst);

    if let Some((ref gate, _)) = host.pause_wrap {
        gate.signal_entered();
        gate.wait_until_released();
    }

    if host.fail_wrap.load(Ordering::SeqCst) {
        return -1;
    }
    if host.corrupt_out_len.load(Ordering::SeqCst) {
        // SAFETY: `out_len` is non-null and valid for a single write.
        unsafe { *out_len = out_cap.saturating_add(128) };
        return 0;
    }

    let needed = WRAP_MAGIC_HEADER.len() + plaintext_len;
    if needed > out_cap {
        return -2;
    }
    // SAFETY: `plaintext_ptr` is valid for `plaintext_len` bytes and `out_buf` for `out_cap` bytes.
    let plaintext = unsafe { std::slice::from_raw_parts(plaintext_ptr, plaintext_len) };
    let out = unsafe { std::slice::from_raw_parts_mut(out_buf, needed) };

    out[..4].copy_from_slice(WRAP_MAGIC_HEADER);
    for (i, &byte) in plaintext.iter().enumerate() {
        out[4 + i] = byte ^ host.mask[i % host.mask.len()];
    }
    // SAFETY: `out_len` is non-null and valid for a single write.
    unsafe { *out_len = needed };
    if let Some((ref gate, ref seq)) = host.pause_wrap {
        let order = seq.fetch_add(1, Ordering::SeqCst) + 1;
        gate.exit_seq.store(order, Ordering::SeqCst);
    }
    0
}

extern "C" fn mock_unwrap_kek(
    user_data: *mut c_void,
    wrapped_ptr: *const u8,
    wrapped_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if user_data.is_null() || wrapped_ptr.is_null() || out_buf.is_null() || out_len.is_null() {
        return -10;
    }
    // SAFETY: `user_data` points to a live `MockStrongBoxHost` for the duration of the test.
    let host = unsafe { &*(user_data.cast::<MockStrongBoxHost>()) };
    host.unwrap_calls.fetch_add(1, Ordering::SeqCst);

    if host.fail_unwrap.load(Ordering::SeqCst) {
        return -2;
    }
    if wrapped_len <= WRAP_MAGIC_HEADER.len() {
        return -3;
    }
    // SAFETY: `wrapped_ptr` is valid for `wrapped_len` bytes.
    let wrapped = unsafe { std::slice::from_raw_parts(wrapped_ptr, wrapped_len) };
    if &wrapped[..4] != WRAP_MAGIC_HEADER {
        return -4;
    }

    let payload_len = wrapped_len - WRAP_MAGIC_HEADER.len();
    if payload_len > out_cap {
        return -5;
    }
    // SAFETY: `out_buf` is valid for `out_cap >= payload_len` bytes.
    let out = unsafe { std::slice::from_raw_parts_mut(out_buf, payload_len) };
    for (i, &byte) in wrapped[4..].iter().enumerate() {
        out[i] = byte ^ host.mask[i % host.mask.len()];
    }
    // SAFETY: `out_len` is non-null and valid for a single write.
    unsafe { *out_len = payload_len };
    0
}

unsafe fn take_json_response(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned null JSON string");
    // SAFETY: `ptr` was allocated by `keyring-ffi` and is NUL-terminated UTF-8.
    let raw = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI response must be valid UTF-8")
        .to_string();
    // SAFETY: `ptr` is freed once via `keyring_free_string`.
    unsafe { keyring_free_string(ptr) };
    serde_json::from_str(&raw).expect("FFI response must be valid JSON")
}

fn call_control(handle: *mut KeyringHandle, req: &Value) -> Value {
    let c_req = CString::new(req.to_string()).expect("valid CString");
    // SAFETY: `handle` is live and `c_req` is a valid NUL-terminated UTF-8 string.
    let resp_ptr = unsafe { keyring_call_control_json(handle, c_req.as_ptr()) };
    // SAFETY: `resp_ptr` was returned by `keyring_call_control_json`.
    unsafe { take_json_response(resp_ptr) }
}

fn call_data(handle: *mut KeyringHandle, req: &Value) -> Value {
    let c_req = CString::new(req.to_string()).expect("valid CString");
    // SAFETY: `handle` is live and `c_req` is a valid NUL-terminated UTF-8 string.
    let resp_ptr = unsafe { keyring_call_data_json(handle, c_req.as_ptr()) };
    // SAFETY: `resp_ptr` was returned by `keyring_call_data_json`.
    unsafe { take_json_response(resp_ptr) }
}

fn create_handle_with_host(
    vault_dir: &Path,
    host: &MockStrongBoxHost,
    allow_insecure_loopback: bool,
) -> *mut KeyringHandle {
    let cfg = json!({
        "vaultDir": vault_dir.to_string_lossy(),
        "backendId": "android-keystore",
        "securityLevel": "android_strongbox",
        "allowInsecureLoopback": allow_insecure_loopback
    });
    let c_cfg = CString::new(cfg.to_string()).expect("valid config CString");
    let callbacks = host.callbacks();
    let mut err_ptr: *mut c_char = ptr::null_mut();

    // SAFETY: `c_cfg`, `callbacks`, and `err_ptr` satisfy all FFI preconditions.
    let handle = unsafe { keyring_create_with_callbacks(c_cfg.as_ptr(), &callbacks, &mut err_ptr) };
    assert!(
        err_ptr.is_null(),
        "expected null out_error_json on success, got: {:?}",
        if err_ptr.is_null() {
            None
        } else {
            // SAFETY: `err_ptr` was set by `keyring_create_with_callbacks`.
            Some(unsafe { take_json_response(err_ptr) })
        }
    );
    assert!(!handle.is_null(), "expected valid KeyringHandle");
    handle
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut headers = String::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
        headers.push_str(&line);
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    Some((headers.to_ascii_lowercase(), body))
}

#[test]
fn strongbox_callback_end_to_end_zero_plaintext_and_cross_restart_persistence() {
    assert_eq!(keyring_protocol_version(), 1);

    let vault_dir = TempVaultDir::new("strongbox-e2e");
    let host = MockStrongBoxHost::new(0x5C);
    let secret_api_key = "test-token-placeholder-strongbox-secret-42";

    // Session 1: initialize vault, upsert connector, store API key.
    let handle1 = create_handle_with_host(vault_dir.path(), &host, false);

    let status1 = call_control(
        handle1,
        &json!({
            "version": 1,
            "id": "st-1",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(status1["ok"], true);
    assert_eq!(status1["id"], "st-1");
    assert_eq!(status1["result"]["backendId"], "android-keystore");
    assert_eq!(status1["result"]["securityLevel"], "android_strongbox");
    assert_eq!(status1["result"]["connectorCount"], 0);
    let key_id_1 = status1["result"]["keyId"]
        .as_str()
        .expect("keyId string")
        .to_string();
    assert!(key_id_1.starts_with("kek-"));
    assert_eq!(host.wrap_calls.load(Ordering::SeqCst), 1);

    let upsert = call_control(
        handle1,
        &json!({
            "version": 1,
            "id": "up-1",
            "plane": "control",
            "op": "connector.upsert",
            "payload": {
                "id": "example-tracker",
                "name": "Example Tracker",
                "endpointUrl": "https://mcp.example.com/v1",
                "authMode": "api_key",
                "policy": "standard"
            }
        }),
    );
    assert_eq!(upsert["ok"], true);
    assert_eq!(
        upsert["result"]["connector"]["config"]["id"],
        "example-tracker"
    );
    assert_eq!(
        upsert["result"]["connector"]["authStatus"],
        "unauthenticated"
    );

    let set_key = call_control(
        handle1,
        &json!({
            "version": 1,
            "id": "ak-1",
            "plane": "control",
            "op": "connector.set_api_key",
            "payload": {
                "connectorId": "example-tracker",
                "apiKey": secret_api_key
            }
        }),
    );
    assert_eq!(set_key["ok"], true);
    assert_eq!(set_key["result"]["authStatus"], "authorized");

    // Verify disk persistence contains zero plaintext API key material.
    let vault_json_path = vault_dir.path().join("vault.json");
    let vault_json_text = fs::read_to_string(&vault_json_path).expect("read vault.json");
    assert!(
        !vault_json_text.contains(secret_api_key),
        "vault.json must NEVER contain plaintext API key"
    );
    assert!(
        vault_json_text.contains("ciphertextB64"),
        "vault.json must persist AES-256-GCM ciphertext envelope"
    );
    assert!(
        vault_dir.path().join("kek.wrapped.json").exists(),
        "kek.wrapped.json must exist"
    );

    // Destroy handle 1 completely to simulate mobile/host process restart.
    // SAFETY: `handle1` is valid and destroyed once.
    unsafe { keyring_destroy(handle1) };

    // Session 2: recreate handle on the exact same vault directory and callbacks.
    let handle2 = create_handle_with_host(vault_dir.path(), &host, false);

    let status2 = call_control(
        handle2,
        &json!({
            "version": 1,
            "id": "st-2",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(status2["ok"], true);
    assert_eq!(status2["result"]["securityLevel"], "android_strongbox");
    assert_eq!(status2["result"]["keyId"], key_id_1);
    assert_eq!(status2["result"]["connectorCount"], 1);
    assert!(
        host.unwrap_calls.load(Ordering::SeqCst) >= 2,
        "restart must unwrap existing wrapped KEK instead of minting a new one"
    );
    assert_eq!(
        host.wrap_calls.load(Ordering::SeqCst),
        1,
        "restart must never re-wrap/replace existing KEK"
    );

    let listed = call_control(
        handle2,
        &json!({
            "version": 1,
            "id": "ls-2",
            "plane": "control",
            "op": "connector.list",
            "payload": {}
        }),
    );
    assert_eq!(listed["ok"], true);
    assert_eq!(
        listed["result"]["connectors"][0]["config"]["id"],
        "example-tracker"
    );
    assert_eq!(
        listed["result"]["connectors"][0]["authStatus"],
        "authorized"
    );

    let search = call_data(
        handle2,
        &json!({
            "version": 1,
            "id": "sr-2",
            "plane": "data",
            "op": "external_mcp.search",
            "payload": {
                "caller": {
                    "nodeId": "android-node-1",
                    "sessionId": "session-1"
                },
                "query": "issue"
            }
        }),
    );
    assert_eq!(search["ok"], true);
    assert_eq!(search["id"], "sr-2");
    assert_eq!(search["result"]["totalMatched"], 0);
    assert!(
        search["result"]
            .get("connectorsNeedingAuth")
            .and_then(Value::as_array)
            .map_or(true, Vec::is_empty),
        "authorized connector must not appear in connectorsNeedingAuth"
    );

    // SAFETY: `handle2` is valid and destroyed once.
    unsafe { keyring_destroy(handle2) };
}

#[test]
fn strict_plane_isolation_enforced_on_control_and_data_entrypoints() {
    let vault_dir = TempVaultDir::new("plane-isolation");
    let host = MockStrongBoxHost::new(0x21);
    let handle = create_handle_with_host(vault_dir.path(), &host, false);

    // 1. Data entrypoint with plane:"data" attempting a Control Plane op -> plane_forbidden.
    let data_op_escalation = call_data(
        handle,
        &json!({
            "version": 1,
            "id": "esc-1",
            "plane": "data",
            "op": "connector.set_api_key",
            "payload": {
                "connectorId": "example-tracker",
                "apiKey": "test-token-placeholder"
            }
        }),
    );
    assert_eq!(data_op_escalation["ok"], false);
    assert_eq!(data_op_escalation["error"]["code"], "plane_forbidden");

    // 2. Data entrypoint with plane:"control" -> plane_forbidden.
    let data_plane_escalation = call_data(
        handle,
        &json!({
            "version": 1,
            "id": "esc-2",
            "plane": "control",
            "op": "connector.set_api_key",
            "payload": {
                "connectorId": "example-tracker",
                "apiKey": "test-token-placeholder"
            }
        }),
    );
    assert_eq!(data_plane_escalation["ok"], false);
    assert_eq!(data_plane_escalation["error"]["code"], "plane_forbidden");

    // 3. Control entrypoint with plane:"data" -> plane_forbidden.
    let control_plane_mismatch = call_control(
        handle,
        &json!({
            "version": 1,
            "id": "esc-3",
            "plane": "data",
            "op": "external_mcp.search",
            "payload": {
                "caller": {
                    "nodeId": "node-1",
                    "sessionId": "session-1"
                }
            }
        }),
    );
    assert_eq!(control_plane_mismatch["ok"], false);
    assert_eq!(control_plane_mismatch["error"]["code"], "plane_forbidden");

    // SAFETY: `handle` is valid and destroyed once.
    unsafe { keyring_destroy(handle) };
}

#[test]
fn null_pointers_invalid_utf8_malformed_json_and_zeroed_callbacks_fail_safely() {
    // Freeing null string and destroying null handle must be safe no-ops.
    // SAFETY: Null pointers are explicitly documented as safe no-ops.
    unsafe {
        keyring_free_string(ptr::null_mut());
        keyring_destroy(ptr::null_mut());
    }

    // Null handle on Control and Data dispatchers -> invalid_request.
    let valid_req = CString::new(
        json!({
            "version": 1,
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        })
        .to_string(),
    )
    .expect("valid CString");
    // SAFETY: Passing null handle is documented to fail cleanly.
    let ctrl_null = unsafe {
        take_json_response(keyring_call_control_json(
            ptr::null_mut(),
            valid_req.as_ptr(),
        ))
    };
    assert_eq!(ctrl_null["ok"], false);
    assert_eq!(ctrl_null["error"]["code"], "invalid_request");

    // SAFETY: Passing null handle is documented to fail cleanly.
    let data_null =
        unsafe { take_json_response(keyring_call_data_json(ptr::null_mut(), valid_req.as_ptr())) };
    assert_eq!(data_null["ok"], false);
    assert_eq!(data_null["error"]["code"], "invalid_request");

    // Null config_json / missing securityLevel / null callbacks / zeroed callbacks -> invalid_request.
    let vault_dir = TempVaultDir::new("safety-boundaries");
    let host = MockStrongBoxHost::new(0x77);
    let callbacks = host.callbacks();
    let valid_cfg = CString::new(
        json!({
            "vaultDir": vault_dir.path().to_string_lossy(),
            "securityLevel": "android_strongbox"
        })
        .to_string(),
    )
    .expect("valid CString");

    // Omitting `securityLevel` or passing `null` must fail closed with `invalid_request`.
    for missing_sec_cfg in [
        json!({ "vaultDir": vault_dir.path().to_string_lossy() }),
        json!({ "vaultDir": vault_dir.path().to_string_lossy(), "securityLevel": null }),
    ] {
        let c_cfg = CString::new(missing_sec_cfg.to_string()).expect("valid CString");
        let mut err_ptr_sec: *mut c_char = ptr::null_mut();
        // SAFETY: `c_cfg`, `callbacks`, and `err_ptr_sec` satisfy FFI preconditions.
        let h_sec =
            unsafe { keyring_create_with_callbacks(c_cfg.as_ptr(), &callbacks, &mut err_ptr_sec) };
        assert!(h_sec.is_null());
        // SAFETY: `err_ptr_sec` was written by `keyring_create_with_callbacks`.
        let err_sec = unsafe { take_json_response(err_ptr_sec) };
        assert_eq!(err_sec["ok"], false);
        assert_eq!(err_sec["error"]["code"], "invalid_request");
    }

    let mut err_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: Null config_json must fail cleanly and populate `err_ptr`.
    let h1 = unsafe { keyring_create_with_callbacks(ptr::null(), &callbacks, &mut err_ptr) };
    assert!(h1.is_null());
    // SAFETY: `err_ptr` was written by `keyring_create_with_callbacks`.
    let err1 = unsafe { take_json_response(err_ptr) };
    assert_eq!(err1["ok"], false);
    assert_eq!(err1["error"]["code"], "invalid_request");

    let mut err_ptr2: *mut c_char = ptr::null_mut();
    // SAFETY: Null callbacks pointer must fail cleanly and populate `err_ptr2`.
    let h2 =
        unsafe { keyring_create_with_callbacks(valid_cfg.as_ptr(), ptr::null(), &mut err_ptr2) };
    assert!(h2.is_null());
    // SAFETY: `err_ptr2` was written by `keyring_create_with_callbacks`.
    let err2 = unsafe { take_json_response(err_ptr2) };
    assert_eq!(err2["ok"], false);
    assert_eq!(err2["error"]["code"], "invalid_request");

    // Zeroed callbacks struct (NULL function pointers from C) must fail cleanly without UB.
    let zeroed_cbs: MaybeUninit<KeyringKeyWrapCallbacks> = MaybeUninit::zeroed();
    let mut err_ptr3: *mut c_char = ptr::null_mut();
    // SAFETY: `zeroed_cbs.as_ptr()` is aligned and readable; Rust validates fn pointers via Option.
    let h3 = unsafe {
        keyring_create_with_callbacks(valid_cfg.as_ptr(), zeroed_cbs.as_ptr(), &mut err_ptr3)
    };
    assert!(h3.is_null());
    // SAFETY: `err_ptr3` was written by `keyring_create_with_callbacks`.
    let err3 = unsafe { take_json_response(err_ptr3) };
    assert_eq!(err3["ok"], false);
    assert_eq!(err3["error"]["code"], "invalid_request");

    // Passing null `out_error_json` on failure must not crash.
    // SAFETY: Null `out_error_json` is explicitly supported.
    let h_null_out =
        unsafe { keyring_create_with_callbacks(ptr::null(), ptr::null(), ptr::null_mut()) };
    assert!(h_null_out.is_null());

    // Invalid UTF-8 bytes as config_json -> invalid_request.
    let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let mut err_ptr4: *mut c_char = ptr::null_mut();
    // SAFETY: `invalid_utf8` is a NUL-terminated byte slice containing invalid UTF-8.
    let h4 = unsafe {
        keyring_create_with_callbacks(
            invalid_utf8.as_ptr().cast::<c_char>(),
            &callbacks,
            &mut err_ptr4,
        )
    };
    assert!(h4.is_null());
    // SAFETY: `err_ptr4` was written by `keyring_create_with_callbacks`.
    let err4 = unsafe { take_json_response(err_ptr4) };
    assert_eq!(err4["ok"], false);
    assert_eq!(err4["error"]["code"], "invalid_request");

    // Valid handle tests for null request_json, invalid UTF-8, and malformed JSON.
    let handle = create_handle_with_host(vault_dir.path(), &host, false);

    // SAFETY: Null request_json must return structured invalid_request JSON.
    let req_null = unsafe { take_json_response(keyring_call_control_json(handle, ptr::null())) };
    assert_eq!(req_null["ok"], false);
    assert_eq!(req_null["error"]["code"], "invalid_request");

    // SAFETY: Invalid UTF-8 NUL-terminated buffer must return structured invalid_request JSON.
    let req_utf8 = unsafe {
        take_json_response(keyring_call_data_json(
            handle,
            invalid_utf8.as_ptr().cast::<c_char>(),
        ))
    };
    assert_eq!(req_utf8["ok"], false);
    assert_eq!(req_utf8["error"]["code"], "invalid_request");

    let bad_json = CString::new("{not valid json").expect("valid CString");
    // SAFETY: Malformed JSON must return structured invalid_request JSON.
    let req_bad_json =
        unsafe { take_json_response(keyring_call_control_json(handle, bad_json.as_ptr())) };
    assert_eq!(req_bad_json["ok"], false);
    assert_eq!(req_bad_json["error"]["code"], "invalid_request");

    // SAFETY: `handle` is valid and destroyed once.
    unsafe { keyring_destroy(handle) };
}

#[test]
fn callback_failures_and_oversized_out_len_fail_closed_with_vault_unavailable() {
    // 1. Failing wrap_kek callback -> vault_unavailable, no wrapped KEK persisted.
    let dir1 = TempVaultDir::new("fail-wrap");
    let host1 = MockStrongBoxHost::new(0x11);
    host1.fail_wrap.store(true, Ordering::SeqCst);
    let handle1 = create_handle_with_host(dir1.path(), &host1, false);

    let res1 = call_control(
        handle1,
        &json!({
            "version": 1,
            "id": "fw-1",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(res1["ok"], false);
    assert_eq!(res1["error"]["code"], "vault_unavailable");
    assert!(!dir1.path().join("kek.wrapped.json").exists());
    // SAFETY: `handle1` is valid and destroyed once.
    unsafe { keyring_destroy(handle1) };

    // 2. Host returning out_len > out_cap -> fails closed with vault_unavailable (no over-read).
    let dir2 = TempVaultDir::new("bad-out-len");
    let host2 = MockStrongBoxHost::new(0x22);
    host2.corrupt_out_len.store(true, Ordering::SeqCst);
    let handle2 = create_handle_with_host(dir2.path(), &host2, false);

    let res2 = call_control(
        handle2,
        &json!({
            "version": 1,
            "id": "ol-1",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(res2["ok"], false);
    assert_eq!(res2["error"]["code"], "vault_unavailable");
    // SAFETY: `handle2` is valid and destroyed once.
    unsafe { keyring_destroy(handle2) };

    // 3. Seeded vault whose unwrap_kek subsequently fails -> fails closed with vault_unavailable.
    let dir3 = TempVaultDir::new("fail-unwrap");
    let host3 = MockStrongBoxHost::new(0x33);
    let handle3 = create_handle_with_host(dir3.path(), &host3, false);

    let init = call_control(
        handle3,
        &json!({
            "version": 1,
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(init["ok"], true);

    host3.fail_unwrap.store(true, Ordering::SeqCst);
    let locked = call_control(
        handle3,
        &json!({
            "version": 1,
            "id": "fu-1",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(locked["ok"], false);
    assert_eq!(locked["error"]["code"], "vault_unavailable");

    // SAFETY: `handle3` is valid and destroyed once.
    unsafe { keyring_destroy(handle3) };
}

#[test]
fn create_default_validates_config_and_matches_platform_contract() {
    // Malformed config must fail cleanly with invalid_request on all platforms.
    let bad_cfg = CString::new(r#"{"vaultDir":""}"#).expect("valid CString");
    let mut err_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: `bad_cfg` and `err_ptr` satisfy FFI preconditions.
    let bad_handle = unsafe { keyring_create_default(bad_cfg.as_ptr(), &mut err_ptr) };
    assert!(bad_handle.is_null());
    // SAFETY: `err_ptr` was populated by `keyring_create_default`.
    let err_json = unsafe { take_json_response(err_ptr) };
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "invalid_request");

    #[cfg(windows)]
    {
        let dir = TempVaultDir::new("default-win-dpapi");
        let cfg = CString::new(
            json!({
                "vaultDir": dir.path().to_string_lossy(),
                "serviceNamespace": "dev.polyglot.keyring.ffi-test"
            })
            .to_string(),
        )
        .expect("valid CString");
        let mut ok_err: *mut c_char = ptr::null_mut();
        // SAFETY: `cfg` and `ok_err` satisfy FFI preconditions.
        let handle = unsafe { keyring_create_default(cfg.as_ptr(), &mut ok_err) };
        assert!(ok_err.is_null());
        assert!(!handle.is_null());

        let status = call_control(
            handle,
            &json!({
                "version": 1,
                "id": "win-1",
                "plane": "control",
                "op": "vault.status",
                "payload": {}
            }),
        );
        assert_eq!(status["ok"], true);
        assert_eq!(status["result"]["backendId"], "win-dpapi");
        assert_eq!(status["result"]["securityLevel"], "windows_dpapi");

        // SAFETY: `handle` is valid and destroyed once.
        unsafe { keyring_destroy(handle) };
    }
}

#[test]
fn cross_restart_decrypts_secret_for_sync_catalog_search_and_concurrent_calls() {
    let expected_secret = "test-token-placeholder-loopback-sync-777";
    let expected_auth_header = format!("authorization: bearer {expected_secret}");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock MCP server");
    let addr = listener.local_addr().expect("local addr");

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_server = Arc::clone(&stop_flag);
    let auth_verified_count = Arc::new(AtomicUsize::new(0));
    let auth_count_for_server = Arc::clone(&auth_verified_count);

    let server_thread = thread::spawn(move || {
        while !stop_for_server.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_for_server.load(Ordering::SeqCst) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

            let Some((header_text, body_bytes)) = read_http_request(&mut stream) else {
                continue;
            };
            let req_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
            let method = req_json["method"].as_str().unwrap_or("");
            let rpc_id = req_json.get("id").cloned().unwrap_or(json!(1));

            if !header_text.contains(&expected_auth_header) {
                let resp =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            auth_count_for_server.fetch_add(1, Ordering::SeqCst);

            let (status_line, body_str) = match method {
                "initialize" => (
                    "200 OK",
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "mock-mcp", "version": "1.0.0" }
                        }
                    })
                    .to_string(),
                ),
                "notifications/initialized" => ("202 Accepted", String::new()),
                "tools/list" => (
                    "200 OK",
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "tools": [{
                                "name": "list_records",
                                "description": "List records from example tracker",
                                "inputSchema": { "type": "object" },
                                "annotations": { "readOnlyHint": true }
                            }]
                        }
                    })
                    .to_string(),
                ),
                _ => (
                    "200 OK",
                    json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "error": { "code": -32601, "message": "method not found" }
                    })
                    .to_string(),
                ),
            };

            let resp = if body_str.is_empty() {
                format!(
                    "HTTP/1.1 {status_line}\r\nMcp-Session-Id: mock-sess-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nMcp-Session-Id: mock-sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                    body_str.len()
                )
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let vault_dir = TempVaultDir::new("loopback-sync-e2e");
    let host = MockStrongBoxHost::new(0x9A);
    let endpoint = format!("http://127.0.0.1:{}/mcp", addr.port());

    // Session 1: configure loopback connector & install encrypted API key.
    let handle1 = create_handle_with_host(vault_dir.path(), &host, true);
    let upsert = call_control(
        handle1,
        &json!({
            "version": 1,
            "plane": "control",
            "op": "connector.upsert",
            "payload": {
                "id": "loopback-demo",
                "name": "Loopback Demo",
                "endpointUrl": endpoint,
                "authMode": "api_key",
                "policy": "standard"
            }
        }),
    );
    assert_eq!(upsert["ok"], true);

    let set_key = call_control(
        handle1,
        &json!({
            "version": 1,
            "plane": "control",
            "op": "connector.set_api_key",
            "payload": {
                "connectorId": "loopback-demo",
                "apiKey": expected_secret
            }
        }),
    );
    assert_eq!(set_key["ok"], true);

    // SAFETY: `handle1` is valid and destroyed once.
    unsafe { keyring_destroy(handle1) };

    // Session 2: new handle unwraps KEK, decrypts API key, syncs catalog, and serves search.
    let handle2 = create_handle_with_host(vault_dir.path(), &host, true);
    let sync = call_control(
        handle2,
        &json!({
            "version": 1,
            "id": "sync-1",
            "plane": "control",
            "op": "connector.sync_catalog",
            "payload": { "connectorId": "loopback-demo" }
        }),
    );
    assert_eq!(sync["ok"], true, "sync_catalog failed: {sync}");
    assert_eq!(sync["result"]["toolCount"], 1);
    assert!(
        auth_verified_count.load(Ordering::SeqCst) >= 2,
        "mock MCP server must verify decrypted Bearer API key on initialize and tools/list"
    );

    // Exercise concurrent Control + Data dispatch against the same live KeyringHandle.
    let handle_addr = handle2 as usize;
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let t_ctrl = thread::spawn(move || {
        b1.wait();
        call_control(
            handle_addr as *mut KeyringHandle,
            &json!({
                "version": 1,
                "id": "conc-ctrl",
                "plane": "control",
                "op": "vault.status",
                "payload": {}
            }),
        )
    });
    let b2 = Arc::clone(&barrier);
    let t_data = thread::spawn(move || {
        b2.wait();
        call_data(
            handle_addr as *mut KeyringHandle,
            &json!({
                "version": 1,
                "id": "conc-data",
                "plane": "data",
                "op": "external_mcp.search",
                "payload": {
                    "caller": {
                        "nodeId": "android-pda-1",
                        "sessionId": "session-concurrent"
                    },
                    "query": "records"
                }
            }),
        )
    });

    let ctrl_res = t_ctrl.join().expect("control thread");
    let data_res = t_data.join().expect("data thread");
    assert_eq!(ctrl_res["ok"], true);
    assert_eq!(ctrl_res["result"]["securityLevel"], "android_strongbox");
    assert_eq!(data_res["ok"], true);
    assert_eq!(data_res["result"]["totalMatched"], 1);
    assert_eq!(data_res["result"]["tools"][0]["name"], "list_records");

    // SAFETY: Both worker threads joined; `handle2` is destroyed once.
    unsafe { keyring_destroy(handle2) };
    stop_flag.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = server_thread.join();
}

#[test]
fn single_owner_vault_lock_rejects_second_handle_until_first_is_destroyed() {
    let vault_dir = TempVaultDir::new("single-owner-lock");
    let host = MockStrongBoxHost::new(0x44);

    let handle1 = create_handle_with_host(vault_dir.path(), &host, false);

    // Second callback handle on the exact same vaultDir must fail closed with vault_unavailable.
    let cb_cfg = CString::new(
        json!({
            "vaultDir": vault_dir.path().to_string_lossy(),
            "securityLevel": "android_strongbox"
        })
        .to_string(),
    )
    .expect("valid CString");
    let callbacks = host.callbacks();
    let mut err_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: `cb_cfg`, `callbacks`, and `err_ptr` satisfy FFI preconditions.
    let handle2 =
        unsafe { keyring_create_with_callbacks(cb_cfg.as_ptr(), &callbacks, &mut err_ptr) };
    assert!(
        handle2.is_null(),
        "second handle on same vaultDir must fail"
    );
    // SAFETY: `err_ptr` was written by `keyring_create_with_callbacks`.
    let err_json = unsafe { take_json_response(err_ptr) };
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "vault_unavailable");

    // Default desktop handle on the same vaultDir must also fail closed with vault_unavailable.
    let default_cfg =
        CString::new(json!({ "vaultDir": vault_dir.path().to_string_lossy() }).to_string())
            .expect("valid CString");
    let mut default_err_ptr: *mut c_char = ptr::null_mut();
    // SAFETY: `default_cfg` and `default_err_ptr` satisfy FFI preconditions.
    let handle_default =
        unsafe { keyring_create_default(default_cfg.as_ptr(), &mut default_err_ptr) };
    assert!(
        handle_default.is_null(),
        "default handle on already-owned vaultDir must fail"
    );
    // SAFETY: `default_err_ptr` was written by `keyring_create_default`.
    let default_err_json = unsafe { take_json_response(default_err_ptr) };
    assert_eq!(default_err_json["ok"], false);
    assert_eq!(default_err_json["error"]["code"], "vault_unavailable");

    // Destroying handle1 releases the owner lock after runtime shutdown, allowing handle3.
    // SAFETY: `handle1` is valid and destroyed once.
    unsafe { keyring_destroy(handle1) };

    let handle3 = create_handle_with_host(vault_dir.path(), &host, false);
    let status = call_control(
        handle3,
        &json!({
            "version": 1,
            "id": "after-release",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        }),
    );
    assert_eq!(status["ok"], true);
    assert_eq!(status["result"]["securityLevel"], "android_strongbox");

    // SAFETY: `handle3` is valid and destroyed once.
    unsafe { keyring_destroy(handle3) };
}

#[test]
fn destroy_drains_in_flight_background_callback_and_prevents_post_destroy_invocations() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock OAuth server");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let base_for_server = base_url.clone();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_for_server = Arc::clone(&stop_flag);
    let server_thread = thread::spawn(move || {
        while !stop_for_server.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_for_server.load(Ordering::SeqCst) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let Some((headers_lower, _body)) = read_http_request(&mut stream) else {
                continue;
            };
            let first_line = headers_lower.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

            let body_str = match (method, path) {
                ("get", "/.well-known/oauth-protected-resource/mcp")
                | ("get", "/.well-known/oauth-protected-resource") => json!({
                    "resource": format!("{base_for_server}/mcp"),
                    "authorization_servers": [base_for_server],
                    "scopes_supported": ["read"],
                    "bearer_methods_supported": ["header"]
                })
                .to_string(),
                ("get", "/.well-known/oauth-authorization-server") => json!({
                    "issuer": base_for_server,
                    "authorization_endpoint": format!("{base_for_server}/authorize"),
                    "token_endpoint": format!("{base_for_server}/token"),
                    "scopes_supported": ["read"],
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code"],
                    "token_endpoint_auth_methods_supported": ["none"],
                    "code_challenge_methods_supported": ["S256"]
                })
                .to_string(),
                ("post", "/token") => json!({
                    "access_token": "test-token-placeholder-oauth-drain",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "read"
                })
                .to_string(),
                _ => {
                    let resp =
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                }
            };

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                body_str.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let vault_dir = TempVaultDir::new("destroy-drain-callback");
    let pause_gate = Arc::new(CallbackPauseGate::new());
    let seq = Arc::new(AtomicUsize::new(0));
    let host = MockStrongBoxHost::with_wrap_pause(0x6B, Arc::clone(&pause_gate), Arc::clone(&seq));

    let handle = create_handle_with_host(vault_dir.path(), &host, true);

    let upsert = call_control(
        handle,
        &json!({
            "version": 1,
            "plane": "control",
            "op": "connector.upsert",
            "payload": {
                "id": "oauth-drain-demo",
                "name": "OAuth Drain Demo",
                "endpointUrl": format!("{base_url}/mcp"),
                "authMode": "oauth21",
                "staticClientId": "test-static-client",
                "policy": "standard"
            }
        }),
    );
    assert_eq!(upsert["ok"], true, "upsert failed: {upsert}");

    // `start_oauth` returns immediately while spawning its background callback completion task.
    let started = call_control(
        handle,
        &json!({
            "version": 1,
            "plane": "control",
            "op": "connector.start_oauth",
            "payload": { "connectorId": "oauth-drain-demo" }
        }),
    );
    assert_eq!(started["ok"], true, "start_oauth failed: {started}");
    let state = started["result"]["state"]
        .as_str()
        .expect("oauth state")
        .to_string();
    let redirect_uri = started["result"]["redirectUri"]
        .as_str()
        .expect("redirectUri")
        .to_string();

    // Deliver the loopback authorization callback so the background Tokio task exchanges the code
    // and enters `wrap_kek` while NO `keyring_call_*` call is active.
    let cb_authority = redirect_uri
        .strip_prefix("http://")
        .expect("http loopback redirect_uri")
        .split('/')
        .next()
        .expect("loopback host:port");
    let mut cb_stream = TcpStream::connect(cb_authority).expect("connect to oauth callback port");
    let cb_req = format!(
        "GET /callback?code=test-code-placeholder&state={state} HTTP/1.1\r\nHost: {cb_authority}\r\nConnection: close\r\n\r\n"
    );
    cb_stream
        .write_all(cb_req.as_bytes())
        .expect("send oauth callback");
    let _ = cb_stream.shutdown(std::net::Shutdown::Write);

    // Wait deterministically until the background Tokio worker thread is paused inside `wrap_kek`.
    pause_gate.wait_until_entered();

    let destroy_started = Arc::new((Mutex::new(false), Condvar::new()));
    let destroy_started_clone = Arc::clone(&destroy_started);
    let destroy_finished = Arc::new(AtomicBool::new(false));
    let destroy_finished_clone = Arc::clone(&destroy_finished);
    let destroy_exit_seq = Arc::new(AtomicUsize::new(0));
    let destroy_exit_seq_clone = Arc::clone(&destroy_exit_seq);
    let seq_for_destroy = Arc::clone(&seq);
    let handle_addr = handle as usize;

    let destroyer = thread::spawn(move || {
        {
            let (lock, cv) = &*destroy_started_clone;
            let mut guard = lock.lock().expect("destroy_started lock");
            *guard = true;
            cv.notify_all();
        }
        // SAFETY: No `keyring_call_*` is in flight; `handle` is destroyed once.
        unsafe { keyring_destroy(handle_addr as *mut KeyringHandle) };
        let order = seq_for_destroy.fetch_add(1, Ordering::SeqCst) + 1;
        destroy_exit_seq_clone.store(order, Ordering::SeqCst);
        destroy_finished_clone.store(true, Ordering::SeqCst);
    });

    // Wait until the destroyer thread has entered `keyring_destroy`.
    {
        let (lock, cv) = &*destroy_started;
        let mut guard = lock.lock().expect("destroy_started lock");
        while !*guard {
            guard = cv.wait(guard).expect("destroy_started wait");
        }
    }
    assert!(
        !destroy_finished.load(Ordering::SeqCst),
        "keyring_destroy must not return while an in-flight wrap_kek callback is still executing"
    );

    // Release the in-flight `wrap_kek` callback and verify strict drain ordering.
    pause_gate.release();
    destroyer.join().expect("destroyer thread join");

    let wrap_order = pause_gate.exit_seq.load(Ordering::SeqCst);
    let destroy_order = destroy_exit_seq.load(Ordering::SeqCst);
    assert!(
        wrap_order > 0 && destroy_order > 0 && wrap_order < destroy_order,
        "keyring_destroy must strictly finish AFTER the in-flight wrap_kek exits (wrap={wrap_order}, destroy={destroy_order})"
    );
    assert_eq!(host.wrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(host.unwrap_calls.load(Ordering::SeqCst), 0);

    // Confirm vault owner lock was released cleanly after `keyring_destroy` returned.
    let fresh_host = MockStrongBoxHost::new(0x6B);
    let handle_after = create_handle_with_host(vault_dir.path(), &fresh_host, false);
    // SAFETY: `handle_after` is valid and destroyed once.
    unsafe { keyring_destroy(handle_after) };

    stop_flag.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    let _ = server_thread.join();
}
