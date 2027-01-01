//! Deterministic integration tests for `keyring-platform` (`ADR 0001` Track 1B).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use keyring_core::error::{ErrorCode, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{RootKeyProvider, WrappedKekRecord, WrappedKeySlot};
use keyring_platform::{
    default_platform_provider, CallbackKeyWrapProvider, EphemeralMemoryProvider,
    ANDROID_KEYSTORE_BACKEND_ID, WRAPPED_KEK_SCHEMA_VERSION,
};

#[derive(Default)]
struct MemorySlot {
    record: Mutex<Option<WrappedKekRecord>>,
}

impl MemorySlot {
    fn snapshot(&self) -> Option<WrappedKekRecord> {
        self.record.lock().expect("slot lock").clone()
    }

    fn set(&self, record: Option<WrappedKekRecord>) {
        *self.record.lock().expect("slot lock") = record;
    }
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

fn xor_mask(input: &[u8], mask: u8) -> Vec<u8> {
    input.iter().map(|b| b ^ mask).collect()
}

#[test]
fn callback_provider_roundtrip_and_rotation_after_delete() {
    let wrap_calls = Arc::new(AtomicUsize::new(0));
    let unwrap_calls = Arc::new(AtomicUsize::new(0));

    let wrap_counter = Arc::clone(&wrap_calls);
    let unwrap_counter = Arc::clone(&unwrap_calls);

    let provider = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidStrongbox,
        move |plaintext| {
            wrap_counter.fetch_add(1, Ordering::SeqCst);
            Ok(xor_mask(plaintext, 0xA5))
        },
        move |ciphertext| {
            unwrap_counter.fetch_add(1, Ordering::SeqCst);
            Ok(xor_mask(ciphertext, 0xA5))
        },
    );

    assert_eq!(provider.backend_id(), ANDROID_KEYSTORE_BACKEND_ID);
    assert_eq!(provider.security_level(), SecurityLevel::AndroidStrongbox);

    let slot = MemorySlot::default();
    assert!(provider
        .load_existing_kek(&slot)
        .expect("empty slot")
        .is_none());
    let first = provider.load_or_create_kek(&slot).expect("create kek");
    assert!(first.key_id.starts_with("kek-"));
    assert_eq!(wrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(unwrap_calls.load(Ordering::SeqCst), 0);

    let saved = slot.snapshot().expect("wrapped record saved");
    assert_eq!(saved.v, WRAPPED_KEK_SCHEMA_VERSION);
    assert_eq!(saved.backend_id, ANDROID_KEYSTORE_BACKEND_ID);
    assert_eq!(saved.key_id, first.key_id);
    let wrapped_bytes = STANDARD.decode(&saved.wrapped_b64).expect("valid base64");
    assert_ne!(wrapped_bytes.as_slice(), first.key.as_slice());

    let second = provider.load_or_create_kek(&slot).expect("reload kek");
    assert_eq!(second.key_id, first.key_id);
    assert_eq!(*second.key, *first.key);
    assert_eq!(wrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(unwrap_calls.load(Ordering::SeqCst), 1);

    provider.delete_kek(&slot).expect("delete kek");
    assert!(slot.snapshot().is_none());

    let third = provider.load_or_create_kek(&slot).expect("recreate kek");
    assert_ne!(*third.key, *first.key);
    assert_eq!(wrap_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn callback_provider_rejects_wrong_unwrapped_length() {
    let slot = MemorySlot::default();
    let creator = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidTee,
        |plaintext| Ok(xor_mask(plaintext, 0x5A)),
        |ciphertext| Ok(xor_mask(ciphertext, 0x5A)),
    );
    let _ = creator.load_or_create_kek(&slot).expect("initial create");

    let short_provider = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidTee,
        |plaintext| Ok(plaintext.to_vec()),
        |_ciphertext| Ok(vec![0x11; 16]),
    );
    let err = short_provider
        .load_or_create_kek(&slot)
        .expect_err("short key must fail");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);

    let long_provider = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidTee,
        |plaintext| Ok(plaintext.to_vec()),
        |_ciphertext| Ok(vec![0x22; 64]),
    );
    let err = long_provider
        .load_or_create_kek(&slot)
        .expect_err("oversized key must fail");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);
}

#[test]
fn callback_provider_fail_closed_on_wrap_and_unwrap_errors() {
    let slot = MemorySlot::default();

    let failing_wrap = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidStrongbox,
        |_plaintext| Err("StrongBox unavailable".into()),
        |_ciphertext| unreachable!("unwrap should not run when slot is empty"),
    );
    let err = failing_wrap
        .load_or_create_kek(&slot)
        .expect_err("wrap failure must fail closed");
    assert_eq!(err.code(), ErrorCode::VaultUnavailable);
    assert!(slot.snapshot().is_none());

    let empty_wrap = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidStrongbox,
        |_plaintext| Ok(Vec::new()),
        |_ciphertext| Ok(Vec::new()),
    );
    let err = empty_wrap
        .load_or_create_kek(&slot)
        .expect_err("empty wrapped blob must fail closed");
    assert_eq!(err.code(), ErrorCode::VaultUnavailable);
    assert!(slot.snapshot().is_none());

    let healthy = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidStrongbox,
        |plaintext| Ok(xor_mask(plaintext, 0x33)),
        |ciphertext| Ok(xor_mask(ciphertext, 0x33)),
    );
    let _ = healthy.load_or_create_kek(&slot).expect("seed slot");
    let before = slot.snapshot().expect("seeded slot");

    let failing_unwrap = CallbackKeyWrapProvider::new(
        SecurityLevel::AndroidStrongbox,
        |_plaintext| unreachable!("wrap should not overwrite existing slot"),
        |_ciphertext| Err("user authentication required".into()),
    );
    let err = failing_unwrap
        .load_or_create_kek(&slot)
        .expect_err("unwrap failure must fail closed");
    assert_eq!(err.code(), ErrorCode::VaultUnavailable);
    assert_eq!(slot.snapshot(), Some(before));
}

#[test]
fn callback_provider_rejects_backend_mismatch_and_invalid_schema() {
    let slot = MemorySlot::default();
    let provider = CallbackKeyWrapProvider::with_backend_id(
        "custom-host-kms",
        SecurityLevel::AndroidTee,
        |plaintext| Ok(xor_mask(plaintext, 0x77)),
        |ciphertext| Ok(xor_mask(ciphertext, 0x77)),
    );
    let _ = provider.load_or_create_kek(&slot).expect("seed slot");

    let mut wrong_backend = slot.snapshot().expect("record");
    wrong_backend.backend_id = "other-backend".into();
    slot.set(Some(wrong_backend));
    let err = provider
        .load_or_create_kek(&slot)
        .expect_err("backend mismatch must fail");
    assert_eq!(err.code(), ErrorCode::VaultUnavailable);

    let mut wrong_version = slot.snapshot().expect("record");
    wrong_version.backend_id = "custom-host-kms".into();
    wrong_version.v = 99;
    slot.set(Some(wrong_version));
    let err = provider
        .load_or_create_kek(&slot)
        .expect_err("unsupported schema version must fail");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);

    let mut invalid_b64 = slot.snapshot().expect("record");
    invalid_b64.v = WRAPPED_KEK_SCHEMA_VERSION;
    invalid_b64.wrapped_b64 = "%%%not-valid-base64%%%".into();
    slot.set(Some(invalid_b64));
    let err = provider
        .load_or_create_kek(&slot)
        .expect_err("malformed base64 must fail");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);
}

#[test]
fn ephemeral_memory_provider_concurrent_access_is_consistent() {
    let provider = Arc::new(EphemeralMemoryProvider::new());
    let slot = Arc::new(MemorySlot::default());
    let thread_count = 8;
    let barrier = Arc::new(Barrier::new(thread_count));

    let handles: Vec<_> = (0..thread_count)
        .map(|_| {
            let provider = Arc::clone(&provider);
            let slot = Arc::clone(&slot);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                let loaded = provider
                    .load_or_create_kek(slot.as_ref())
                    .expect("concurrent load");
                (loaded.key_id, *loaded.key)
            })
        })
        .collect();

    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread join"))
        .collect();

    let (first_id, first_key) = &results[0];
    assert!(first_id.starts_with("kek-"));
    for (key_id, key) in &results {
        assert_eq!(key_id, first_id);
        assert_eq!(key, first_key);
    }

    provider
        .delete_kek(slot.as_ref())
        .expect("delete ephemeral kek");

    let barrier_after = Arc::new(Barrier::new(thread_count));
    let handles_after: Vec<_> = (0..thread_count)
        .map(|_| {
            let provider = Arc::clone(&provider);
            let slot = Arc::clone(&slot);
            let barrier = Arc::clone(&barrier_after);
            thread::spawn(move || {
                barrier.wait();
                *provider
                    .load_or_create_kek(slot.as_ref())
                    .expect("concurrent reload after delete")
                    .key
            })
        })
        .collect();

    let rotated: Vec<_> = handles_after
        .into_iter()
        .map(|handle| handle.join().expect("thread join"))
        .collect();

    assert_ne!(rotated[0], *first_key);
    for key in &rotated {
        assert_eq!(key, &rotated[0]);
    }
}

#[cfg(windows)]
#[test]
fn windows_dpapi_roundtrip_tamper_and_rotation() {
    use keyring_core::error::KeyringError;
    use keyring_platform::{WindowsDpapiProvider, WIN_DPAPI_BACKEND_ID};

    let provider = WindowsDpapiProvider::new();
    assert_eq!(provider.backend_id(), WIN_DPAPI_BACKEND_ID);
    assert_eq!(provider.security_level(), SecurityLevel::WindowsDpapi);

    let slot = MemorySlot::default();
    assert!(provider
        .load_existing_kek(&slot)
        .expect("empty slot")
        .is_none());
    let first = provider.load_or_create_kek(&slot).expect("dpapi create");
    assert!(first.key_id.starts_with("kek-"));

    let record = slot.snapshot().expect("dpapi record saved");
    assert_eq!(record.v, WRAPPED_KEK_SCHEMA_VERSION);
    assert_eq!(record.backend_id, WIN_DPAPI_BACKEND_ID);
    let wrapped_bytes = STANDARD.decode(&record.wrapped_b64).expect("valid base64");
    assert!(wrapped_bytes.len() > 32);
    assert!(
        !wrapped_bytes
            .windows(first.key.len())
            .any(|window| window == first.key.as_slice()),
        "DPAPI ciphertext must never contain plaintext KEK"
    );

    let second = provider.load_or_create_kek(&slot).expect("dpapi reload");
    assert_eq!(second.key_id, first.key_id);
    assert_eq!(*second.key, *first.key);

    // Different application entropy must fail to unprotect the DPAPI blob.
    let other_entropy = WindowsDpapiProvider::with_namespace("dev.polyglot.keyring.other-vault");
    let entropy_err = other_entropy
        .load_or_create_kek(&slot)
        .expect_err("wrong entropy must fail");
    assert!(matches!(
        entropy_err,
        KeyringError::VaultCrypto(_) | KeyringError::VaultUnavailable(_)
    ));

    // Bit-flip tampering of DPAPI ciphertext must fail closed.
    let mut tampered_bytes = wrapped_bytes;
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0x01;
    let mut tampered_record = record;
    tampered_record.wrapped_b64 = STANDARD.encode(&tampered_bytes);
    slot.set(Some(tampered_record));

    let tamper_err = provider
        .load_or_create_kek(&slot)
        .expect_err("tampered DPAPI ciphertext must fail");
    assert!(matches!(
        tamper_err,
        KeyringError::VaultCrypto(_) | KeyringError::VaultUnavailable(_)
    ));

    // Delete and rotate to a fresh 32-byte KEK.
    provider.delete_kek(&slot).expect("dpapi delete");
    assert!(slot.snapshot().is_none());

    let rotated = provider.load_or_create_kek(&slot).expect("dpapi rotate");
    assert_ne!(*rotated.key, *first.key);
}

#[cfg(windows)]
#[test]
fn default_platform_provider_on_windows_uses_dpapi() {
    use keyring_platform::WIN_DPAPI_BACKEND_ID;

    let provider =
        default_platform_provider("dev.polyglot.keyring").expect("default windows provider");
    assert_eq!(provider.backend_id(), WIN_DPAPI_BACKEND_ID);
    assert_eq!(provider.security_level(), SecurityLevel::WindowsDpapi);

    let slot = MemorySlot::default();
    let first = provider.load_or_create_kek(&slot).expect("create");
    let second = provider.load_or_create_kek(&slot).expect("reload");
    assert_eq!(*first.key, *second.key);
    provider.delete_kek(&slot).expect("delete");
}

#[cfg(target_os = "macos")]
#[test]
fn default_platform_provider_on_macos_uses_keychain() {
    use keyring_platform::MACOS_KEYCHAIN_BACKEND_ID;

    let provider =
        default_platform_provider("dev.polyglot.keyring").expect("default macos provider");
    assert_eq!(provider.backend_id(), MACOS_KEYCHAIN_BACKEND_ID);
    assert_eq!(provider.security_level(), SecurityLevel::MacosKeychain);
}

#[cfg(target_os = "linux")]
#[test]
fn default_platform_provider_on_linux_fails_closed_without_dbus() {
    use keyring_platform::LINUX_SECRET_SERVICE_BACKEND_ID;

    let provider =
        default_platform_provider("dev.polyglot.keyring").expect("default linux provider");
    assert_eq!(provider.backend_id(), LINUX_SECRET_SERVICE_BACKEND_ID);
    assert_eq!(provider.security_level(), SecurityLevel::LinuxSecretService);

    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let slot = MemorySlot::default();
        let err = provider
            .load_or_create_kek(&slot)
            .expect_err("headless Linux without D-Bus must fail closed");
        assert_eq!(err.code(), ErrorCode::VaultUnavailable);

        // Also exercise invocation from inside an active Tokio runtime to verify no block_on panic.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");
        let in_rt_err = rt.block_on(async {
            provider
                .load_or_create_kek(&slot)
                .expect_err("headless Linux inside tokio runtime must fail closed")
        });
        assert_eq!(in_rt_err.code(), ErrorCode::VaultUnavailable);
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
#[test]
fn default_platform_provider_on_mobile_fails_closed() {
    let err = default_platform_provider("dev.polyglot.keyring")
        .expect_err("unsupported OS must fail closed and require CallbackKeyWrapProvider");
    assert_eq!(err.code(), ErrorCode::VaultUnavailable);
}
