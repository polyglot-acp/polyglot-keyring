//! Host-callback [`RootKeyProvider`] for Android Keystore (StrongBox / TEE) and custom native hosts.
//!
//! Origin: `ADR 0001` Section 2 (Track 1B).
//! Purpose / invariant: Delegates KEK wrap/unwrap to host-provided closures (e.g., Kotlin
//! `AndroidKeyStore` via `keyring-ffi`) while storing only the wrapped ciphertext inside
//! [`WrappedKeySlot`]. Derives `key_id` deterministically from the KEK fingerprint, verifies
//! stored `key_id` matches the unwrapped fingerprint, and fails closed on missing/failed unwrap.

use std::fmt;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{
    derive_kek_key_id, LoadedMasterKey, RootKeyProvider, WrappedKekRecord, WrappedKeySlot,
};

use crate::{decode_master_key_bytes, generate_master_key, WRAPPED_KEK_SCHEMA_VERSION};

/// Default backend identifier for Android Keystore FFI callback wrapping.
pub const ANDROID_KEYSTORE_BACKEND_ID: &str = "android-keystore";

/// Host-supplied closure that wraps plaintext 32-byte KEK material into an opaque ciphertext blob.
pub type KeyWrapFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// Host-supplied closure that unwraps a previously wrapped KEK ciphertext blob into plaintext bytes.
pub type KeyUnwrapFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// Cross-platform [`RootKeyProvider`] backed by host-injected wrap/unwrap callbacks.
pub struct CallbackKeyWrapProvider {
    backend_id: &'static str,
    security_level: SecurityLevel,
    wrap_fn: KeyWrapFn,
    unwrap_fn: KeyUnwrapFn,
    op_lock: Mutex<()>,
}

impl fmt::Debug for CallbackKeyWrapProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackKeyWrapProvider")
            .field("backend_id", &self.backend_id)
            .field("security_level", &self.security_level)
            .finish_non_exhaustive()
    }
}

impl CallbackKeyWrapProvider {
    /// Creates a callback key-wrap provider using the default [`ANDROID_KEYSTORE_BACKEND_ID`].
    pub fn new<W, U>(security_level: SecurityLevel, wrap_fn: W, unwrap_fn: U) -> Self
    where
        W: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
        U: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    {
        Self::with_backend_id(
            ANDROID_KEYSTORE_BACKEND_ID,
            security_level,
            wrap_fn,
            unwrap_fn,
        )
    }

    /// Creates a callback key-wrap provider with an explicit static backend identifier.
    pub fn with_backend_id<W, U>(
        backend_id: &'static str,
        security_level: SecurityLevel,
        wrap_fn: W,
        unwrap_fn: U,
    ) -> Self
    where
        W: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
        U: Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    {
        Self {
            backend_id,
            security_level,
            wrap_fn: Arc::new(wrap_fn),
            unwrap_fn: Arc::new(unwrap_fn),
            op_lock: Mutex::new(()),
        }
    }

    fn unwrap_existing_record(&self, record: WrappedKekRecord) -> KeyringResult<LoadedMasterKey> {
        if record.v != WRAPPED_KEK_SCHEMA_VERSION {
            return Err(KeyringError::VaultCrypto(format!(
                "unsupported wrapped KEK schema version {} for backend '{}'",
                record.v, self.backend_id
            )));
        }
        if record.backend_id != self.backend_id {
            return Err(KeyringError::VaultUnavailable(format!(
                "wrapped KEK backend mismatch: expected '{}', found '{}'",
                self.backend_id, record.backend_id
            )));
        }

        let wrapped_bytes = STANDARD.decode(&record.wrapped_b64).map_err(|err| {
            KeyringError::VaultCrypto(format!(
                "failed to base64-decode wrapped KEK for '{}': {err}",
                self.backend_id
            ))
        })?;
        if wrapped_bytes.is_empty() {
            return Err(KeyringError::VaultCrypto(format!(
                "wrapped KEK ciphertext is empty for '{}'",
                self.backend_id
            )));
        }

        let unwrapped = (self.unwrap_fn)(&wrapped_bytes).map_err(|reason| {
            KeyringError::VaultUnavailable(format!(
                "host unwrap callback failed for '{}': {reason}",
                self.backend_id
            ))
        })?;
        let key = decode_master_key_bytes(unwrapped, self.backend_id)?;
        let expected_id = derive_kek_key_id(&key);
        if record.key_id != expected_id {
            return Err(KeyringError::VaultCrypto(format!(
                "wrapped KEK fingerprint mismatch for '{}': slot key_id '{}' != derived '{}'",
                self.backend_id, record.key_id, expected_id
            )));
        }

        Ok(LoadedMasterKey {
            key_id: expected_id,
            key,
        })
    }
}

impl RootKeyProvider for CallbackKeyWrapProvider {
    fn backend_id(&self) -> &'static str {
        self.backend_id
    }

    fn security_level(&self) -> SecurityLevel {
        self.security_level
    }

    fn load_existing_kek(
        &self,
        slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("callback key-wrap provider lock poisoned".into())
        })?;

        match slot.load_wrapped_kek()? {
            Some(record) => self.unwrap_existing_record(record).map(Some),
            None => Ok(None),
        }
    }

    fn load_or_create_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("callback key-wrap provider lock poisoned".into())
        })?;

        if let Some(record) = slot.load_wrapped_kek()? {
            return self.unwrap_existing_record(record);
        }

        let key = generate_master_key();
        let key_id = derive_kek_key_id(&key);
        let wrapped = (self.wrap_fn)(key.as_slice()).map_err(|reason| {
            KeyringError::VaultUnavailable(format!(
                "host wrap callback failed for '{}': {reason}",
                self.backend_id
            ))
        })?;
        if wrapped.is_empty() {
            return Err(KeyringError::VaultUnavailable(format!(
                "host wrap callback returned empty ciphertext for '{}'",
                self.backend_id
            )));
        }

        let record = WrappedKekRecord {
            v: WRAPPED_KEK_SCHEMA_VERSION,
            backend_id: self.backend_id.to_string(),
            key_id: key_id.clone(),
            wrapped_b64: STANDARD.encode(&wrapped),
            created_at: Utc::now(),
        };
        slot.save_wrapped_kek(&record)?;

        Ok(LoadedMasterKey { key_id, key })
    }

    fn delete_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("callback key-wrap provider lock poisoned".into())
        })?;
        slot.delete_wrapped_kek()
    }
}
