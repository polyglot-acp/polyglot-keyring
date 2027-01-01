//! OS and hardware [`RootKeyProvider`] implementations (`ADR 0001`).
//!
//! Provides fail-closed platform root trust backends for:
//! - Windows CurrentUser DPAPI (`WindowsDpapiProvider`)
//! - macOS Keychain (`MacOsKeychainProvider`) with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
//! - Linux D-Bus Secret Service (`LinuxSecretServiceProvider`)
//! - Cross-platform host callback wrapping (`CallbackKeyWrapProvider`, e.g. AndroidKeyStore)
//! - Deterministic in-memory test provider (`EphemeralMemoryProvider`)
//!
//! Every provider derives `LoadedMasterKey::key_id` deterministically from the 32-byte KEK
//! fingerprint (`derive_kek_key_id`) and implements `load_existing_kek` so read/unseal paths
//! never silently mint replacement keys.

pub mod callback;
#[cfg(target_os = "linux")]
pub mod linux_secret_service;
#[cfg(target_os = "macos")]
pub mod macos_keychain;
#[cfg(windows)]
pub mod windows_dpapi;

use std::fmt;
use std::sync::{Arc, Mutex};

use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{LoadedMasterKey, MasterKey, RootKeyProvider, WrappedKeySlot};
use rand::RngCore;
use zeroize::Zeroizing;

pub use callback::{CallbackKeyWrapProvider, KeyUnwrapFn, KeyWrapFn, ANDROID_KEYSTORE_BACKEND_ID};
#[cfg(target_os = "linux")]
pub use linux_secret_service::{LinuxSecretServiceProvider, LINUX_SECRET_SERVICE_BACKEND_ID};
#[cfg(target_os = "macos")]
pub use macos_keychain::{MacOsKeychainProvider, MACOS_KEYCHAIN_BACKEND_ID};
#[cfg(windows)]
pub use windows_dpapi::{WindowsDpapiProvider, WIN_DPAPI_BACKEND_ID};

/// Default service/namespace identifier for OS keychains and DPAPI entropy scoping.
pub const DEFAULT_SERVICE_NAMESPACE: &str = "dev.polyglot.keyring";

/// Default account identifier for OS keychains storing the single 32-byte master KEK.
pub const DEFAULT_ACCOUNT_NAME: &str = "master-kek-v1";

/// Persisted [`keyring_core::vault::WrappedKekRecord`] schema version.
pub const WRAPPED_KEK_SCHEMA_VERSION: u32 = 1;

/// Returns the default OS-native [`RootKeyProvider`] for the current target platform.
pub fn default_platform_provider(namespace: &str) -> KeyringResult<Arc<dyn RootKeyProvider>> {
    #[cfg(windows)]
    {
        Ok(Arc::new(WindowsDpapiProvider::with_namespace(namespace)))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Arc::new(MacOsKeychainProvider::with_namespace(namespace)))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(LinuxSecretServiceProvider::with_namespace(
            namespace,
        )))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = namespace;
        Err(KeyringError::VaultUnavailable(
            "no built-in OS RootKeyProvider for this platform; construct CallbackKeyWrapProvider \
             with host keystore callbacks (e.g., AndroidKeyStore)"
                .into(),
        ))
    }
}

/// Deterministic in-memory [`RootKeyProvider`] strictly for automated tests.
pub struct EphemeralMemoryProvider {
    key: Mutex<Option<MasterKey>>,
}

impl fmt::Debug for EphemeralMemoryProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralMemoryProvider")
            .field("backend_id", &"ephemeral-memory")
            .finish()
    }
}

impl Default for EphemeralMemoryProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl EphemeralMemoryProvider {
    /// Creates an empty ephemeral in-memory provider initialized lazily on first create.
    pub fn new() -> Self {
        Self {
            key: Mutex::new(None),
        }
    }
}

impl RootKeyProvider for EphemeralMemoryProvider {
    fn backend_id(&self) -> &'static str {
        "ephemeral-memory"
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::EphemeralTest
    }

    fn load_existing_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        let guard = self
            .key
            .lock()
            .map_err(|_| KeyringError::VaultUnavailable("ephemeral key lock poisoned".into()))?;
        Ok(guard.as_ref().cloned().map(LoadedMasterKey::from_key))
    }

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let mut guard = self
            .key
            .lock()
            .map_err(|_| KeyringError::VaultUnavailable("ephemeral key lock poisoned".into()))?;
        let key = match &*guard {
            Some(existing) => existing.clone(),
            None => {
                let kek = generate_master_key();
                *guard = Some(kek.clone());
                kek
            }
        };
        Ok(LoadedMasterKey::from_key(key))
    }

    fn delete_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let mut guard = self
            .key
            .lock()
            .map_err(|_| KeyringError::VaultUnavailable("ephemeral key lock poisoned".into()))?;
        *guard = None;
        Ok(())
    }
}

/// Generates a fresh 256-bit random master KEK from the OS CSPRNG inside zeroized memory.
pub(crate) fn generate_master_key() -> MasterKey {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    Zeroizing::new(raw)
}

/// Wraps raw secret bytes in [`Zeroizing`], validates exact 32-byte length, and copies into a
/// zeroized [`MasterKey`] without exposing key material in error messages.
pub(crate) fn decode_master_key_bytes(raw: Vec<u8>, backend_id: &str) -> KeyringResult<MasterKey> {
    let zeroized = Zeroizing::new(raw);
    if zeroized.len() != 32 {
        return Err(KeyringError::VaultCrypto(format!(
            "unwrapped KEK from '{backend_id}' has invalid length {} (expected 32 bytes)",
            zeroized.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(zeroized.as_slice());
    Ok(Zeroizing::new(key))
}

/// Normalizes a caller-supplied namespace into a non-empty service string.
#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
pub(crate) fn normalize_namespace(namespace: &str) -> String {
    let trimmed = namespace.trim();
    if trimmed.is_empty() {
        DEFAULT_SERVICE_NAMESPACE.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring_core::vault::WrappedKekRecord;

    struct NoopSlot;

    impl WrappedKeySlot for NoopSlot {
        fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>> {
            Ok(None)
        }
        fn save_wrapped_kek(&self, _record: &WrappedKekRecord) -> KeyringResult<()> {
            Ok(())
        }
        fn delete_wrapped_kek(&self) -> KeyringResult<()> {
            Ok(())
        }
    }

    #[test]
    fn ephemeral_provider_returns_none_before_create_and_distinct_fingerprints_after_delete() {
        let provider = EphemeralMemoryProvider::default();
        let slot = NoopSlot;
        assert!(provider.load_existing_kek(&slot).expect("empty").is_none());

        let first = provider.load_or_create_kek(&slot).expect("first kek");
        let second = provider
            .load_existing_kek(&slot)
            .expect("existing")
            .expect("some");
        assert_eq!(*first.key, *second.key);
        assert_eq!(first.key_id, second.key_id);
        assert!(first.key_id.starts_with("kek-"));

        provider.delete_kek(&slot).expect("delete kek");
        assert!(provider
            .load_existing_kek(&slot)
            .expect("deleted")
            .is_none());

        let third = provider.load_or_create_kek(&slot).expect("third kek");
        assert_ne!(*first.key, *third.key);
        assert_ne!(first.key_id, third.key_id);
    }
}
