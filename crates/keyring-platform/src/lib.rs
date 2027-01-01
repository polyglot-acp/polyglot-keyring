//! OS and hardware [`RootKeyProvider`] implementations (`ADR 0001`).
//!
//! Full platform backends (Windows DPAPI, macOS Keychain, Linux Secret Service, Android callback
//! provider) land in Wave 1 Track 1B.

use std::sync::Mutex;

use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{LoadedMasterKey, MasterKey, RootKeyProvider, WrappedKeySlot};
use rand::RngCore;
use zeroize::Zeroizing;

/// Deterministic in-memory [`RootKeyProvider`] strictly for automated tests and Wave 0 checks.
pub struct EphemeralMemoryProvider {
    key_id: String,
    key: Mutex<Option<MasterKey>>,
}

impl Default for EphemeralMemoryProvider {
    fn default() -> Self {
        Self::new("ephemeral-kek-1")
    }
}

impl EphemeralMemoryProvider {
    /// Creates an ephemeral in-memory provider initialized lazily on first load.
    pub fn new(key_id: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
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

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let mut guard = self
            .key
            .lock()
            .map_err(|_| KeyringError::VaultUnavailable("ephemeral key lock poisoned".into()))?;
        let key = match &*guard {
            Some(existing) => existing.clone(),
            None => {
                let mut raw = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut raw);
                let kek = Zeroizing::new(raw);
                *guard = Some(kek.clone());
                kek
            }
        };
        Ok(LoadedMasterKey {
            key_id: self.key_id.clone(),
            key,
        })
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
    fn ephemeral_provider_returns_stable_kek_until_deleted() {
        let provider = EphemeralMemoryProvider::default();
        let slot = NoopSlot;
        let first = provider.load_or_create_kek(&slot).expect("first kek");
        let second = provider.load_or_create_kek(&slot).expect("second kek");
        assert_eq!(*first.key, *second.key);
        provider.delete_kek(&slot).expect("delete kek");
        let third = provider.load_or_create_kek(&slot).expect("third kek");
        assert_ne!(*first.key, *third.key);
    }
}
