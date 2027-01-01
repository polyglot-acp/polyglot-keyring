//! macOS Keychain [`RootKeyProvider`] backend (`ADR 0001` Section 2).
//!
//! Stores a single 32-byte local KEK as a generic password entry inside the user's macOS Keychain
//! via `security-framework = "2.11"` so OAuth token refreshes never trigger repeated Keychain
//! prompts. Fails closed with [`KeyringError::VaultUnavailable`] whenever Keychain access is locked
//! or denied.

use std::fmt;
use std::sync::Mutex;

use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{LoadedMasterKey, RootKeyProvider, WrappedKeySlot};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

use crate::{
    decode_master_key_bytes, generate_master_key, normalize_namespace, DEFAULT_ACCOUNT_NAME,
    DEFAULT_KEY_ID, DEFAULT_SERVICE_NAMESPACE,
};

/// Stable backend identifier for the macOS Keychain root trust provider.
pub const MACOS_KEYCHAIN_BACKEND_ID: &str = "macos-keychain";

/// Apple Security.framework `errSecItemNotFound` (`OSStatus = -25300`).
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// macOS Keychain [`RootKeyProvider`] storing one 32-byte KEK under `(service, account)`.
pub struct MacOsKeychainProvider {
    service: String,
    account: String,
    key_id: String,
    op_lock: Mutex<()>,
}

impl fmt::Debug for MacOsKeychainProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainProvider")
            .field("backend_id", &MACOS_KEYCHAIN_BACKEND_ID)
            .field("service", &self.service)
            .field("account", &self.account)
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl Default for MacOsKeychainProvider {
    fn default() -> Self {
        Self::new(DEFAULT_SERVICE_NAMESPACE, DEFAULT_ACCOUNT_NAME)
    }
}

impl MacOsKeychainProvider {
    /// Creates a macOS Keychain provider bound to an explicit `(service, account)` pair.
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            key_id: DEFAULT_KEY_ID.to_string(),
            op_lock: Mutex::new(()),
        }
    }

    /// Creates a macOS Keychain provider scoped to `namespace` and [`DEFAULT_ACCOUNT_NAME`].
    #[must_use]
    pub fn with_namespace(namespace: &str) -> Self {
        Self::new(normalize_namespace(namespace), DEFAULT_ACCOUNT_NAME)
    }

    /// Overrides the KEK generation identifier reported in [`LoadedMasterKey::key_id`].
    #[must_use]
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = key_id.into();
        self
    }
}

impl RootKeyProvider for MacOsKeychainProvider {
    fn backend_id(&self) -> &'static str {
        MACOS_KEYCHAIN_BACKEND_ID
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::MacosKeychain
    }

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("macOS Keychain provider lock poisoned".into())
        })?;

        match get_generic_password(&self.service, &self.account) {
            Ok(raw) => {
                let key = decode_master_key_bytes(raw, MACOS_KEYCHAIN_BACKEND_ID)?;
                Ok(LoadedMasterKey {
                    key_id: self.key_id.clone(),
                    key,
                })
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => {
                let key = generate_master_key();
                set_generic_password(&self.service, &self.account, key.as_slice()).map_err(
                    |store_err| {
                        KeyringError::VaultUnavailable(format!(
                            "macOS Keychain failed to store master KEK (OSStatus {})",
                            store_err.code()
                        ))
                    },
                )?;
                Ok(LoadedMasterKey {
                    key_id: self.key_id.clone(),
                    key,
                })
            }
            Err(err) => Err(KeyringError::VaultUnavailable(format!(
                "macOS Keychain unavailable (OSStatus {})",
                err.code()
            ))),
        }
    }

    fn delete_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("macOS Keychain provider lock poisoned".into())
        })?;

        match delete_generic_password(&self.service, &self.account) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(err) => Err(KeyringError::VaultUnavailable(format!(
                "macOS Keychain failed to delete master KEK (OSStatus {})",
                err.code()
            ))),
        }
    }
}
