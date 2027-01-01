//! macOS Keychain [`RootKeyProvider`] backend (`ADR 0001` Section 2).
//!
//! Stores a single 32-byte local KEK as a generic password entry inside the user's macOS Keychain
//! with explicit `kSecAttrAccessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and
//! `kSecAttrSynchronizable = false` so the KEK never leaves the device or syncs to iCloud.
//! Derives `key_id` deterministically from the KEK fingerprint and fails closed whenever Keychain
//! access is locked or denied.

use std::fmt;
use std::ptr;
use std::sync::Mutex;

use core_foundation::base::TCFType;
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{LoadedMasterKey, RootKeyProvider, WrappedKeySlot};
use security_framework::passwords::{delete_generic_password, get_generic_password};
use security_framework_sys::access_control::kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
use security_framework_sys::base::{errSecDuplicateItem, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword,
    kSecValueData,
};
use security_framework_sys::keychain_item::{SecItemAdd, SecItemUpdate};

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecAttrAccessible: CFStringRef;
}

use crate::{
    decode_master_key_bytes, generate_master_key, normalize_namespace, DEFAULT_ACCOUNT_NAME,
    DEFAULT_SERVICE_NAMESPACE,
};

/// Stable backend identifier for the macOS Keychain root trust provider.
pub const MACOS_KEYCHAIN_BACKEND_ID: &str = "macos-keychain";

/// Apple Security.framework `errSecItemNotFound` (`OSStatus = -25300`).
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// macOS Keychain [`RootKeyProvider`] storing one 32-byte KEK under `(service, account)`.
pub struct MacOsKeychainProvider {
    service: String,
    account: String,
    op_lock: Mutex<()>,
}

impl fmt::Debug for MacOsKeychainProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacOsKeychainProvider")
            .field("backend_id", &MACOS_KEYCHAIN_BACKEND_ID)
            .field("service", &self.service)
            .field("account", &self.account)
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
            op_lock: Mutex::new(()),
        }
    }

    /// Creates a macOS Keychain provider scoped to `namespace` and [`DEFAULT_ACCOUNT_NAME`].
    #[must_use]
    pub fn with_namespace(namespace: &str) -> Self {
        Self::new(normalize_namespace(namespace), DEFAULT_ACCOUNT_NAME)
    }
}

/// Persists a generic password in macOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
/// and `kSecAttrSynchronizable = false`.
fn set_device_only_generic_password(
    service: &str,
    account: &str,
    secret: &[u8],
) -> Result<(), i32> {
    // SAFETY: Apple Security.framework `kSec*` static CFStringRef symbols are valid process-global
    // constants wrapped under the Core Foundation "Get Rule" (retained on wrap, released on drop).
    let base_query = unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::from(service).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccount),
                CFString::from(account).into_CFType(),
            ),
        ]
    };

    // SAFETY: Same Core Foundation "Get Rule" wrapping for accessibility and value attributes.
    let update_attrs = unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecAttrAccessible),
                CFString::wrap_under_get_rule(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
                    .into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrSynchronizable),
                CFBoolean::false_value().into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecValueData),
                CFData::from_buffer(secret).into_CFType(),
            ),
        ]
    };

    let mut add_pairs = base_query.clone();
    add_pairs.extend(update_attrs.clone());
    let add_dict = CFDictionary::from_CFType_pairs(&add_pairs);

    // SAFETY: `add_dict` is a valid immutable CFDictionary; result pointer is null.
    let status = unsafe { SecItemAdd(add_dict.as_concrete_TypeRef(), ptr::null_mut()) };
    if status == errSecSuccess {
        return Ok(());
    }
    if status == errSecDuplicateItem {
        let query_dict = CFDictionary::from_CFType_pairs(&base_query);
        let update_dict = CFDictionary::from_CFType_pairs(&update_attrs);
        // SAFETY: Both dictionaries are valid immutable CFDictionary instances.
        let update_status = unsafe {
            SecItemUpdate(
                query_dict.as_concrete_TypeRef(),
                update_dict.as_concrete_TypeRef(),
            )
        };
        if update_status == errSecSuccess {
            return Ok(());
        }
        return Err(update_status);
    }
    Err(status)
}

impl RootKeyProvider for MacOsKeychainProvider {
    fn backend_id(&self) -> &'static str {
        MACOS_KEYCHAIN_BACKEND_ID
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::MacosKeychain
    }

    fn load_existing_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("macOS Keychain provider lock poisoned".into())
        })?;

        match get_generic_password(&self.service, &self.account) {
            Ok(raw) => {
                let key = decode_master_key_bytes(raw, MACOS_KEYCHAIN_BACKEND_ID)?;
                Ok(Some(LoadedMasterKey::from_key(key)))
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(KeyringError::VaultUnavailable(format!(
                "macOS Keychain unavailable (OSStatus {})",
                err.code()
            ))),
        }
    }

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("macOS Keychain provider lock poisoned".into())
        })?;

        match get_generic_password(&self.service, &self.account) {
            Ok(raw) => {
                let key = decode_master_key_bytes(raw, MACOS_KEYCHAIN_BACKEND_ID)?;
                Ok(LoadedMasterKey::from_key(key))
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => {
                let key = generate_master_key();
                set_device_only_generic_password(&self.service, &self.account, key.as_slice())
                    .map_err(|status| {
                        KeyringError::VaultUnavailable(format!(
                            "macOS Keychain failed to store device-only master KEK (OSStatus {status})"
                        ))
                    })?;
                Ok(LoadedMasterKey::from_key(key))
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
