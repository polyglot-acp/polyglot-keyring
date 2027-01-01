//! Linux D-Bus Secret Service [`RootKeyProvider`] backend (`ADR 0001` Section 2).
//!
//! Stores a single 32-byte local KEK inside the user's default D-Bus Secret Service collection
//! (e.g. GNOME Keyring / KWallet) over a Diffie-Hellman encrypted session (`EncryptionType::Dh`).
//! Derives `key_id` deterministically from the KEK fingerprint and strictly fails closed with
//! [`KeyringError::VaultUnavailable`] when D-Bus or the default collection is unavailable/locked.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::Mutex;

use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{LoadedMasterKey, RootKeyProvider, WrappedKeySlot};
use secret_service::{EncryptionType, SecretService};

use crate::{
    decode_master_key_bytes, generate_master_key, normalize_namespace, DEFAULT_ACCOUNT_NAME,
    DEFAULT_SERVICE_NAMESPACE,
};

/// Stable backend identifier for the Linux D-Bus Secret Service root trust provider.
pub const LINUX_SECRET_SERVICE_BACKEND_ID: &str = "linux-secret-service";

const ATTR_APPLICATION: &str = "application";
const ATTR_SERVICE: &str = "service";
const ATTR_ACCOUNT: &str = "account";
const APP_VALUE: &str = "polyglot-keyring";
const SECRET_CONTENT_TYPE: &str = "application/octet-stream";

/// Linux D-Bus Secret Service [`RootKeyProvider`] storing one 32-byte KEK in the default collection.
pub struct LinuxSecretServiceProvider {
    service: String,
    account: String,
    op_lock: Mutex<()>,
}

impl fmt::Debug for LinuxSecretServiceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxSecretServiceProvider")
            .field("backend_id", &LINUX_SECRET_SERVICE_BACKEND_ID)
            .field("service", &self.service)
            .field("account", &self.account)
            .finish()
    }
}

impl Default for LinuxSecretServiceProvider {
    fn default() -> Self {
        Self::new(DEFAULT_SERVICE_NAMESPACE, DEFAULT_ACCOUNT_NAME)
    }
}

impl LinuxSecretServiceProvider {
    /// Creates a Linux Secret Service provider bound to an explicit `(service, account)` pair.
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
            op_lock: Mutex::new(()),
        }
    }

    /// Creates a Linux Secret Service provider scoped to `namespace` and [`DEFAULT_ACCOUNT_NAME`].
    #[must_use]
    pub fn with_namespace(namespace: &str) -> Self {
        Self::new(normalize_namespace(namespace), DEFAULT_ACCOUNT_NAME)
    }

    fn load_inner(&self, create_if_missing: bool) -> KeyringResult<Option<LoadedMasterKey>> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("Linux Secret Service provider lock poisoned".into())
        })?;

        let service = self.service.clone();
        let account = self.account.clone();

        run_secret_service(move || async move {
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "Linux Secret Service D-Bus connection failed: {err}"
                    ))
                })?;

            let collection = ss.get_default_collection().await.map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "Linux Secret Service default collection unavailable: {err}"
                ))
            })?;

            if collection.is_locked().await.map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "failed to query Linux Secret Service collection lock state: {err}"
                ))
            })? {
                collection.unlock().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to unlock Linux Secret Service default collection: {err}"
                    ))
                })?;
                if collection.is_locked().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to verify Linux Secret Service collection unlock state: {err}"
                    ))
                })? {
                    return Err(KeyringError::VaultUnavailable(
                        "Linux Secret Service default collection remains locked".into(),
                    ));
                }
            }

            let attrs = HashMap::from([
                (ATTR_APPLICATION, APP_VALUE),
                (ATTR_SERVICE, service.as_str()),
                (ATTR_ACCOUNT, account.as_str()),
            ]);

            let items = collection
                .search_items(attrs.clone())
                .await
                .map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "Linux Secret Service item search failed: {err}"
                    ))
                })?;

            if let Some(item) = items.first() {
                if item.is_locked().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to query Linux Secret Service item lock state: {err}"
                    ))
                })? {
                    item.unlock().await.map_err(|err| {
                        KeyringError::VaultUnavailable(format!(
                            "failed to unlock Linux Secret Service master KEK item: {err}"
                        ))
                    })?;
                }

                let raw = item.get_secret().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to read master KEK from Linux Secret Service: {err}"
                    ))
                })?;
                let key = decode_master_key_bytes(raw, LINUX_SECRET_SERVICE_BACKEND_ID)?;
                return Ok(Some(LoadedMasterKey::from_key(key)));
            }

            if !create_if_missing {
                return Ok(None);
            }

            let key = generate_master_key();
            let label = format!("polyglot-keyring master KEK ({service}/{account})");
            let _created = collection
                .create_item(&label, attrs, key.as_slice(), true, SECRET_CONTENT_TYPE)
                .await
                .map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to store master KEK in Linux Secret Service: {err}"
                    ))
                })?;

            Ok(Some(LoadedMasterKey::from_key(key)))
        })
    }
}

impl RootKeyProvider for LinuxSecretServiceProvider {
    fn backend_id(&self) -> &'static str {
        LINUX_SECRET_SERVICE_BACKEND_ID
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::LinuxSecretService
    }

    fn load_existing_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        self.load_inner(false)
    }

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        self.load_inner(true)?.ok_or_else(|| {
            KeyringError::VaultUnavailable(
                "Linux Secret Service failed to create master KEK".into(),
            )
        })
    }

    fn delete_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("Linux Secret Service provider lock poisoned".into())
        })?;

        let service = self.service.clone();
        let account = self.account.clone();

        run_secret_service(move || async move {
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "Linux Secret Service D-Bus connection failed: {err}"
                    ))
                })?;

            let collection = ss.get_default_collection().await.map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "Linux Secret Service default collection unavailable: {err}"
                ))
            })?;

            if collection.is_locked().await.map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "failed to query Linux Secret Service collection lock state: {err}"
                ))
            })? {
                collection.unlock().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to unlock Linux Secret Service default collection: {err}"
                    ))
                })?;
                if collection.is_locked().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to verify Linux Secret Service collection unlock state: {err}"
                    ))
                })? {
                    return Err(KeyringError::VaultUnavailable(
                        "Linux Secret Service default collection remains locked".into(),
                    ));
                }
            }

            let attrs = HashMap::from([
                (ATTR_APPLICATION, APP_VALUE),
                (ATTR_SERVICE, service.as_str()),
                (ATTR_ACCOUNT, account.as_str()),
            ]);

            let items = collection.search_items(attrs).await.map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "Linux Secret Service item search failed: {err}"
                ))
            })?;

            for item in items {
                if item.is_locked().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to query Linux Secret Service item lock state: {err}"
                    ))
                })? {
                    item.unlock().await.map_err(|err| {
                        KeyringError::VaultUnavailable(format!(
                            "failed to unlock Linux Secret Service item for deletion: {err}"
                        ))
                    })?;
                }
                item.delete().await.map_err(|err| {
                    KeyringError::VaultUnavailable(format!(
                        "failed to delete master KEK from Linux Secret Service: {err}"
                    ))
                })?;
            }

            Ok(())
        })
    }
}

/// Safely drives an async `secret-service` operation from the synchronous [`RootKeyProvider`]
/// contract whether or not the caller is already inside a Tokio runtime.
fn run_secret_service<F, Fut, T>(op: F) -> KeyringResult<T>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = KeyringResult<T>>,
    T: Send + 'static,
{
    let run = move || -> KeyringResult<T> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                KeyringError::VaultUnavailable(format!(
                    "failed to build Tokio runtime for Linux Secret Service: {err}"
                ))
            })?;
        runtime.block_on(op())
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(run).join().map_err(|_| {
            KeyringError::VaultUnavailable("Linux Secret Service worker thread panicked".into())
        })?
    } else {
        run()
    }
}
