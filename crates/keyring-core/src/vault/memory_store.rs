//! Deterministic in-memory [`VaultStore`] and [`WrappedKeySlot`] with fault injection.
//!
//! Origin: `ADR 0001` Section 2 (deterministic offline testing without filesystem side effects).

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};

use crate::error::{KeyringError, KeyringResult};
use crate::vault::traits::{
    CatalogCacheSnapshot, VaultLockGuard, VaultSnapshot, VaultStore, WrappedKekRecord,
    WrappedKeySlot,
};

#[derive(Debug, Default)]
struct MemoryState {
    vault: VaultSnapshot,
    wrapped_kek: Option<WrappedKekRecord>,
    catalog: CatalogCacheSnapshot,
    fail_next_vault_write: Option<String>,
    fail_next_kek_write: Option<String>,
    fail_next_catalog_write: Option<String>,
}

struct MemoryTxLockGuard {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for MemoryTxLockGuard {
    fn drop(&mut self) {
        if let Ok(mut locked) = self.state.0.lock() {
            *locked = false;
            self.state.1.notify_one();
        }
    }
}

/// Thread-safe in-memory [`VaultStore`] supporting programmable write fault injection.
#[derive(Debug, Default)]
pub struct InMemoryVaultStore {
    tx_lock: Arc<(Mutex<bool>, Condvar)>,
    state: Mutex<MemoryState>,
}

impl InMemoryVaultStore {
    /// Creates an empty in-memory vault store.
    pub fn new() -> Self {
        Self {
            tx_lock: Arc::new((Mutex::new(false), Condvar::new())),
            state: Mutex::new(MemoryState {
                vault: VaultSnapshot::default(),
                wrapped_kek: None,
                catalog: CatalogCacheSnapshot {
                    schema_version: 1,
                    tools_by_connector: BTreeMap::new(),
                },
                fail_next_vault_write: None,
                fail_next_kek_write: None,
                fail_next_catalog_write: None,
            }),
        }
    }

    /// Causes the next [`VaultStore::save_vault`] call to fail with [`KeyringError::VaultStorage`]
    /// without mutating committed state.
    pub fn fail_next_vault_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_vault_write = Some("injected vault write failure".to_string());
        }
    }

    /// Causes the next [`WrappedKeySlot::save_wrapped_kek`] call to fail without mutating state.
    pub fn fail_next_kek_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_kek_write = Some("injected wrapped KEK write failure".to_string());
        }
    }

    /// Causes the next [`VaultStore::save_catalog_cache`] call to fail without mutating state.
    pub fn fail_next_catalog_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_catalog_write = Some("injected catalog write failure".to_string());
        }
    }

    fn lock_state(&self) -> KeyringResult<std::sync::MutexGuard<'_, MemoryState>> {
        self.state
            .lock()
            .map_err(|_| KeyringError::VaultStorage("in-memory vault store lock poisoned".into()))
    }
}

impl WrappedKeySlot for InMemoryVaultStore {
    fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>> {
        Ok(self.lock_state()?.wrapped_kek.clone())
    }

    fn save_wrapped_kek(&self, record: &WrappedKekRecord) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if let Some(reason) = guard.fail_next_kek_write.take() {
            return Err(KeyringError::VaultStorage(reason));
        }
        guard.wrapped_kek = Some(record.clone());
        Ok(())
    }

    fn delete_wrapped_kek(&self) -> KeyringResult<()> {
        self.lock_state()?.wrapped_kek = None;
        Ok(())
    }
}

impl VaultStore for InMemoryVaultStore {
    fn lock_exclusive(&self) -> KeyringResult<VaultLockGuard> {
        let state = Arc::clone(&self.tx_lock);
        let mut locked = state.0.lock().map_err(|_| {
            KeyringError::VaultStorage("in-memory vault transaction lock poisoned".into())
        })?;
        while *locked {
            locked = state.1.wait(locked).map_err(|_| {
                KeyringError::VaultStorage("in-memory vault transaction lock poisoned".into())
            })?;
        }
        *locked = true;
        drop(locked);
        Ok(Box::new(MemoryTxLockGuard { state }))
    }

    fn load_vault(&self) -> KeyringResult<VaultSnapshot> {
        Ok(self.lock_state()?.vault.clone())
    }

    fn save_vault(&self, snapshot: &VaultSnapshot) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if let Some(reason) = guard.fail_next_vault_write.take() {
            return Err(KeyringError::VaultStorage(reason));
        }
        guard.vault = snapshot.clone();
        Ok(())
    }

    fn load_catalog_cache(&self) -> KeyringResult<CatalogCacheSnapshot> {
        Ok(self.lock_state()?.catalog.clone())
    }

    fn save_catalog_cache(&self, cache: &CatalogCacheSnapshot) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if let Some(reason) = guard.fail_next_catalog_write.take() {
            return Err(KeyringError::VaultStorage(reason));
        }
        let mut normalized = cache.clone();
        if normalized.schema_version == 0 {
            normalized.schema_version = 1;
        }
        guard.catalog = normalized;
        Ok(())
    }
}
