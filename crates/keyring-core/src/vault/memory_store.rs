//! Deterministic in-memory [`VaultStore`] and [`WrappedKeySlot`] with fault-injection switches.
//!
//! Origin: `ADR 0001` Section 2 & `AGENTS.md` Section 5 (deterministic crash/write-fault testing).
//! Purpose / invariant: Holds cloned snapshots behind an internal mutex and supports one-shot
//! programmable write failures so callers can verify prior committed state remains intact on I/O error.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::error::{KeyringError, KeyringResult};
use crate::vault::traits::{
    CatalogCacheSnapshot, VaultSnapshot, VaultStore, WrappedKekRecord, WrappedKeySlot,
};

#[derive(Debug)]
struct MemoryStoreState {
    vault: VaultSnapshot,
    wrapped_kek: Option<WrappedKekRecord>,
    catalog_cache: CatalogCacheSnapshot,
    fail_next_vault_write: bool,
    fail_next_kek_write: bool,
    fail_next_catalog_write: bool,
}

impl Default for MemoryStoreState {
    fn default() -> Self {
        Self {
            vault: VaultSnapshot::default(),
            wrapped_kek: None,
            catalog_cache: CatalogCacheSnapshot {
                schema_version: 1,
                tools_by_connector: BTreeMap::new(),
            },
            fail_next_vault_write: false,
            fail_next_kek_write: false,
            fail_next_catalog_write: false,
        }
    }
}

/// In-memory [`VaultStore`] + [`WrappedKeySlot`] with programmable one-shot write fault injection.
#[derive(Debug, Default)]
pub struct InMemoryVaultStore {
    state: Mutex<MemoryStoreState>,
}

impl InMemoryVaultStore {
    /// Creates an empty in-memory vault store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Arms a one-shot failure for the next [`VaultStore::save_vault`] call without mutating state.
    pub fn fail_next_vault_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_vault_write = true;
        }
    }

    /// Arms a one-shot failure for the next [`WrappedKeySlot::save_wrapped_kek`] call without mutating state.
    pub fn fail_next_kek_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_kek_write = true;
        }
    }

    /// Arms a one-shot failure for the next [`VaultStore::save_catalog_cache`] call without mutating state.
    pub fn fail_next_catalog_write(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_catalog_write = true;
        }
    }

    fn lock_state(&self) -> KeyringResult<std::sync::MutexGuard<'_, MemoryStoreState>> {
        self.state
            .lock()
            .map_err(|_| KeyringError::VaultStorage("in-memory store lock poisoned".into()))
    }
}

impl WrappedKeySlot for InMemoryVaultStore {
    fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>> {
        Ok(self.lock_state()?.wrapped_kek.clone())
    }

    fn save_wrapped_kek(&self, record: &WrappedKekRecord) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if guard.fail_next_kek_write {
            guard.fail_next_kek_write = false;
            return Err(KeyringError::VaultStorage(
                "injected wrapped KEK write failure".into(),
            ));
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
    fn load_vault(&self) -> KeyringResult<VaultSnapshot> {
        Ok(self.lock_state()?.vault.clone())
    }

    fn save_vault(&self, snapshot: &VaultSnapshot) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if guard.fail_next_vault_write {
            guard.fail_next_vault_write = false;
            return Err(KeyringError::VaultStorage(
                "injected vault snapshot write failure".into(),
            ));
        }
        guard.vault = snapshot.clone();
        Ok(())
    }

    fn load_catalog_cache(&self) -> KeyringResult<CatalogCacheSnapshot> {
        Ok(self.lock_state()?.catalog_cache.clone())
    }

    fn save_catalog_cache(&self, cache: &CatalogCacheSnapshot) -> KeyringResult<()> {
        let mut guard = self.lock_state()?;
        if guard.fail_next_catalog_write {
            guard.fail_next_catalog_write = false;
            return Err(KeyringError::VaultStorage(
                "injected catalog cache write failure".into(),
            ));
        }
        let mut normalized = cache.clone();
        if normalized.schema_version == 0 {
            normalized.schema_version = 1;
        }
        guard.catalog_cache = normalized;
        Ok(())
    }
}
