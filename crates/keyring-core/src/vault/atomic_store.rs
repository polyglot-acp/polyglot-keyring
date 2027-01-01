//! Zero-SQLite atomic JSON file persistence backend for `polyglot-keyring`.
//!
//! Origin: `ADR 0001` Section 2 (Axis 2 `VaultStore` + `WrappedKeySlot`).
//! Purpose / invariant:
//! - Persists `vault.json`, `kek.wrapped.json`, and `catalog.cache.json` using unique
//!   same-directory `.tmp` files, `sync_all()`, owner-only permissions (Unix `0o600`, Windows
//!   protected current-user-SID DACL), and atomic rename replacement.
//! - Serializes multi-process read-modify-write transactions via an OS-enforced exclusive lock
//!   on `.vault.lock` (`fs2::FileExt::lock_exclusive`) paired with an in-process mutex so neither
//!   threads nor sibling processes can clobber rotated refresh tokens.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use fs2::FileExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use uuid::Uuid;

use crate::error::{KeyringError, KeyringResult};
use crate::vault::manager::enforce_owner_only_path_permissions;
use crate::vault::traits::{
    CatalogCacheSnapshot, VaultLockGuard, VaultSnapshot, VaultStore, WrappedKekRecord,
    WrappedKeySlot,
};

/// Persisted vault snapshot filename inside the vault directory.
pub const VAULT_FILE_NAME: &str = "vault.json";

/// Persisted platform-wrapped KEK record filename inside the vault directory.
pub const WRAPPED_KEK_FILE_NAME: &str = "kek.wrapped.json";

/// Persisted rebuildable external tool catalog cache filename inside the vault directory.
pub const CATALOG_CACHE_FILE_NAME: &str = "catalog.cache.json";

/// Cross-process lockfile protecting read-modify-write vault transactions.
pub const VAULT_LOCK_FILE_NAME: &str = ".vault.lock";

/// Supported schema version for persisted snapshot files.
const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Lightweight owned in-process mutex guard that works cleanly in both sync and async contexts.
struct OwnedLocalLock {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl OwnedLocalLock {
    fn acquire(state: Arc<(Mutex<bool>, Condvar)>) -> KeyringResult<Self> {
        let mut locked = state
            .0
            .lock()
            .map_err(|_| KeyringError::VaultStorage("atomic store mutex poisoned".into()))?;
        while *locked {
            locked = state
                .1
                .wait(locked)
                .map_err(|_| KeyringError::VaultStorage("atomic store mutex poisoned".into()))?;
        }
        *locked = true;
        drop(locked);
        Ok(Self { state })
    }
}

impl Drop for OwnedLocalLock {
    fn drop(&mut self) {
        if let Ok(mut locked) = self.state.0.lock() {
            *locked = false;
            self.state.1.notify_one();
        }
    }
}

/// Holds both the in-process lock guard and the OS cross-process exclusive file lock.
struct CrossProcessLockGuard {
    lock_file: File,
    _thread_guard: OwnedLocalLock,
}

impl Drop for CrossProcessLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.lock_file);
    }
}

/// Atomic file-backed implementation of [`VaultStore`] and [`WrappedKeySlot`].
pub struct AtomicFileVaultStore {
    dir: PathBuf,
    process_lock: Arc<(Mutex<bool>, Condvar)>,
}

impl std::fmt::Debug for AtomicFileVaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomicFileVaultStore")
            .field("dir", &self.dir)
            .finish()
    }
}

impl AtomicFileVaultStore {
    /// Creates a new store backed by files inside `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            process_lock: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    /// Returns the root directory managed by this store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the full path to `vault.json`.
    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE_NAME)
    }

    /// Returns the full path to `kek.wrapped.json`.
    pub fn wrapped_kek_path(&self) -> PathBuf {
        self.dir.join(WRAPPED_KEK_FILE_NAME)
    }

    /// Returns the full path to `catalog.cache.json`.
    pub fn catalog_cache_path(&self) -> PathBuf {
        self.dir.join(CATALOG_CACHE_FILE_NAME)
    }

    /// Returns the full path to `.vault.lock`.
    pub fn lock_file_path(&self) -> PathBuf {
        self.dir.join(VAULT_LOCK_FILE_NAME)
    }

    fn read_json_optional<T: DeserializeOwned>(&self, path: &Path) -> KeyringResult<Option<T>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(KeyringError::VaultStorage(format!(
                    "failed to read '{}': {err}",
                    path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
                )));
            }
        };

        let parsed = serde_json::from_slice(&bytes).map_err(|err| {
            KeyringError::VaultStorage(format!(
                "failed to parse '{}': {err}",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
            ))
        })?;
        Ok(Some(parsed))
    }

    fn write_json_atomic<T: Serialize>(&self, path: &Path, value: &T) -> KeyringResult<()> {
        fs::create_dir_all(&self.dir).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to create vault directory: {err}"))
        })?;

        let serialized = serde_json::to_vec_pretty(value).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to serialize vault state: {err}"))
        })?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault-file");
        let tmp_path = self
            .dir
            .join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

        let write_result = (|| -> std::io::Result<()> {
            let mut file = create_restricted_temp_file(&tmp_path)?;
            file.write_all(&serialized)?;
            file.sync_all()?;
            // Explicitly drop before ACL hardening and rename so Windows does not hold a handle.
            drop(file);
            enforce_owner_only_path_permissions(&tmp_path)?;
            fs::rename(&tmp_path, path)?;
            sync_directory_best_effort(&self.dir);
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(KeyringError::VaultStorage(format!(
                "atomic write of '{file_name}' failed: {err}"
            )));
        }

        Ok(())
    }
}

fn create_restricted_temp_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sync_directory_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(dir_handle) = File::open(dir) {
            let _ = dir_handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

impl WrappedKeySlot for AtomicFileVaultStore {
    fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>> {
        let record: Option<WrappedKekRecord> = self.read_json_optional(&self.wrapped_kek_path())?;
        if let Some(ref rec) = record {
            if rec.v != SUPPORTED_SCHEMA_VERSION {
                return Err(KeyringError::VaultStorage(format!(
                    "unsupported wrapped KEK version: expected {SUPPORTED_SCHEMA_VERSION}, got {}",
                    rec.v
                )));
            }
        }
        Ok(record)
    }

    fn save_wrapped_kek(&self, record: &WrappedKekRecord) -> KeyringResult<()> {
        if record.v != SUPPORTED_SCHEMA_VERSION {
            return Err(KeyringError::VaultStorage(format!(
                "refusing to persist unsupported wrapped KEK version {}",
                record.v
            )));
        }
        self.write_json_atomic(&self.wrapped_kek_path(), record)
    }

    fn delete_wrapped_kek(&self) -> KeyringResult<()> {
        match fs::remove_file(self.wrapped_kek_path()) {
            Ok(()) => {
                sync_directory_best_effort(&self.dir);
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(KeyringError::VaultStorage(format!(
                "failed to remove wrapped KEK file: {err}"
            ))),
        }
    }
}

impl VaultStore for AtomicFileVaultStore {
    fn lock_exclusive(&self) -> KeyringResult<VaultLockGuard> {
        let thread_guard = OwnedLocalLock::acquire(Arc::clone(&self.process_lock))?;

        fs::create_dir_all(&self.dir).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to create vault directory for lock: {err}"))
        })?;

        let lock_path = self.lock_file_path();
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock_file = opts.open(&lock_path).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to open vault lockfile: {err}"))
        })?;

        FileExt::lock_exclusive(&lock_file).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to acquire cross-process vault lock: {err}"))
        })?;

        Ok(Box::new(CrossProcessLockGuard {
            lock_file,
            _thread_guard: thread_guard,
        }))
    }

    fn load_vault(&self) -> KeyringResult<VaultSnapshot> {
        let Some(snapshot) = self.read_json_optional::<VaultSnapshot>(&self.vault_path())? else {
            return Ok(VaultSnapshot::default());
        };
        if snapshot.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(KeyringError::VaultStorage(format!(
                "unsupported vault snapshot schema_version: expected {SUPPORTED_SCHEMA_VERSION}, got {}",
                snapshot.schema_version
            )));
        }
        Ok(snapshot)
    }

    fn save_vault(&self, snapshot: &VaultSnapshot) -> KeyringResult<()> {
        if snapshot.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(KeyringError::VaultStorage(format!(
                "refusing to persist unsupported vault snapshot schema_version {}",
                snapshot.schema_version
            )));
        }
        self.write_json_atomic(&self.vault_path(), snapshot)
    }

    fn load_catalog_cache(&self) -> KeyringResult<CatalogCacheSnapshot> {
        let Some(cache) =
            self.read_json_optional::<CatalogCacheSnapshot>(&self.catalog_cache_path())?
        else {
            return Ok(CatalogCacheSnapshot {
                schema_version: SUPPORTED_SCHEMA_VERSION,
                tools_by_connector: BTreeMap::new(),
            });
        };
        if cache.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(KeyringError::VaultStorage(format!(
                "unsupported catalog cache schema_version: expected {SUPPORTED_SCHEMA_VERSION}, got {}",
                cache.schema_version
            )));
        }
        Ok(cache)
    }

    fn save_catalog_cache(&self, cache: &CatalogCacheSnapshot) -> KeyringResult<()> {
        let mut normalized = cache.clone();
        if normalized.schema_version == 0 {
            normalized.schema_version = SUPPORTED_SCHEMA_VERSION;
        } else if normalized.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(KeyringError::VaultStorage(format!(
                "refusing to persist unsupported catalog cache schema_version {}",
                normalized.schema_version
            )));
        }
        self.write_json_atomic(&self.catalog_cache_path(), &normalized)
    }
}
