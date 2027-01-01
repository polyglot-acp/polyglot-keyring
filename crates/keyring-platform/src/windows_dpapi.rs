//! Windows CurrentUser DPAPI [`RootKeyProvider`] backend (`ADR 0001` Section 2).
//!
//! Wraps a single 32-byte local KEK via Win32 `CryptProtectData` / `CryptUnprotectData`
//! (`CRYPTPROTECT_UI_FORBIDDEN`, CurrentUser scope) with optional application entropy and persists
//! only the DPAPI ciphertext blob inside [`WrappedKeySlot`]. Derives `key_id` deterministically
//! from the KEK fingerprint and verifies it on unwrap.

use std::fmt;
use std::ptr;
use std::slice;
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use keyring_core::error::{KeyringError, KeyringResult};
use keyring_core::protocol::SecurityLevel;
use keyring_core::vault::{
    derive_kek_key_id, LoadedMasterKey, MasterKey, RootKeyProvider, WrappedKekRecord,
    WrappedKeySlot,
};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    generate_master_key, normalize_namespace, DEFAULT_SERVICE_NAMESPACE, WRAPPED_KEK_SCHEMA_VERSION,
};

/// Stable backend identifier for the Windows DPAPI root trust provider.
pub const WIN_DPAPI_BACKEND_ID: &str = "win-dpapi";

/// Default application-level entropy bound into Windows DPAPI protection.
const DEFAULT_DPAPI_ENTROPY: &[u8] = b"polyglot-keyring-kek-v1";

/// Win32 error codes indicating unavailable OS user key state / access rather than payload corruption.
const WIN32_ERROR_ACCESS_DENIED: u32 = 0x0000_0005;
const WIN32_NTE_BAD_KEY_STATE: u32 = 0x8009_000B;
const WIN32_NTE_BAD_KEYSET: u32 = 0x8009_0016;

/// Windows CurrentUser DPAPI [`RootKeyProvider`].
pub struct WindowsDpapiProvider {
    entropy: Vec<u8>,
    op_lock: Mutex<()>,
}

impl fmt::Debug for WindowsDpapiProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiProvider")
            .field("backend_id", &WIN_DPAPI_BACKEND_ID)
            .field("has_entropy", &(!self.entropy.is_empty()))
            .finish()
    }
}

impl Default for WindowsDpapiProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsDpapiProvider {
    /// Creates a Windows DPAPI provider using the default application entropy.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entropy: DEFAULT_DPAPI_ENTROPY.to_vec(),
            op_lock: Mutex::new(()),
        }
    }

    /// Creates a Windows DPAPI provider scoped to a vault namespace.
    #[must_use]
    pub fn with_namespace(namespace: &str) -> Self {
        let effective = normalize_namespace(namespace);
        if effective == DEFAULT_SERVICE_NAMESPACE {
            Self::new()
        } else {
            Self::with_entropy(format!("polyglot-keyring-kek-v1:{effective}").into_bytes())
        }
    }

    /// Creates a Windows DPAPI provider with caller-supplied optional application entropy.
    #[must_use]
    pub fn with_entropy(entropy: impl Into<Vec<u8>>) -> Self {
        Self {
            entropy: entropy.into(),
            op_lock: Mutex::new(()),
        }
    }

    fn unwrap_existing_record(&self, record: WrappedKekRecord) -> KeyringResult<LoadedMasterKey> {
        if record.v != WRAPPED_KEK_SCHEMA_VERSION {
            return Err(KeyringError::VaultCrypto(format!(
                "unsupported wrapped KEK schema version {} for '{}'",
                record.v, WIN_DPAPI_BACKEND_ID
            )));
        }
        if record.backend_id != WIN_DPAPI_BACKEND_ID {
            return Err(KeyringError::VaultUnavailable(format!(
                "wrapped KEK backend mismatch: expected '{}', found '{}'",
                WIN_DPAPI_BACKEND_ID, record.backend_id
            )));
        }

        let wrapped = STANDARD.decode(&record.wrapped_b64).map_err(|err| {
            KeyringError::VaultCrypto(format!(
                "failed to base64-decode Windows DPAPI wrapped KEK: {err}"
            ))
        })?;
        let key = dpapi_unprotect(&wrapped, &self.entropy)?;
        let expected_id = derive_kek_key_id(&key);
        if record.key_id != expected_id {
            return Err(KeyringError::VaultCrypto(format!(
                "Windows DPAPI wrapped KEK fingerprint mismatch: slot key_id '{}' != derived '{}'",
                record.key_id, expected_id
            )));
        }

        Ok(LoadedMasterKey {
            key_id: expected_id,
            key,
        })
    }
}

impl RootKeyProvider for WindowsDpapiProvider {
    fn backend_id(&self) -> &'static str {
        WIN_DPAPI_BACKEND_ID
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::WindowsDpapi
    }

    fn load_existing_kek(
        &self,
        slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("Windows DPAPI provider lock poisoned".into())
        })?;

        match slot.load_wrapped_kek()? {
            Some(record) => self.unwrap_existing_record(record).map(Some),
            None => Ok(None),
        }
    }

    fn load_or_create_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("Windows DPAPI provider lock poisoned".into())
        })?;

        if let Some(record) = slot.load_wrapped_kek()? {
            return self.unwrap_existing_record(record);
        }

        let key = generate_master_key();
        let key_id = derive_kek_key_id(&key);
        let wrapped = dpapi_protect(key.as_slice(), &self.entropy)?;
        let record = WrappedKekRecord {
            v: WRAPPED_KEK_SCHEMA_VERSION,
            backend_id: WIN_DPAPI_BACKEND_ID.to_string(),
            key_id: key_id.clone(),
            wrapped_b64: STANDARD.encode(&wrapped),
            created_at: Utc::now(),
        };
        slot.save_wrapped_kek(&record)?;

        Ok(LoadedMasterKey { key_id, key })
    }

    fn delete_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        let _guard = self.op_lock.lock().map_err(|_| {
            KeyringError::VaultUnavailable("Windows DPAPI provider lock poisoned".into())
        })?;
        slot.delete_wrapped_kek()
    }
}

/// RAII guard for buffers allocated by Win32 DPAPI (`LocalAlloc`) and freed via `LocalFree`.
struct LocalAllocGuard {
    ptr: *mut u8,
    len: usize,
    zero_on_drop: bool,
}

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        // SAFETY: `self.ptr` was allocated by `CryptProtectData` or `CryptUnprotectData` with
        // valid readable/writable length `self.len`, and this guard owns it uniquely until drop.
        unsafe {
            if self.zero_on_drop && self.len > 0 {
                slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
            }
            LocalFree(self.ptr as HLOCAL);
        }
    }
}

fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> KeyringResult<Vec<u8>> {
    let data_len = u32::try_from(plaintext.len()).map_err(|_| {
        KeyringError::VaultUnavailable("Windows DPAPI plaintext exceeds u32 length".into())
    })?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: plaintext.as_ptr() as *mut u8,
    };

    let entropy_blob = if entropy.is_empty() {
        None
    } else {
        let entropy_len = u32::try_from(entropy.len()).map_err(|_| {
            KeyringError::VaultUnavailable("Windows DPAPI entropy exceeds u32 length".into())
        })?;
        Some(CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
            pbData: entropy.as_ptr() as *mut u8,
        })
    };
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |blob| blob as *const CRYPT_INTEGER_BLOB);

    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `in_blob` and optional `entropy_blob` point to valid immutable Rust slices for the
    // duration of the synchronous Win32 call; `out_blob` receives an OS-allocated buffer freed by
    // `LocalAllocGuard`. CurrentUser scope is enforced by omitting `CRYPTPROTECT_LOCAL_MACHINE`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        // SAFETY: `GetLastError` reads the calling thread's Win32 error slot.
        let code = unsafe { GetLastError() };
        return Err(KeyringError::VaultUnavailable(format!(
            "Windows DPAPI CryptProtectData failed (win32 error 0x{code:08x})"
        )));
    }

    let out_len = out_blob.cbData as usize;
    let _guard = LocalAllocGuard {
        ptr: out_blob.pbData,
        len: out_len,
        zero_on_drop: false,
    };
    if out_blob.pbData.is_null() || out_len == 0 {
        return Err(KeyringError::VaultUnavailable(
            "Windows DPAPI CryptProtectData returned an empty buffer".into(),
        ));
    }

    // SAFETY: `CryptProtectData` succeeded and returned a valid non-null buffer of `out_len` bytes.
    let bytes = unsafe { slice::from_raw_parts(out_blob.pbData, out_len) };
    Ok(bytes.to_vec())
}

fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> KeyringResult<MasterKey> {
    if ciphertext.is_empty() {
        return Err(KeyringError::VaultCrypto(
            "Windows DPAPI wrapped KEK ciphertext is empty".into(),
        ));
    }

    let data_len = u32::try_from(ciphertext.len()).map_err(|_| {
        KeyringError::VaultCrypto("Windows DPAPI ciphertext exceeds u32 length".into())
    })?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: ciphertext.as_ptr() as *mut u8,
    };

    let entropy_blob = if entropy.is_empty() {
        None
    } else {
        let entropy_len = u32::try_from(entropy.len()).map_err(|_| {
            KeyringError::VaultUnavailable("Windows DPAPI entropy exceeds u32 length".into())
        })?;
        Some(CRYPT_INTEGER_BLOB {
            cbData: entropy_len,
            pbData: entropy.as_ptr() as *mut u8,
        })
    };
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |blob| blob as *const CRYPT_INTEGER_BLOB);

    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `in_blob` and optional `entropy_blob` point to valid immutable slices for the
    // duration of the call; `ppszdatadescr` is null so no description allocation occurs; `out_blob`
    // is owned by `LocalAllocGuard` which zeroizes and releases it with `LocalFree` on all paths.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        // SAFETY: `GetLastError` reads the calling thread's Win32 error slot.
        let code = unsafe { GetLastError() };
        return match code {
            WIN32_ERROR_ACCESS_DENIED | WIN32_NTE_BAD_KEY_STATE | WIN32_NTE_BAD_KEYSET => {
                Err(KeyringError::VaultUnavailable(format!(
                    "Windows DPAPI user key state unavailable (win32 error 0x{code:08x})"
                )))
            }
            _ => Err(KeyringError::VaultCrypto(format!(
                "Windows DPAPI CryptUnprotectData failed (win32 error 0x{code:08x})"
            ))),
        };
    }

    let out_len = out_blob.cbData as usize;
    let _guard = LocalAllocGuard {
        ptr: out_blob.pbData,
        len: out_len,
        zero_on_drop: true,
    };
    if out_blob.pbData.is_null() {
        return Err(KeyringError::VaultCrypto(
            "Windows DPAPI CryptUnprotectData returned a null buffer".into(),
        ));
    }

    // SAFETY: `CryptUnprotectData` succeeded and allocated `out_len` readable bytes.
    let plaintext = unsafe { slice::from_raw_parts(out_blob.pbData, out_len) };
    if plaintext.len() != 32 {
        return Err(KeyringError::VaultCrypto(format!(
            "Windows DPAPI unwrapped KEK has invalid length {} (expected 32)",
            plaintext.len()
        )));
    }

    let mut raw = [0u8; 32];
    raw.copy_from_slice(plaintext);
    Ok(Zeroizing::new(raw))
}
