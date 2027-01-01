//! C-ABI FFI boundary over `keyring-core` for Android and native host embedding (`ADR 0001`).
//!
//! Full handle lifecycle, Android Keystore wrap/unwrap callbacks, and Control/Data JSON
//! dispatchers land in Wave 2 Track 2B.

#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, CString};

use keyring_core::KEYRING_PROTOCOL_VERSION;

/// Returns the supported `polyglot-keyring` wire protocol version (`1`).
#[no_mangle]
pub extern "C" fn keyring_protocol_version() -> u32 {
    KEYRING_PROTOCOL_VERSION
}

/// Releases a UTF-8 C string previously allocated by `keyring-ffi`.
///
/// # Safety
/// `ptr` must either be null or a pointer returned by a `keyring-ffi` function that has not yet
/// been freed.
#[no_mangle]
pub unsafe extern "C" fn keyring_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: Caller guarantees `ptr` was produced by `CString::into_raw` within this library
    // and is freed at most once.
    unsafe {
        drop(CString::from_raw(ptr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_matches_core() {
        assert_eq!(keyring_protocol_version(), KEYRING_PROTOCOL_VERSION);
    }
}
