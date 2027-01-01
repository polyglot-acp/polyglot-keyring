//! RFC 7636 PKCE (`S256`) challenge generation and high-entropy CSRF `state` utilities.
//!
//! - **Upstream callers:** `crate::oauth::client`, `crate::gateway`, and `oauth` tests.
//! - **Downstream callees:** `rand::rngs::OsRng`, `sha2::Sha256`, `base64`, and `zeroize`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{KeyringError, KeyringResult};

/// RFC 7636 / OAuth 2.1 mandatory PKCE code challenge transformation method.
pub const PKCE_METHOD_S256: &str = "S256";

/// 32 random bytes (256 bits of CSPRNG entropy) encode to 43 Base64URL unpadded characters,
/// satisfying RFC 7636 Section 4.1 (`43..=128` unreserved characters).
const PKCE_ENTROPY_BYTES: usize = 32;

/// 32 random bytes (256 bits of CSPRNG entropy) for CSRF `state` correlation tokens.
const OAUTH_STATE_ENTROPY_BYTES: usize = 32;

/// RFC 7636 minimum length for a `code_verifier`.
const MIN_VERIFIER_LEN: usize = 43;

/// RFC 7636 maximum length for a `code_verifier`.
const MAX_VERIFIER_LEN: usize = 128;

/// Generated PKCE `S256` verifier/challenge pair.
///
/// The secret `verifier` is stored in [`Zeroizing`] memory and redacted in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    /// High-entropy secret `code_verifier` sent only on the back-channel token exchange.
    pub verifier: Zeroizing<String>,
    /// Public `BASE64URL-ENCODE(SHA256(ASCII(verifier)))` sent on the authorization redirect.
    pub challenge: String,
    /// Always `"S256"` (OAuth 2.1 forbids downgrading to `"plain"`).
    pub method: &'static str,
}

impl std::fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .field("method", &self.method)
            .finish()
    }
}

impl PkceChallenge {
    /// Generates a fresh PKCE `S256` verifier and challenge using [`OsRng`].
    pub fn generate() -> Self {
        let mut entropy = Zeroizing::new([0u8; PKCE_ENTROPY_BYTES]);
        OsRng.fill_bytes(entropy.as_mut());
        let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(entropy.as_slice()));
        let challenge = derive_s256_challenge(verifier.as_str());
        Self {
            verifier,
            challenge,
            method: PKCE_METHOD_S256,
        }
    }

    /// Derives a PKCE `S256` challenge from an explicit RFC 7636 `code_verifier`.
    ///
    /// Useful for RFC 7636 golden vector validation and deterministic tests.
    pub fn from_verifier(verifier: String) -> KeyringResult<Self> {
        let len = verifier.len();
        if !(MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&len) {
            return Err(KeyringError::InvalidRequest(format!(
                "PKCE code_verifier length must be between {MIN_VERIFIER_LEN} and {MAX_VERIFIER_LEN}"
            )));
        }
        if !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(KeyringError::InvalidRequest(
                "PKCE code_verifier contains invalid RFC 7636 characters".to_string(),
            ));
        }

        let verifier = Zeroizing::new(verifier);
        let challenge = derive_s256_challenge(verifier.as_str());
        Ok(Self {
            verifier,
            challenge,
            method: PKCE_METHOD_S256,
        })
    }
}

/// Generates a 256-bit cryptographically random Base64URL-encoded OAuth `state` token.
pub fn generate_oauth_state() -> String {
    let mut entropy = [0u8; OAUTH_STATE_ENTROPY_BYTES];
    OsRng.fill_bytes(&mut entropy);
    URL_SAFE_NO_PAD.encode(entropy)
}

fn derive_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}
