//! Endpoint URL canonicalization, deterministic AAD encoding, and AES-256-GCM secret envelopes.
//!
//! Origin: `ADR 0001` Section 2 (unified pure-Rust AEAD ciphertext format across all platforms).
//! Purpose / invariant: Every persisted [`SecretEnvelope`] is authenticated with AES-256-GCM
//! using a fresh 96-bit `OsRng` nonce and unambiguous length-prefixed AAD bound to
//! `(v=1, alg, key_id, connector_id, canonical_endpoint_url, credential_epoch)`.

use std::net::{Ipv4Addr, Ipv6Addr};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::{KeyringError, KeyringResult};
use crate::protocol::SecretEnvelope;
use crate::vault::traits::{LoadedMasterKey, SecretPayload};

/// Pinned [`SecretEnvelope::v`] schema version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Pinned [`SecretEnvelope::alg`] identifier for AES-256-GCM.
pub const ENVELOPE_ALG_AES_256_GCM: &str = "aes-256-gcm";

/// NIST SP 800-38D standard 96-bit GCM nonce size in bytes.
const AES_GCM_NONCE_LEN: usize = 12;

/// Minimum AES-256-GCM ciphertext length in bytes (128-bit authentication tag).
const AES_GCM_MIN_CIPHERTEXT_LEN: usize = 16;

/// Domain separation prefix (including envelope version `v1`) embedded at the start of every AAD.
const AAD_DOMAIN_SEPARATOR: &[u8] = b"polyglot-keyring:secret-envelope:v1";

/// Validates and canonicalizes a remote MCP connector endpoint URL.
///
/// Enforces:
/// - `https://` scheme by default; `http://127.0.0.1` and `http://[::1]` are permitted ONLY
///   when `allow_insecure_loopback == true`.
/// - Rejects non-HTTP(S) schemes, opaque URLs, missing hosts, and embedded `user:pass@` userinfo.
/// - Normalizes scheme and host to lowercase, strips default ports (`:443` / `:80`), and removes
///   trailing URL fragments so the returned string is stable for AAD endpoint pinning.
pub fn canonicalize_endpoint_url(
    raw: &str,
    allow_insecure_loopback: bool,
) -> KeyringResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must not be empty".to_string(),
        ));
    }

    let mut parsed = Url::parse(trimmed)
        .map_err(|_| KeyringError::UnsafeEndpoint("endpoint URL is not a valid URL".to_string()))?;

    if parsed.cannot_be_a_base() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must have an authority host".to_string(),
        ));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must not contain embedded userinfo credentials".to_string(),
        ));
    }

    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err(KeyringError::UnsafeEndpoint(
                    "https endpoint URL must specify a host".to_string(),
                ));
            }
        }
        "http" => {
            let is_exact_loopback_ip = matches!(
                parsed.host(),
                Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST
            ) || matches!(
                parsed.host(),
                Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST
            );

            if !(allow_insecure_loopback && is_exact_loopback_ip) {
                return Err(KeyringError::UnsafeEndpoint(
                    "insecure http:// endpoints are forbidden (only https:// or opted-in loopback 127.0.0.1 / [::1] is allowed)"
                        .to_string(),
                ));
            }
        }
        scheme => {
            return Err(KeyringError::UnsafeEndpoint(format!(
                "unsupported endpoint URL scheme '{scheme}'"
            )));
        }
    }

    // Strip URL fragment; scheme/host lowercasing and default port removal are normalized by `url`.
    parsed.set_fragment(None);
    Ok(parsed.into())
}

/// Builds a deterministic, unambiguous length-prefixed AAD byte sequence binding
/// `(v1, alg, key_id, connector_id, canonical_endpoint_url, credential_epoch)`.
///
/// Length-prefixing every variable-length field prevents delimiter-injection ambiguity and
/// cryptographically authenticates the envelope header fields (`v`, `alg`, `keyId`) alongside the
/// connector identity, pinned endpoint URL, and credential epoch.
pub fn build_envelope_aad(
    connector_id: &str,
    canonical_endpoint_url: &str,
    credential_epoch: u64,
    alg: &str,
    key_id: &str,
) -> Vec<u8> {
    let total_len = (8 + AAD_DOMAIN_SEPARATOR.len())
        + (8 + alg.len())
        + (8 + key_id.len())
        + (8 + connector_id.len())
        + (8 + canonical_endpoint_url.len())
        + 8;
    let mut aad = Vec::with_capacity(total_len);

    push_len_prefixed(&mut aad, AAD_DOMAIN_SEPARATOR);
    push_len_prefixed(&mut aad, alg.as_bytes());
    push_len_prefixed(&mut aad, key_id.as_bytes());
    push_len_prefixed(&mut aad, connector_id.as_bytes());
    push_len_prefixed(&mut aad, canonical_endpoint_url.as_bytes());
    aad.extend_from_slice(&credential_epoch.to_be_bytes());

    aad
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encrypts a [`SecretPayload`] into a self-describing AES-256-GCM [`SecretEnvelope`] bound to
/// `aad`. Plaintext serialization buffers are zeroized automatically before returning.
pub fn seal_secret(
    kek: &LoadedMasterKey,
    aad: &[u8],
    payload: &SecretPayload,
) -> KeyringResult<SecretEnvelope> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|_| KeyringError::VaultCrypto("failed to serialize secret payload".into()))?,
    );

    let cipher = Aes256Gcm::new_from_slice(kek.key.as_slice())
        .map_err(|_| KeyringError::VaultCrypto("invalid KEK length for AES-256-GCM".into()))?;

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad,
            },
        )
        .map_err(|_| KeyringError::VaultCrypto("AES-256-GCM encryption failed".into()))?;

    Ok(SecretEnvelope {
        v: ENVELOPE_VERSION,
        alg: ENVELOPE_ALG_AES_256_GCM.to_string(),
        key_id: kek.key_id.clone(),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    })
}

/// Verifies envelope metadata and AAD, then decrypts a [`SecretEnvelope`] back into a zeroized
/// [`SecretPayload`]. Any version/algorithm/key mismatch, ciphertext tampering, or AAD mismatch
/// returns [`KeyringError::VaultCrypto`].
pub fn unseal_secret(
    kek: &LoadedMasterKey,
    aad: &[u8],
    envelope: &SecretEnvelope,
) -> KeyringResult<SecretPayload> {
    if envelope.v != ENVELOPE_VERSION {
        return Err(KeyringError::VaultCrypto(format!(
            "unsupported secret envelope version: expected {}, got {}",
            ENVELOPE_VERSION, envelope.v
        )));
    }
    if envelope.alg != ENVELOPE_ALG_AES_256_GCM {
        return Err(KeyringError::VaultCrypto(format!(
            "unsupported secret envelope algorithm: '{}'",
            envelope.alg
        )));
    }
    if envelope.key_id != kek.key_id {
        return Err(KeyringError::VaultCrypto(format!(
            "secret envelope key_id mismatch: expected '{}', got '{}'",
            kek.key_id, envelope.key_id
        )));
    }

    let nonce_bytes = BASE64_STANDARD
        .decode(envelope.nonce_b64.as_bytes())
        .map_err(|_| KeyringError::VaultCrypto("invalid base64 nonce in secret envelope".into()))?;
    if nonce_bytes.len() != AES_GCM_NONCE_LEN {
        return Err(KeyringError::VaultCrypto(format!(
            "invalid AES-256-GCM nonce length: expected {AES_GCM_NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }

    let ciphertext = BASE64_STANDARD
        .decode(envelope.ciphertext_b64.as_bytes())
        .map_err(|_| {
            KeyringError::VaultCrypto("invalid base64 ciphertext in secret envelope".into())
        })?;
    if ciphertext.len() < AES_GCM_MIN_CIPHERTEXT_LEN {
        return Err(KeyringError::VaultCrypto(
            "secret envelope ciphertext is truncated".into(),
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(kek.key.as_slice())
        .map_err(|_| KeyringError::VaultCrypto("invalid KEK length for AES-256-GCM".into()))?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad,
                },
            )
            .map_err(|_| {
                KeyringError::VaultCrypto(
                    "secret envelope authentication failed (tampered ciphertext, wrong key, or AAD mismatch)"
                        .into(),
                )
            })?,
    );

    serde_json::from_slice::<SecretPayload>(plaintext.as_slice()).map_err(|_| {
        KeyringError::VaultCrypto("decrypted secret payload has invalid structure".into())
    })
}
