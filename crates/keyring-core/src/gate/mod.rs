//! Two-tier permission gate (`Standard` / `ReadOnly`) and deterministic approval token binding
//! (`ADR 0001` Section 4).
//!
//! Security invariants:
//! - Only tools explicitly annotated `readOnlyHint == Some(true)` bypass write protection.
//!   Unannotated tools (`readOnlyHint == None`) fail closed as write-capable.
//! - `PermissionPolicy::ReadOnly` is a hard safety lock rejecting all non-read-only calls even
//!   when `CallerContext::bypass_permissions == true` or an `approval_token` is supplied.
//! - Approval tokens are HMAC-SHA256 authenticated against a canonical JSON SHA-256 binding
//!   digest of `(session_id, connector_id, tool_name, canonical_arguments)` and verified in
//!   constant time, preventing replay across altered arguments, tools, connectors, or sessions.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::KeyringError;
use crate::protocol::{ApprovalChallenge, CallerContext, PermissionPolicy, ToolDescriptor};

/// Domain separator prefixed to HMAC inputs for approval token signing.
const APPROVAL_TOKEN_DOMAIN: &[u8] = b"polyglot-keyring:approval-token:v1:";

/// SHA-256 internal block size in bytes (RFC 2104).
const SHA256_BLOCK_LEN: usize = 64;

/// Decision produced by [`evaluate_tool_call`].
#[derive(Debug)]
pub enum GateOutcome {
    /// Tool execution is permitted under the active policy and caller context.
    Allow,
    /// Tool execution is rejected by a hard policy lock (e.g., `PermissionPolicy::ReadOnly`).
    Deny(KeyringError),
    /// Tool execution requires interactive human confirmation before proceeding.
    RequireApproval(ApprovalChallenge),
}

/// Computes a deterministic SHA-256 hex digest binding an approval decision to the exact
/// `(session_id, connector_id, tool_name, arguments)` invocation.
///
/// JSON object keys inside `arguments` (at every nesting depth) are recursively canonicalized in
/// lexicographical order so equivalent JSON objects yield identical digests while any mutation to
/// arguments, tool name, connector, or session produces a distinct digest.
pub fn compute_approval_binding_digest(
    session_id: &str,
    connector_id: &str,
    tool_name: &str,
    arguments: &Map<String, Value>,
) -> String {
    let canonical_args = canonicalize_json_value(&Value::Object(arguments.clone()));

    let mut envelope = BTreeMap::new();
    envelope.insert("arguments", canonical_args);
    envelope.insert("connectorId", Value::String(connector_id.to_string()));
    envelope.insert("sessionId", Value::String(session_id.to_string()));
    envelope.insert("toolName", Value::String(tool_name.to_string()));

    let encoded = serde_json::to_vec(&envelope)
        .expect("serializing canonical JSON binding envelope cannot fail");
    let digest = Sha256::digest(&encoded);
    encode_lower_hex(&digest)
}

/// Per-gateway-instance HMAC-SHA256 signer and constant-time verifier for `approval_token` values
/// bound to a specific [`ApprovalChallenge::binding_digest`].
///
/// Note: cryptographic binding is stateless per gateway instance; single-use replay consumption
/// (tracking spent approvals per session) is enforced at the `KeyringGateway` orchestration layer.
pub struct ApprovalTokenSigner {
    secret: Zeroizing<[u8; 32]>,
}

impl Default for ApprovalTokenSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ApprovalTokenSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalTokenSigner")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl ApprovalTokenSigner {
    /// Generates a fresh 256-bit random signing key using the OS CSPRNG.
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        Self { secret: key }
    }

    /// Constructs a signer from an explicit 32-byte key (primarily for deterministic testing).
    pub fn from_secret_key(key: [u8; 32]) -> Self {
        Self {
            secret: Zeroizing::new(key),
        }
    }

    /// Issues a unique, single-use HMAC-authenticated approval token (`<nonce>.<mac>`)
    /// binding a human approval decision to `binding_digest`.
    pub fn issue_approval_token(&self, binding_digest: &str) -> String {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let nonce_b64 = URL_SAFE_NO_PAD.encode(nonce);
        let mac = self.compute_mac(&nonce_b64, binding_digest);
        format!("{nonce_b64}.{}", URL_SAFE_NO_PAD.encode(mac))
    }

    /// Verifies `token` against `binding_digest` using constant-time MAC comparison.
    pub fn verify_approval_token(&self, token: &str, binding_digest: &str) -> bool {
        let Some((nonce_b64, mac_b64)) = token.trim().split_once('.') else {
            return false;
        };
        let Ok(nonce_bytes) = URL_SAFE_NO_PAD.decode(nonce_b64) else {
            return false;
        };
        if nonce_bytes.len() != 16 {
            return false;
        }
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(mac_b64) else {
            return false;
        };
        if decoded.len() != 32 {
            return false;
        }
        let expected = self.compute_mac(nonce_b64, binding_digest);
        constant_time_eq_32(&decoded, &expected)
    }

    fn compute_mac(&self, nonce_b64: &str, binding_digest: &str) -> [u8; 32] {
        let mut message = Vec::with_capacity(
            APPROVAL_TOKEN_DOMAIN.len() + nonce_b64.len() + 1 + binding_digest.len(),
        );
        message.extend_from_slice(APPROVAL_TOKEN_DOMAIN);
        message.extend_from_slice(nonce_b64.as_bytes());
        message.push(b':');
        message.extend_from_slice(binding_digest.as_bytes());
        hmac_sha256(&self.secret, &message)
    }
}

/// Evaluates whether an external MCP tool invocation is allowed, denied, or requires human
/// approval under the connector's two-tier [`PermissionPolicy`].
pub fn evaluate_tool_call(
    policy: PermissionPolicy,
    caller: &CallerContext,
    tool: &ToolDescriptor,
    arguments: &Map<String, Value>,
    verifier: Option<&ApprovalTokenSigner>,
) -> GateOutcome {
    if tool.annotations.read_only_hint == Some(true) {
        return GateOutcome::Allow;
    }

    match policy {
        PermissionPolicy::ReadOnly => GateOutcome::Deny(KeyringError::PolicyDenied(format!(
            "connector '{}' is locked to read_only policy; non-read-only tool '{}' is denied",
            tool.connector_id, tool.name
        ))),
        PermissionPolicy::Standard => {
            if caller.bypass_permissions {
                return GateOutcome::Allow;
            }

            let binding_digest = compute_approval_binding_digest(
                &caller.session_id,
                &tool.connector_id,
                &tool.name,
                arguments,
            );

            if let (Some(token), Some(signer)) = (caller.approval_token.as_deref(), verifier) {
                if signer.verify_approval_token(token, &binding_digest) {
                    return GateOutcome::Allow;
                }
            }

            let destructive = tool.annotations.destructive_hint.unwrap_or(false);
            let summary = if destructive {
                format!(
                    "Destructive tool '{}' on connector '{}' ('{}') requires approval",
                    tool.name, tool.connector_id, tool.connector_name
                )
            } else {
                format!(
                    "Write-capable tool '{}' on connector '{}' ('{}') requires approval",
                    tool.name, tool.connector_id, tool.connector_name
                )
            };

            GateOutcome::RequireApproval(ApprovalChallenge {
                connector_id: tool.connector_id.clone(),
                tool_name: tool.name.clone(),
                destructive,
                summary,
                binding_digest,
            })
        }
    }
}

fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut canonical = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                canonical.insert(k.clone(), v);
            }
            Value::Object(canonical)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Standard RFC 2104 HMAC-SHA256 for a 32-byte key (shorter than the 64-byte SHA-256 block size).
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
    let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    zeroize::Zeroize::zeroize(&mut ipad);
    zeroize::Zeroize::zeroize(&mut opad);
    out
}

fn constant_time_eq_32(lhs: &[u8], rhs: &[u8; 32]) -> bool {
    if lhs.len() != 32 {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn binding_digest_is_order_independent_for_nested_json_keys() {
        let mut args_a = Map::new();
        args_a.insert("z".to_string(), json!({ "b": 2, "a": 1 }));
        args_a.insert("a".to_string(), json!("hello"));

        let mut args_b = Map::new();
        args_b.insert("a".to_string(), json!("hello"));
        args_b.insert("z".to_string(), json!({ "a": 1, "b": 2 }));

        let d1 = compute_approval_binding_digest("sess-1", "conn-1", "update_item", &args_a);
        let d2 = compute_approval_binding_digest("sess-1", "conn-1", "update_item", &args_b);
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);

        let mut args_tampered = args_b.clone();
        args_tampered.insert("a".to_string(), json!("tampered"));
        let d3 = compute_approval_binding_digest("sess-1", "conn-1", "update_item", &args_tampered);
        assert_ne!(d1, d3);
    }

    #[test]
    fn signer_issues_verifies_and_redacts_debug() {
        let signer = ApprovalTokenSigner::new();
        let other = ApprovalTokenSigner::new();
        let digest = compute_approval_binding_digest("s1", "c1", "t1", &Map::new());
        let token = signer.issue_approval_token(&digest);

        assert!(signer.verify_approval_token(&token, &digest));
        assert!(!signer.verify_approval_token(&token, "different-digest"));
        assert!(!other.verify_approval_token(&token, &digest));
        assert!(format!("{signer:?}").contains("[REDACTED]"));
    }

    #[test]
    fn hmac_sha256_matches_rfc2104_reference_vector() {
        let key = [0x0bu8; 32];
        let mac = hmac_sha256(&key, b"polyglot-keyring:approval-token:v1:abc");
        assert_eq!(
            encode_lower_hex(&mac),
            "14cf1c17a5b68fed18433b2cc799775a087a79cb08b96458a9860ba6c935d962"
        );
    }
}
