//! Unified two-plane `KeyringGateway` facade (assembled in Wave 2.0 after Wave 1 tracks land).
//!
//! - **Upstream callers:** `keyring-daemon`, `keyring-ffi`, and end-to-end integration tests.
//! - **Downstream callees:** `vault`, `oauth`, `mcp`, `catalog`, `gate`.

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::protocol::{WireRequest, WireResponse};

/// Placeholder gateway configuration validator until Wave 2.0 assembly wires all Wave 1 subsystems.
pub fn validate_wire_version(req: &WireRequest) -> KeyringResult<()> {
    if req.version != crate::KEYRING_PROTOCOL_VERSION {
        return Err(KeyringError::InvalidRequest(format!(
            "unsupported wire protocol version: expected {}, got {}",
            crate::KEYRING_PROTOCOL_VERSION,
            req.version
        )));
    }
    Ok(())
}

/// Validates baseline [`KeyringConfig`] bounds (invoked by `polyglot-keyring --check`).
pub fn validate_config(config: &KeyringConfig) -> KeyringResult<()> {
    if config.http_timeout.is_zero() {
        return Err(KeyringError::InvalidRequest(
            "http_timeout must be greater than zero".to_string(),
        ));
    }
    if config.max_upstream_response_bytes == 0 {
        return Err(KeyringError::InvalidRequest(
            "max_upstream_response_bytes must be greater than zero".to_string(),
        ));
    }
    if config.default_search_limit == 0 || config.default_search_limit > config.max_search_limit {
        return Err(KeyringError::InvalidRequest(
            "default_search_limit must be in 1..=max_search_limit".to_string(),
        ));
    }
    Ok(())
}

/// Placeholder envelope echo helper for Wave 0 contract checks.
pub fn unsupported_op_response(req: &WireRequest) -> WireResponse {
    let err = KeyringError::NotImplemented(format!("{:?}:{}", req.plane, req.op));
    WireResponse::err(req.id.clone(), &err)
}
