//! Secret-safe error hierarchy for `polyglot-keyring`.
//!
//! Origin: `ADR 0001` zero-exposure invariant.
//! Purpose / invariant: Every variant maps cleanly to a stable machine-readable [`ErrorCode`]
//! without ever embedding plaintext access tokens, refresh tokens, API keys, or client secrets.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable wire error codes returned across Control Plane, Data Plane, Daemon, and FFI boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Request failed schema, URL, or input validation.
    InvalidRequest,
    /// Requested connector identifier does not exist.
    ConnectorNotFound,
    /// Requested tool identifier was not found in the connector catalog.
    ToolNotFound,
    /// RootKeyProvider is unavailable or locked (fail-closed; never falls back to plaintext).
    VaultUnavailable,
    /// Envelope decryption or GCM AAD verification failed (e.g., tampered ciphertext or endpoint mismatch).
    VaultCryptoError,
    /// Atomic store I/O failed.
    VaultStorageError,
    /// Connector has no valid credentials or requires interactive re-authorization.
    AuthRequired,
    /// OAuth 2.1 discovery, registration, callback, refresh, or revocation failed.
    OAuthError,
    /// Tool execution was denied by the connector's `read_only` policy lock.
    PolicyDenied,
    /// Tool execution requires explicit human approval under `standard` policy.
    ApprovalRequired,
    /// Upstream MCP server returned a transport, HTTP, SSE, or JSON-RPC failure.
    UpstreamError,
    /// Endpoint URL violated HTTPS or redirect safety rules.
    UnsafeEndpoint,
    /// Requested operation is not permitted on the invoked plane.
    PlaneForbidden,
    /// Feature or component is not yet initialized/wired.
    NotImplemented,
}

/// Primary result alias for `keyring-core`.
pub type KeyringResult<T> = Result<T, KeyringError>;

/// Secret-safe error type returned by all `keyring-core` subsystems.
#[derive(Debug, Error)]
pub enum KeyringError {
    /// Input or wire validation error.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Unknown connector ID.
    #[error("connector not found: {0}")]
    ConnectorNotFound(String),

    /// Unknown tool name.
    #[error("tool not found: {connector_id}/{tool_name}")]
    ToolNotFound {
        /// Owning connector identifier.
        connector_id: String,
        /// Requested tool name.
        tool_name: String,
    },

    /// Root trust provider unavailable (fail-closed).
    #[error("vault unavailable: {0}")]
    VaultUnavailable(String),

    /// AEAD seal/unseal or AAD verification failure.
    #[error("vault crypto error: {0}")]
    VaultCrypto(String),

    /// Persistent store I/O error.
    #[error("vault storage error: {0}")]
    VaultStorage(String),

    /// Connector lacks valid credentials or needs interactive authorization.
    #[error("authorization required for connector '{connector_id}': {reason}")]
    AuthRequired {
        /// Connector requiring authorization.
        connector_id: String,
        /// Non-secret reason suitable for UI display.
        reason: String,
    },

    /// OAuth 2.1 protocol error (never includes token literals).
    #[error("oauth error: {0}")]
    OAuth(String),

    /// Hard policy denial (e.g., write tool invoked while connector is locked `read_only`).
    #[error("policy denied: {0}")]
    PolicyDenied(String),

    /// Endpoint URL failed security validation (non-HTTPS, credentials in URL, unsafe redirect).
    #[error("unsafe endpoint: {0}")]
    UnsafeEndpoint(String),

    /// Upstream remote MCP error.
    #[error("upstream mcp error: {0}")]
    Upstream(String),

    /// Attempted to call a Control Plane operation from Data Plane or vice versa.
    #[error("plane forbidden: {0}")]
    PlaneForbidden(String),

    /// Unimplemented placeholder error.
    #[error("not implemented: {0}")]
    NotImplemented(String),
}

impl KeyringError {
    /// Returns the stable machine-readable [`ErrorCode`] for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidRequest(_) => ErrorCode::InvalidRequest,
            Self::ConnectorNotFound(_) => ErrorCode::ConnectorNotFound,
            Self::ToolNotFound { .. } => ErrorCode::ToolNotFound,
            Self::VaultUnavailable(_) => ErrorCode::VaultUnavailable,
            Self::VaultCrypto(_) => ErrorCode::VaultCryptoError,
            Self::VaultStorage(_) => ErrorCode::VaultStorageError,
            Self::AuthRequired { .. } => ErrorCode::AuthRequired,
            Self::OAuth(_) => ErrorCode::OAuthError,
            Self::PolicyDenied(_) => ErrorCode::PolicyDenied,
            Self::UnsafeEndpoint(_) => ErrorCode::UnsafeEndpoint,
            Self::Upstream(_) => ErrorCode::UpstreamError,
            Self::PlaneForbidden(_) => ErrorCode::PlaneForbidden,
            Self::NotImplemented(_) => ErrorCode::NotImplemented,
        }
    }
}
