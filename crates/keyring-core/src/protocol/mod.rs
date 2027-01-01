//! Authoritative wire protocol types for `polyglot-keyring` (`ADR 0001`).
//!
//! Enforces `#![deny(missing_docs)]` so every public type, field, and variant documents its
//! origin, single authoritative writer, and invariant.
//!
//! - **Upstream callers:** `gateway`, `vault`, `oauth`, `mcp`, `catalog`, `gate`,
//!   `keyring-daemon`, and `keyring-ffi`.
//! - **Downstream callees:** `serde`, `serde_json`, `chrono`, and `crate::error::ErrorCode`.

#![deny(missing_docs)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ErrorCode;

/// Authorization mode configured for an external MCP connector.
///
/// Origin: `PLG-7` / `ADR 0001`.
/// Writer: Host Control Plane (`connector.upsert`); read-only for Agent Data Plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Standard OAuth 2.1 authorization code flow with PKCE S256 and on-demand refresh.
    #[serde(rename = "oauth21")]
    OAuth21,
    /// Static API key or personal access token attached via configured HTTP header.
    ApiKey,
}

/// Two-tier write-protection policy configured per connector.
///
/// Origin: `ADR 0001` Section 4 (integrates into Polyglot's existing session approval model).
/// Writer: Host Control Plane (`connector.upsert` / `connector.set_policy`); read-only for agents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPolicy {
    /// Default policy: tools declaring `readOnlyHint == true` execute immediately; all other tools
    /// integrate with host approvals (`ApprovalRequired` unless `bypassPermissions == true` or
    /// valid `approvalToken` is supplied).
    #[default]
    Standard,
    /// Hard safety lock: rejects all non-read-only tools even when `bypassPermissions == true`.
    ReadOnly,
}

/// Hardware or OS security tier reported by the active `RootKeyProvider`.
///
/// Origin: `ADR 0001` Section 2 (fail-closed transparency for Host UI).
/// Writer: `keyring-platform` / FFI host; read-only everywhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    /// Windows CurrentUser DPAPI protection.
    WindowsDpapi,
    /// macOS Login Keychain local protection (file-based keychain for unsigned CLI/daemon;
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` enforced when codesigned App opts into
    /// Data Protection Keychain per Apple TN3137).
    MacosKeychain,
    /// Android Keystore backed by StrongBox hardware security module.
    AndroidStrongbox,
    /// Android Keystore backed by Trusted Execution Environment (TEE).
    AndroidTee,
    /// Linux D-Bus Secret Service keyring protection.
    LinuxSecretService,
    /// Ephemeral in-memory key strictly for automated tests.
    EphemeralTest,
}

/// Self-describing AEAD ciphertext envelope stored on disk.
///
/// Origin: `ADR 0001` Section 2 (unified pure-Rust AES-256-GCM + AAD format across platforms).
/// Writer: `keyring-core::vault`; read-only for stores and sync adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretEnvelope {
    /// Envelope schema version (pinned to `1`).
    pub v: u32,
    /// AEAD algorithm identifier (currently `"aes-256-gcm"`).
    pub alg: String,
    /// Identifier of the local KEK generation that encrypted this envelope (enables rotation).
    pub key_id: String,
    /// Base64-encoded 96-bit random GCM nonce.
    pub nonce_b64: String,
    /// Base64-encoded ciphertext concatenated with 128-bit GCM authentication tag.
    pub ciphertext_b64: String,
}

/// Non-secret connector configuration visible to the Host Control Plane.
///
/// Origin: `PLG-7` connector CRUD contract.
/// Writer: Host Control Plane creates/updates fields; Gateway manages `credential_epoch` and timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorConfig {
    /// Stable user-chosen connector slug/identifier (unique within the local vault).
    pub id: String,
    /// Human-readable display name shown in Desktop and Mobile management views.
    pub name: String,
    /// Canonical remote MCP Streamable HTTP endpoint URL pinned in GCM AAD.
    pub endpoint_url: String,
    /// Authentication mode (`oauth21` or `api_key`).
    pub auth_mode: AuthMode,
    /// Two-tier permission gate policy (`standard` or `read_only`).
    #[serde(default)]
    pub policy: PermissionPolicy,
    /// Custom HTTP header name used when `auth_mode == AuthMode::ApiKey` (defaults to `"Authorization"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_header_name: Option<String>,
    /// Optional value prefix prepended to the API key (defaults to `"Bearer "` when header is `"Authorization"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_prefix: Option<String>,
    /// Optional explicit OAuth scopes requested during authorization; empty uses server-advertised scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_scopes: Vec<String>,
    /// Optional pre-registered static OAuth `client_id` for servers without RFC 7591 DCR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_client_id: Option<String>,
    /// Monotonic epoch incremented whenever `endpoint_url` changes or credentials are revoked; bound into GCM AAD.
    pub credential_epoch: u64,
    /// UTC creation timestamp authored by Gateway on initial insert.
    pub created_at: DateTime<Utc>,
    /// UTC last-modification timestamp authored by Gateway on config or policy updates.
    pub updated_at: DateTime<Utc>,
}

/// Current authorization health of a connector (never contains token values).
///
/// Origin: `PLG-9` lightweight management UI status badge.
/// Writer: Gateway computes this from non-secret credential metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    /// No credential envelope is stored for the current `credential_epoch`.
    Unauthenticated,
    /// Valid API key or non-expired OAuth access token is stored.
    Authorized,
    /// OAuth access token is expired, but a refresh token is available for on-demand renewal.
    Refreshable,
    /// Prior authorization was invalidated or revoked and requires interactive re-authorization.
    NeedsReauth,
}

/// Public summary of a connector returned by `connector.list` and `connector.upsert`.
///
/// Origin: `PLG-7` / `PLG-9` Control Plane contract.
/// Writer: Gateway; strictly free of secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorSummary {
    /// Non-secret connector configuration.
    pub config: ConnectorConfig,
    /// Derived authorization state.
    pub auth_status: AuthStatus,
    /// Optional UTC access token expiry timestamp (non-secret OAuth metadata).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Number of tools currently cached in the local catalog for this connector.
    pub cached_tool_count: usize,
}

/// Vault readiness and root trust backend report returned by `vault.status`.
///
/// Origin: `ADR 0001` Section 2 fail-closed observability.
/// Writer: Gateway from active `RootKeyProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    /// Stable identifier of the active `RootKeyProvider` backend.
    pub backend_id: String,
    /// Hardware/OS security tier reported by the backend.
    pub security_level: SecurityLevel,
    /// Active local KEK generation identifier.
    pub key_id: String,
    /// Count of configured connectors in the local vault.
    pub connector_count: usize,
}

/// Request payload for `connector.upsert` on the Host Control Plane.
///
/// Origin: `PLG-7` connector CRUD contract.
/// Writer: Host Control Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertConnectorRequest {
    /// Stable connector identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Remote MCP Streamable HTTP endpoint URL.
    pub endpoint_url: String,
    /// Authentication mode.
    pub auth_mode: AuthMode,
    /// Permission policy (defaults to `PermissionPolicy::Standard`).
    #[serde(default)]
    pub policy: PermissionPolicy,
    /// Optional custom header name for API key mode.
    #[serde(default)]
    pub api_key_header_name: Option<String>,
    /// Optional header value prefix for API key mode.
    #[serde(default)]
    pub api_key_prefix: Option<String>,
    /// Optional explicit OAuth scopes.
    #[serde(default)]
    pub oauth_scopes: Vec<String>,
    /// Optional static OAuth client ID.
    #[serde(default)]
    pub static_client_id: Option<String>,
}

/// Outcome of `connector.upsert`, signaling whether an endpoint URL change invalidated old credentials.
///
/// Origin: `PLG-7` endpoint-pinning invariant.
/// Writer: Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertConnectorResult {
    /// Updated connector summary.
    pub connector: ConnectorSummary,
    /// `true` when `endpoint_url` changed and prior credentials were automatically invalidated.
    pub credentials_invalidated: bool,
}

/// Request payload for `connector.set_api_key` on the Host Control Plane.
///
/// Origin: `PLG-9` dedicated UI modal for API key entry.
/// Writer: Host UI Control Plane only; never echoed back.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetApiKeyRequest {
    /// Target connector identifier.
    pub connector_id: String,
    /// Plaintext API key (never formatted in `Debug` or returned on wire).
    pub api_key: String,
}

impl std::fmt::Debug for SetApiKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetApiKeyRequest")
            .field("connector_id", &self.connector_id)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

/// Result returned by `connector.start_oauth` so Desktop/Mobile can open the system browser or Custom Tab.
///
/// Origin: `PLG-7` loopback OAuth 2.1 flow.
/// Writer: Gateway OAuth engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStartResult {
    /// Target connector identifier.
    pub connector_id: String,
    /// Full authorization URL (with PKCE `S256` challenge, `state`, and RFC 8707 `resource`) to open in browser.
    pub authorize_url: String,
    /// Ephemeral local loopback redirect URI (`http://127.0.0.1:<port>/callback`) listening for the callback.
    pub redirect_uri: String,
    /// Opaque CSRF `state` token correlating the pending authorization transaction.
    pub state: String,
}

/// Payload for `connector.complete_oauth_callback` (mobile Custom Tabs / manual fallback completion).
///
/// Origin: `PLG-7` Android Chrome Custom Tabs fallback.
/// Writer: Host Control Plane.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteOAuthCallbackRequest {
    /// Opaque `state` returned from `start_oauth`.
    pub state: String,
    /// Authorization `code` received from the authorization server redirect.
    pub code: String,
    /// Optional RFC 9207 `iss` query parameter returned on the callback URL.
    #[serde(default)]
    pub iss: Option<String>,
}

impl std::fmt::Debug for CompleteOAuthCallbackRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompleteOAuthCallbackRequest")
            .field("state", &self.state)
            .field("code", &"[REDACTED]")
            .field("iss", &self.iss)
            .finish()
    }
}

/// Honest outcome of `connector.revoke` reporting both local destruction and remote RFC 7009 revocation.
///
/// Origin: `PLG-7` true revocation invariant.
/// Writer: Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeOutcome {
    /// Connector identifier whose credentials were revoked.
    pub connector_id: String,
    /// Always `true` once local ciphertext and tool catalog cache have been atomically destroyed.
    pub local_cleared: bool,
    /// `true` if the upstream RFC 7009 `revocation_endpoint` accepted the revocation request.
    pub remote_revoked: bool,
    /// Optional non-secret diagnostic note when `remote_revoked` is `false` (e.g., server offline or no revocation endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_note: Option<String>,
}

/// Audit and permission context forwarded by `polyglot-acpd` on every Agent Data Plane call (`PLG-8`).
///
/// Origin: `PLG-8` / `ADR 0001` Section 4.
/// Writer: `polyglot-acpd` / Host runtime; read-only for Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerContext {
    /// Originating Polyglot node/device identifier.
    pub node_id: String,
    /// Originating Polyglot session identifier.
    pub session_id: String,
    /// Optional ACP agent provider identifier (e.g., `"claude"`, `"codex"`, `"agy"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    /// Whether the calling session has `bypassPermissions` enabled.
    #[serde(default)]
    pub bypass_permissions: bool,
    /// Optional one-time approval token issued by the host after the user approves an `ApprovalChallenge`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
}

/// MCP tool annotations subset consumed by the two-tier permission gate.
///
/// Origin: MCP 2025-06-18 `ToolAnnotations` specification.
/// Writer: Upstream MCP server; cached read-only by Gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    /// When `true`, the tool does not modify external state and passes the gate without approval.
    #[serde(default)]
    pub read_only_hint: Option<bool>,
    /// When `true`, the tool may perform destructive updates (surfaced in approval prompts).
    #[serde(default)]
    pub destructive_hint: Option<bool>,
    /// When `true`, calling the tool repeatedly with the same arguments has no extra side effect.
    #[serde(default)]
    pub idempotent_hint: Option<bool>,
    /// When `true`, the tool may interact with an open world beyond the connector's immediate scope.
    #[serde(default)]
    pub open_world_hint: Option<bool>,
}

/// Compact external tool descriptor cached locally and returned by `external_mcp.search`.
///
/// Origin: `PLG-8` on-demand tool discovery contract.
/// Writer: Gateway catalog synced from upstream `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    /// Owning connector identifier.
    pub connector_id: String,
    /// Owning connector display name.
    pub connector_name: String,
    /// Upstream MCP tool name.
    pub name: String,
    /// Optional concise tool description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// JSON Schema for tool input arguments.
    pub input_schema: Value,
    /// Optional MCP tool behavior hints used by the permission gate.
    #[serde(default)]
    pub annotations: ToolAnnotations,
}

/// Request payload for `external_mcp.search` on the Agent Data Plane.
///
/// Origin: `PLG-8` on-demand external tool search.
/// Writer: Agent Data Plane via `polyglot-acpd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchToolsRequest {
    /// Originating node/session audit context.
    pub caller: CallerContext,
    /// Optional free-text search query matched across tool name, description, and connector name.
    #[serde(default)]
    pub query: Option<String>,
    /// Optional filter restricting results to a single connector identifier.
    #[serde(default)]
    pub connector_id: Option<String>,
    /// When `true`, returns only tools explicitly annotated with `readOnlyHint == true`.
    #[serde(default)]
    pub read_only_only: bool,
    /// Optional cap on returned tool descriptors (clamped by `KeyringConfig::max_search_limit`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Response payload for `external_mcp.search`.
///
/// Origin: `PLG-8`.
/// Writer: Gateway catalog engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchToolsResponse {
    /// Ranked matching tool descriptors.
    pub tools: Vec<ToolDescriptor>,
    /// Total number of matches prior to `limit` truncation.
    pub total_matched: usize,
    /// Connector identifiers that matched the filter but require interactive authorization first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors_needing_auth: Vec<String>,
}

/// Request payload for `external_mcp.call` on the Agent Data Plane.
///
/// Origin: `PLG-8` last-hop external tool invocation.
/// Writer: Agent Data Plane via `polyglot-acpd`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolRequest {
    /// Originating node/session audit and approval context.
    pub caller: CallerContext,
    /// Target connector identifier.
    pub connector_id: String,
    /// Target upstream MCP tool name.
    pub tool_name: String,
    /// JSON object of tool arguments forwarded to upstream `tools/call`.
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// Structured approval challenge returned when a non-read-only tool requires human confirmation.
///
/// Origin: `ADR 0001` Section 4 (integrates into Polyglot's existing approval card flow).
/// Writer: Gateway permission gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalChallenge {
    /// Target connector identifier.
    pub connector_id: String,
    /// Target tool name.
    pub tool_name: String,
    /// Whether the upstream tool explicitly flagged `destructiveHint == true`.
    pub destructive: bool,
    /// Human-readable summary suitable for the Polyglot approval card.
    pub summary: String,
    /// Deterministic binding digest tying approval to `(sessionId, connectorId, toolName, arguments)`.
    pub binding_digest: String,
}

/// Outcome of `external_mcp.call` returned on the Agent Data Plane.
///
/// Origin: `PLG-8` / `ADR 0001`.
/// Writer: Gateway.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CallToolOutcome {
    /// Tool executed upstream and returned sanitized MCP content blocks.
    Completed {
        /// MCP `content` array returned by the upstream server.
        content: Vec<Value>,
        /// Optional MCP `structuredContent` payload.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        structured_content: Option<Value>,
        /// Whether the upstream MCP server marked the tool result `isError: true`.
        #[serde(default)]
        is_error: bool,
    },
    /// Tool execution was paused pending human approval in the host UI.
    ApprovalRequired {
        /// Challenge details for rendering the Polyglot approval card.
        challenge: ApprovalChallenge,
    },
}

/// Top-level wire request envelope matching `spec/keyring-protocol-v1.schema.json`.
///
/// Origin: `spec/keyring-protocol-v1.schema.json`.
/// Writer: Daemon / FFI caller.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireRequest {
    /// Wire protocol version (must be `1`).
    pub version: u32,
    /// Optional request correlation identifier echoed in [`WireResponse`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Target authorization plane (`"control"` or `"data"`).
    pub plane: RpcPlane,
    /// Operation name within the plane.
    pub op: String,
    /// Operation-specific JSON object payload.
    pub payload: Value,
}

/// Strict authorization plane selector enforced at every RPC entrypoint.
///
/// Origin: `ADR 0001` Section 4 two-plane isolation.
/// Writer: Caller / transport binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPlane {
    /// Host UI only: connector CRUD, OAuth authorization, API key entry, policy changes, revocation.
    Control,
    /// Agent-accessible via `polyglot-acpd`: external tool search and last-hop tool call.
    Data,
}

/// Top-level wire response envelope returned by Daemon and FFI entrypoints.
///
/// Origin: `spec/keyring-protocol-v1.schema.json`.
/// Writer: Gateway transport adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireResponse {
    /// Wire protocol version (pinned to `1`).
    pub version: u32,
    /// Echoed request correlation identifier when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `true` when the operation succeeded.
    pub ok: bool,
    /// Operation result payload when `ok == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error payload when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
}

/// Structured secret-safe wire error object.
///
/// Origin: `ADR 0001` zero-exposure invariant.
/// Writer: Gateway transport adapter from [`crate::error::KeyringError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireError {
    /// Stable machine-readable error code.
    pub code: ErrorCode,
    /// Non-secret diagnostic message.
    pub message: String,
}

impl WireResponse {
    /// Constructs a successful [`WireResponse`] envelope.
    pub fn ok(id: Option<String>, result: Value) -> Self {
        Self {
            version: crate::KEYRING_PROTOCOL_VERSION,
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// Constructs an error [`WireResponse`] envelope from a [`crate::error::KeyringError`].
    pub fn err(id: Option<String>, err: &crate::error::KeyringError) -> Self {
        Self {
            version: crate::KEYRING_PROTOCOL_VERSION,
            id,
            ok: false,
            result: None,
            error: Some(WireError {
                code: err.code(),
                message: err.to_string(),
            }),
        }
    }
}
