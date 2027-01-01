//! Unified two-plane [`KeyringGateway`] facade assembling `vault`, `oauth`, `mcp`, `catalog`,
//! and `gate` (`ADR 0001`).
//!
//! Security invariants enforced at this orchestration layer:
//! - **Strict plane isolation:** Host Control Plane operations (`vault.*`, `connector.*`,
//!   `approval.issue`) are rejected with `ErrorCode::PlaneForbidden` if invoked on the Agent Data
//!   Plane; Data Plane admits only `external_mcp.search` and `external_mcp.call`.
//! - **Encrypted OAuth routing only:** Token refresh and RFC 7009 revocation read
//!   `token_endpoint`, `revocation_endpoint`, `issuer`, `client_id`, `client_secret`,
//!   `token_endpoint_auth_method`, and `resource` exclusively from decrypted
//!   [`SecretPayload::OAuthTokens`].
//! - **Epoch-guarded installation & refresh:** Both fresh/re-login OAuth installation
//!   (`install_secret_if_epoch`, which advances `credential_epoch`) and on-demand refresh commits
//!   (`store_secret_if_epoch`) verify `expected_epoch` inside `.vault.lock`.
//! - **Zero silent credential destruction on transient errors:** Only `ErrorCode::AuthRequired`
//!   marks a connector `needs_reauth`; retryable `ErrorCode::OAuthError` preserves valid logins.
//!
//! - **Upstream callers:** `keyring-daemon`, `keyring-ffi`, and end-to-end integration tests.
//! - **Downstream callees:** `vault`, `oauth`, `mcp`, `catalog`, `gate`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::catalog::search_catalog;
use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::gate::{evaluate_tool_call, ApprovalTokenSigner, GateOutcome};
use crate::mcp::{AuthHeader, McpCallError, StreamableHttpMcpClient};
use crate::oauth::{
    build_authorization_url, build_oauth_http_client, discover_oauth_metadata,
    exchange_authorization_code, generate_oauth_state, register_dynamic_client,
    revoke_remote_tokens_with_params, AuthorizationCodeExchangeParams, AuthorizationRequestParams,
    LoopbackCallbackHandle, ManualCallbackSubmitter, PkceChallenge, RefreshContext, RefreshTrigger,
    RefreshableCredential, RegisteredOAuthClient, RevokeTokensParams, SingleFlightRefresher,
};
use crate::protocol::{
    AuthMode, AuthStatus, CallToolOutcome, CallToolRequest, CompleteOAuthCallbackRequest,
    ConnectorConfig, ConnectorSummary, OAuthStartResult, PermissionPolicy, RevokeOutcome, RpcPlane,
    SearchToolsRequest, SearchToolsResponse, SetApiKeyRequest, ToolDescriptor,
    UpsertConnectorRequest, UpsertConnectorResult, VaultStatus, WireError, WireRequest,
    WireResponse,
};
use crate::vault::{CredentialMetadata, RootKeyProvider, SecretPayload, VaultManager, VaultStore};

/// Maximum number of issued-but-unused one-time approval tokens retained in memory.
///
/// Rationale: Bounds per-process memory under long-lived daemon sessions if callers repeatedly
/// request approvals without consuming them. Evicting the oldest *unused* token expires stale
/// unconsumed challenges and NEVER revives an already-consumed token.
const MAX_PENDING_APPROVAL_TOKENS: usize = 4096;

/// Maximum number of finalized (completed or failed) OAuth transaction results retained in memory.
///
/// Rationale: Allows Host Control Plane callers (`wait_oauth_completion` / `connector.oauth_status`)
/// to observe terminal authorization outcomes even after the callback finishes, fails, or times out,
/// while bounding per-process memory with FIFO eviction in long-running daemon sessions.
const MAX_RETAINED_OAUTH_RESULTS: usize = 64;

/// Lifecycle status of an OAuth 2.1 authorization transaction identified by its `state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthFlowStatus {
    /// Browser authorization callback or token exchange is still in progress.
    Pending,
    /// Authorization succeeded and encrypted tokens were persisted in the vault.
    Completed,
    /// Authorization failed, was rejected (e.g., epoch changed), or timed out.
    Failed,
}

/// Terminal or in-flight status report returned by [`KeyringGateway::oauth_status`] and the
/// `connector.oauth_status` Control Plane operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStatusResult {
    /// Opaque CSRF `state` token identifying the OAuth transaction.
    pub state: String,
    /// Target connector identifier.
    pub connector_id: String,
    /// Current transaction lifecycle state (`pending`, `completed`, or `failed`).
    pub status: OAuthFlowStatus,
    /// Updated secret-free connector summary when `status == OAuthFlowStatus::Completed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector: Option<ConnectorSummary>,
    /// Secret-safe error code and diagnostic message when `status == OAuthFlowStatus::Failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<WireError>,
}

/// Result returned by [`KeyringGateway::delete_connector`] combining local removal with honest
/// remote RFC 7009 revocation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteConnectorResult {
    /// Target connector identifier.
    pub connector_id: String,
    /// `true` if the connector existed and was deleted locally.
    pub deleted: bool,
    /// `true` if upstream RFC 7009 revocation succeeded prior to local deletion.
    pub remote_revoked: bool,
    /// Non-secret diagnostic explaining remote revocation outcome when `remote_revoked == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_note: Option<String>,
}

/// Bounded set of issued, not-yet-consumed one-time approval tokens.
///
/// Consuming a token removes it immediately, guaranteeing single-use enforcement with zero risk
/// of reviving spent tokens under cache pressure.
#[derive(Default)]
struct PendingApprovalStore {
    tokens: HashSet<String>,
    fifo: VecDeque<String>,
}

impl PendingApprovalStore {
    fn insert(&mut self, token: String) {
        if self.tokens.insert(token.clone()) {
            self.fifo.push_back(token);
            while self.tokens.len() > MAX_PENDING_APPROVAL_TOKENS {
                if let Some(oldest) = self.fifo.pop_front() {
                    self.tokens.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn consume(&mut self, token: &str) -> bool {
        let removed = self.tokens.remove(token);
        if removed && self.fifo.len() > self.tokens.len().saturating_mul(2).max(64) {
            self.fifo.retain(|t| self.tokens.contains(t));
        }
        removed
    }

    fn clear(&mut self) {
        self.tokens.clear();
        self.fifo.clear();
    }
}

/// Exhaustive set of Host Control Plane RPC operations (single source of truth shared between
/// runtime dispatch and schema contract parity tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPlaneOp {
    /// Query root trust backend status and connector count (`vault.status`).
    VaultStatus,
    /// List configured connectors as secret-free summaries (`connector.list`).
    ConnectorList,
    /// Insert or update a connector definition (`connector.upsert`).
    ConnectorUpsert,
    /// Revoke and delete a connector (`connector.delete`).
    ConnectorDelete,
    /// Update a connector's permission policy (`connector.set_policy`).
    ConnectorSetPolicy,
    /// Encrypt and install an API key (`connector.set_api_key`).
    ConnectorSetApiKey,
    /// Initiate an interactive OAuth 2.1 authorization flow (`connector.start_oauth`).
    ConnectorStartOAuth,
    /// Query pending or retained terminal OAuth status (`connector.oauth_status`).
    ConnectorOAuthStatus,
    /// Deliver an out-of-band OAuth authorization callback (`connector.complete_oauth_callback`).
    ConnectorCompleteOAuthCallback,
    /// Clear local credentials and perform RFC 7009 revocation (`connector.revoke`).
    ConnectorRevoke,
    /// Synchronize a connector's cached tool catalog (`connector.sync_catalog`).
    ConnectorSyncCatalog,
    /// Issue a one-time HMAC approval token bound to a challenge digest (`approval.issue`).
    ApprovalIssue,
}

impl ControlPlaneOp {
    /// Exhaustive list of all Host Control Plane operations.
    pub const ALL: &'static [Self] = &[
        Self::VaultStatus,
        Self::ConnectorList,
        Self::ConnectorUpsert,
        Self::ConnectorDelete,
        Self::ConnectorSetPolicy,
        Self::ConnectorSetApiKey,
        Self::ConnectorStartOAuth,
        Self::ConnectorOAuthStatus,
        Self::ConnectorCompleteOAuthCallback,
        Self::ConnectorRevoke,
        Self::ConnectorSyncCatalog,
        Self::ApprovalIssue,
    ];

    /// Returns the canonical wire `op` string for this Host Control Plane operation.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::VaultStatus => "vault.status",
            Self::ConnectorList => "connector.list",
            Self::ConnectorUpsert => "connector.upsert",
            Self::ConnectorDelete => "connector.delete",
            Self::ConnectorSetPolicy => "connector.set_policy",
            Self::ConnectorSetApiKey => "connector.set_api_key",
            Self::ConnectorStartOAuth => "connector.start_oauth",
            Self::ConnectorOAuthStatus => "connector.oauth_status",
            Self::ConnectorCompleteOAuthCallback => "connector.complete_oauth_callback",
            Self::ConnectorRevoke => "connector.revoke",
            Self::ConnectorSyncCatalog => "connector.sync_catalog",
            Self::ApprovalIssue => "approval.issue",
        }
    }

    /// Returns all canonical wire `op` strings accepted on the Host Control Plane.
    pub fn all_wire_names() -> Vec<&'static str> {
        Self::ALL.iter().map(|op| op.wire_name()).collect()
    }

    /// Parses a wire `op` string into a [`ControlPlaneOp`].
    pub fn parse(op: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.wire_name() == op)
    }
}

/// Exhaustive set of Agent Data Plane RPC operations (single source of truth shared between
/// runtime dispatch and schema contract parity tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPlaneOp {
    /// Search cached external MCP tool descriptors (`external_mcp.search`).
    ExternalMcpSearch,
    /// Invoke an external MCP tool through the permission gate (`external_mcp.call`).
    ExternalMcpCall,
}

impl DataPlaneOp {
    /// Exhaustive list of all Agent Data Plane operations.
    pub const ALL: &'static [Self] = &[Self::ExternalMcpSearch, Self::ExternalMcpCall];

    /// Returns the canonical wire `op` string for this Agent Data Plane operation.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::ExternalMcpSearch => "external_mcp.search",
            Self::ExternalMcpCall => "external_mcp.call",
        }
    }

    /// Returns all canonical wire `op` strings accepted on the Agent Data Plane.
    pub fn all_wire_names() -> Vec<&'static str> {
        Self::ALL.iter().map(|op| op.wire_name()).collect()
    }

    /// Parses a wire `op` string into a [`DataPlaneOp`].
    pub fn parse(op: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.wire_name() == op)
    }
}

/// Validates wire protocol version equality against [`crate::KEYRING_PROTOCOL_VERSION`].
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

#[derive(Clone)]
struct PendingOAuthError {
    kind: PendingOAuthErrorKind,
    message: String,
    connector_id: Option<String>,
}

#[derive(Clone, Copy)]
enum PendingOAuthErrorKind {
    AuthRequired,
    OAuth,
    VaultUnavailable,
    VaultCrypto,
    VaultStorage,
    UnsafeEndpoint,
    InvalidRequest,
}

impl PendingOAuthError {
    fn from_keyring(err: KeyringError) -> Self {
        match err {
            KeyringError::AuthRequired {
                connector_id,
                reason,
            } => Self {
                kind: PendingOAuthErrorKind::AuthRequired,
                message: reason,
                connector_id: Some(connector_id),
            },
            KeyringError::OAuth(m) => Self {
                kind: PendingOAuthErrorKind::OAuth,
                message: m,
                connector_id: None,
            },
            KeyringError::VaultUnavailable(m) => Self {
                kind: PendingOAuthErrorKind::VaultUnavailable,
                message: m,
                connector_id: None,
            },
            KeyringError::VaultCrypto(m) => Self {
                kind: PendingOAuthErrorKind::VaultCrypto,
                message: m,
                connector_id: None,
            },
            KeyringError::VaultStorage(m) => Self {
                kind: PendingOAuthErrorKind::VaultStorage,
                message: m,
                connector_id: None,
            },
            KeyringError::UnsafeEndpoint(m) => Self {
                kind: PendingOAuthErrorKind::UnsafeEndpoint,
                message: m,
                connector_id: None,
            },
            KeyringError::InvalidRequest(m) => Self {
                kind: PendingOAuthErrorKind::InvalidRequest,
                message: m,
                connector_id: None,
            },
            other => Self {
                kind: PendingOAuthErrorKind::OAuth,
                message: other.to_string(),
                connector_id: None,
            },
        }
    }

    fn into_keyring(self) -> KeyringError {
        match self.kind {
            PendingOAuthErrorKind::AuthRequired => KeyringError::AuthRequired {
                connector_id: self.connector_id.unwrap_or_default(),
                reason: self.message,
            },
            PendingOAuthErrorKind::OAuth => KeyringError::OAuth(self.message),
            PendingOAuthErrorKind::VaultUnavailable => KeyringError::VaultUnavailable(self.message),
            PendingOAuthErrorKind::VaultCrypto => KeyringError::VaultCrypto(self.message),
            PendingOAuthErrorKind::VaultStorage => KeyringError::VaultStorage(self.message),
            PendingOAuthErrorKind::UnsafeEndpoint => KeyringError::UnsafeEndpoint(self.message),
            PendingOAuthErrorKind::InvalidRequest => KeyringError::InvalidRequest(self.message),
        }
    }
}

type PendingCompletionValue = Option<Result<ConnectorSummary, PendingOAuthError>>;

struct PendingOAuthEntry {
    connector_id: String,
    manual_submitter: ManualCallbackSubmitter,
    completion_rx: watch::Receiver<PendingCompletionValue>,
}

struct FinishedOAuthEntry {
    connector_id: String,
    outcome: Result<ConnectorSummary, PendingOAuthError>,
}

#[derive(Default)]
struct OAuthFlowStore {
    active: HashMap<String, PendingOAuthEntry>,
    finished: HashMap<String, FinishedOAuthEntry>,
    finished_fifo: VecDeque<String>,
}

impl OAuthFlowStore {
    fn insert_active(&mut self, state: String, entry: PendingOAuthEntry) {
        self.active.insert(state, entry);
    }

    fn record_finished(
        &mut self,
        state: String,
        connector_id: String,
        outcome: Result<ConnectorSummary, PendingOAuthError>,
    ) {
        self.active.remove(&state);
        let is_new = self
            .finished
            .insert(
                state.clone(),
                FinishedOAuthEntry {
                    connector_id,
                    outcome,
                },
            )
            .is_none();
        if is_new {
            self.finished_fifo.push_back(state);
            while self.finished.len() > MAX_RETAINED_OAUTH_RESULTS {
                if let Some(oldest) = self.finished_fifo.pop_front() {
                    self.finished.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }
}

/// Unified two-plane local external MCP credential isolation gateway.
pub struct KeyringGateway {
    vault: Arc<VaultManager>,
    config: KeyringConfig,
    oauth_http: reqwest::Client,
    mcp_client: StreamableHttpMcpClient,
    refresher: Arc<SingleFlightRefresher>,
    approval_signer: ApprovalTokenSigner,
    oauth_flows: Arc<StdMutex<OAuthFlowStore>>,
    pending_approvals: Arc<StdMutex<PendingApprovalStore>>,
}

impl std::fmt::Debug for KeyringGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringGateway")
            .field("vault", &self.vault)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl KeyringGateway {
    /// Constructs a new [`KeyringGateway`] backed by `root_key_provider` and `store`.
    pub fn new(
        root_key_provider: Arc<dyn RootKeyProvider>,
        store: Arc<dyn VaultStore>,
        config: KeyringConfig,
    ) -> KeyringResult<Self> {
        validate_config(&config)?;
        let oauth_http = build_oauth_http_client(&config)?;
        let mcp_client = StreamableHttpMcpClient::new(config.clone())?;
        let vault = Arc::new(VaultManager::new(root_key_provider, store, config.clone()));
        Ok(Self {
            vault,
            config,
            oauth_http,
            mcp_client,
            refresher: Arc::new(SingleFlightRefresher::new()),
            approval_signer: ApprovalTokenSigner::new(),
            oauth_flows: Arc::new(StdMutex::new(OAuthFlowStore::default())),
            pending_approvals: Arc::new(StdMutex::new(PendingApprovalStore::default())),
        })
    }

    /// Returns the active [`KeyringConfig`].
    pub fn config(&self) -> &KeyringConfig {
        &self.config
    }

    /// Returns a reference to the underlying [`VaultManager`].
    pub fn vault(&self) -> &VaultManager {
        self.vault.as_ref()
    }

    /// Issues an HMAC-authenticated one-time approval token bound to `binding_digest` (Host
    /// Control Plane only, invoked after the user approves an `ApprovalChallenge` card).
    ///
    /// Registers the token in the bounded pending-approval store so it can be consumed at most
    /// once and can never be revived after consumption.
    pub fn issue_approval_token(&self, binding_digest: &str) -> String {
        let token = self.approval_signer.issue_approval_token(binding_digest);
        if let Ok(mut pending) = self.pending_approvals.lock() {
            pending.insert(token.clone());
        }
        token
    }

    // -------------------------------------------------------------------------
    // Host Control Plane operations
    // -------------------------------------------------------------------------

    /// Reports root key backend status, security tier, KEK fingerprint ID, and connector count.
    pub fn vault_status(&self) -> KeyringResult<VaultStatus> {
        self.vault.vault_status()
    }

    /// Lists all configured connectors as secret-free summaries.
    pub fn list_connectors(&self) -> KeyringResult<Vec<ConnectorSummary>> {
        self.vault.list_connectors()
    }

    /// Creates or updates a connector definition. Changing `endpoint_url` or `auth_mode`
    /// automatically advances `credential_epoch`, invalidates prior credentials/catalog, clears
    /// unconsumed approval tokens, and evicts cached MCP sessions for the prior endpoint.
    pub fn upsert_connector(
        &self,
        req: UpsertConnectorRequest,
    ) -> KeyringResult<UpsertConnectorResult> {
        let prior_endpoint = self
            .vault
            .get_connector(&req.id)
            .ok()
            .map(|r| r.config.endpoint_url);
        let result = self.vault.upsert_connector(req)?;
        if result.credentials_invalidated {
            self.clear_pending_approvals();
            if let Some(old_ep) = prior_endpoint {
                self.mcp_client.clear_sessions_for_endpoint(&old_ep);
            }
        }
        Ok(result)
    }

    /// Deletes a connector after first attempting RFC 7009 remote token revocation (and atomic
    /// local credential destruction), then performing an epoch-guarded CAS delete so a concurrent
    /// reconfiguration or re-login during the network revocation call is never accidentally deleted.
    pub async fn delete_connector(
        &self,
        connector_id: &str,
    ) -> KeyringResult<DeleteConnectorResult> {
        let existing_endpoint = match self.vault.get_connector(connector_id) {
            Ok(rec) => rec.config.endpoint_url,
            Err(KeyringError::ConnectorNotFound(_)) => {
                return Ok(DeleteConnectorResult {
                    connector_id: connector_id.to_string(),
                    deleted: false,
                    remote_revoked: false,
                    remote_note: None,
                });
            }
            Err(err) => return Err(err),
        };

        let (revoke_outcome, post_revoke_epoch) =
            self.revoke_connector_with_epoch(connector_id).await?;
        let deleted = self
            .vault
            .delete_connector_if_epoch(connector_id, post_revoke_epoch)?;
        if deleted {
            self.clear_pending_approvals();
            self.mcp_client
                .clear_sessions_for_endpoint(&existing_endpoint);
        }

        Ok(DeleteConnectorResult {
            connector_id: connector_id.to_string(),
            deleted,
            remote_revoked: revoke_outcome.remote_revoked,
            remote_note: revoke_outcome.remote_note,
        })
    }

    /// Updates a connector's two-tier permission policy (`standard` or `read_only`).
    pub fn set_policy(
        &self,
        connector_id: &str,
        policy: PermissionPolicy,
    ) -> KeyringResult<ConnectorSummary> {
        self.vault.set_policy(connector_id, policy)
    }

    /// Encrypts and installs an API key for an `api_key` connector (advances `credential_epoch`).
    pub fn set_api_key(&self, req: SetApiKeyRequest) -> KeyringResult<ConnectorSummary> {
        if req.api_key.trim().is_empty() {
            return Err(KeyringError::InvalidRequest(
                "api_key must not be empty".to_string(),
            ));
        }
        let record = self.vault.get_connector(&req.connector_id)?;
        if record.config.auth_mode != AuthMode::ApiKey {
            return Err(KeyringError::InvalidRequest(
                "connector auth_mode is not api_key".to_string(),
            ));
        }
        let payload = SecretPayload::ApiKey {
            api_key: req.api_key,
        };
        self.vault.install_secret_if_epoch(
            &req.connector_id,
            record.config.credential_epoch,
            &payload,
            CredentialMetadata::default(),
        )
    }

    /// Initiates a standard OAuth 2.1 authorization flow (RFC 9728 PRM -> RFC 8414/OIDC AS ->
    /// RFC 7591 DCR or static client -> PKCE S256 + RFC 8707 resource -> ephemeral
    /// `127.0.0.1:0/callback` listener).
    ///
    /// Captures `start_epoch` before browser redirect and spawns a one-shot completion task that
    /// persists the exchanged tokens via `VaultManager::install_secret_if_epoch(..., start_epoch, ...)`
    /// (rejecting stale logins if the endpoint changed mid-flight and advancing `credential_epoch`
    /// so in-flight refreshes from a prior account cannot clobber the new login).
    pub async fn start_oauth(&self, connector_id: &str) -> KeyringResult<OAuthStartResult> {
        let record = self.vault.get_connector(connector_id)?;
        if record.config.auth_mode != AuthMode::OAuth21 {
            return Err(KeyringError::InvalidRequest(format!(
                "connector '{connector_id}' is not configured for oauth21"
            )));
        }

        let start_epoch = record.config.credential_epoch;
        let canonical_endpoint = record.config.endpoint_url.clone();

        let discovered =
            discover_oauth_metadata(&self.oauth_http, &self.config, &canonical_endpoint).await?;

        let pkce = PkceChallenge::generate();
        let state = generate_oauth_state();

        let callback_handle =
            LoopbackCallbackHandle::bind(state.clone(), self.config.oauth_callback_timeout).await?;
        let redirect_uri = callback_handle.redirect_uri().to_string();
        let manual_submitter = callback_handle.submitter();

        let client: RegisteredOAuthClient = register_dynamic_client(
            &self.oauth_http,
            &self.config,
            &discovered.authorization_server,
            &redirect_uri,
            record.config.static_client_id.as_deref(),
        )
        .await?;

        let scopes: Vec<String> = if !record.config.oauth_scopes.is_empty() {
            record.config.oauth_scopes.clone()
        } else if let Some(prm_scopes) = discovered
            .protected_resource
            .as_ref()
            .filter(|prm| !prm.scopes_supported.is_empty())
            .map(|prm| prm.scopes_supported.clone())
        {
            prm_scopes
        } else {
            discovered.authorization_server.scopes_supported.clone()
        };

        let resource = discovered
            .protected_resource
            .as_ref()
            .map(|prm| prm.resource.trim())
            .filter(|r| !r.is_empty())
            .map(ToString::to_string)
            .unwrap_or(canonical_endpoint);

        let authorize_url = build_authorization_url(
            &self.config,
            &AuthorizationRequestParams {
                authorization_endpoint: &discovered.authorization_server.authorization_endpoint,
                client_id: &client.client_id,
                redirect_uri: &redirect_uri,
                pkce: &pkce,
                state: &state,
                resource: &resource,
                scopes: &scopes,
            },
        )?;

        let (completion_tx, completion_rx) = watch::channel(None);
        {
            let mut store = self
                .oauth_flows
                .lock()
                .map_err(|_| KeyringError::OAuth("OAuth flow store poisoned".into()))?;
            store.insert_active(
                state.clone(),
                PendingOAuthEntry {
                    connector_id: connector_id.to_string(),
                    manual_submitter,
                    completion_rx,
                },
            );
        }

        let vault = Arc::clone(&self.vault);
        let http = self.oauth_http.clone();
        let config = self.config.clone();
        let oauth_flows = Arc::clone(&self.oauth_flows);
        let connector_id_owned = connector_id.to_string();
        let state_owned = state.clone();
        let redirect_uri_owned = redirect_uri.clone();
        let resource_owned = resource.clone();
        let as_meta = discovered.authorization_server;

        tokio::spawn(async move {
            let outcome: KeyringResult<ConnectorSummary> = async {
                let callback = callback_handle.wait().await?;
                let grant = exchange_authorization_code(
                    &http,
                    &config,
                    &AuthorizationCodeExchangeParams {
                        metadata: &as_meta,
                        client: &client,
                        expected_state: &state_owned,
                        callback: &callback,
                        redirect_uri: &redirect_uri_owned,
                        pkce_verifier: pkce.verifier.as_str(),
                        resource: &resource_owned,
                    },
                )
                .await?;

                let payload = SecretPayload::OAuthTokens {
                    access_token: grant.access_token.clone(),
                    refresh_token: grant.refresh_token.clone(),
                    client_secret: client.client_secret.clone(),
                    token_type: Some(grant.token_type.clone()),
                    token_endpoint: Some(as_meta.token_endpoint.clone()),
                    revocation_endpoint: as_meta.revocation_endpoint.clone(),
                    issuer: Some(as_meta.issuer.clone()),
                    client_id: Some(client.client_id.clone()),
                    token_endpoint_auth_method: Some(client.token_endpoint_auth_method.clone()),
                    resource: Some(resource_owned.clone()),
                };
                let meta = CredentialMetadata {
                    expires_at: grant.expires_at,
                    has_refresh_token: grant.refresh_token.is_some(),
                    scopes: if grant.scopes.is_empty() {
                        scopes
                    } else {
                        grant.scopes.clone()
                    },
                    needs_reauth: false,
                };

                vault.install_secret_if_epoch(&connector_id_owned, start_epoch, &payload, meta)
            }
            .await;

            let terminal = outcome.map_err(PendingOAuthError::from_keyring);
            if let Ok(mut store) = oauth_flows.lock() {
                store.record_finished(
                    state_owned.clone(),
                    connector_id_owned.clone(),
                    terminal.clone(),
                );
            }
            let _ = completion_tx.send(Some(terminal));
        });

        Ok(OAuthStartResult {
            connector_id: connector_id.to_string(),
            authorize_url,
            redirect_uri,
            state,
        })
    }

    /// Waits for an in-flight OAuth transaction identified by `state` to finish exchanging its
    /// authorization code and persist encrypted credentials, or immediately returns the retained
    /// terminal result if the transaction already completed, failed, or timed out.
    pub async fn wait_oauth_completion(&self, state: &str) -> KeyringResult<ConnectorSummary> {
        let mut rx = {
            let store = self
                .oauth_flows
                .lock()
                .map_err(|_| KeyringError::OAuth("OAuth flow store poisoned".into()))?;
            if let Some(entry) = store.active.get(state) {
                entry.completion_rx.clone()
            } else if let Some(done) = store.finished.get(state) {
                return done
                    .outcome
                    .clone()
                    .map_err(PendingOAuthError::into_keyring);
            } else {
                return Err(KeyringError::OAuth(
                    "no OAuth transaction found for state".to_string(),
                ));
            }
        };

        loop {
            if let Some(result) = rx.borrow().clone() {
                return result.map_err(PendingOAuthError::into_keyring);
            }
            if rx.changed().await.is_err() {
                if let Ok(store) = self.oauth_flows.lock() {
                    if let Some(done) = store.finished.get(state) {
                        return done
                            .outcome
                            .clone()
                            .map_err(PendingOAuthError::into_keyring);
                    }
                }
                return Err(KeyringError::OAuth(
                    "OAuth completion task terminated unexpectedly".to_string(),
                ));
            }
        }
    }

    /// Queries the current status (`pending`, `completed`, or `failed`) of an OAuth 2.1
    /// transaction identified by `state`, returning secret-safe diagnostics or the updated
    /// [`ConnectorSummary`].
    pub fn oauth_status(&self, state: &str) -> KeyringResult<OAuthStatusResult> {
        let trimmed = state.trim();
        if trimmed.is_empty() {
            return Err(KeyringError::InvalidRequest(
                "state must not be empty".to_string(),
            ));
        }

        let store = self
            .oauth_flows
            .lock()
            .map_err(|_| KeyringError::OAuth("OAuth flow store poisoned".into()))?;

        if let Some(entry) = store.active.get(trimmed) {
            if let Some(outcome) = entry.completion_rx.borrow().clone() {
                return Ok(build_oauth_status_result(
                    trimmed.to_string(),
                    entry.connector_id.clone(),
                    outcome,
                ));
            }
            return Ok(OAuthStatusResult {
                state: trimmed.to_string(),
                connector_id: entry.connector_id.clone(),
                status: OAuthFlowStatus::Pending,
                connector: None,
                error: None,
            });
        }

        if let Some(done) = store.finished.get(trimmed) {
            return Ok(build_oauth_status_result(
                trimmed.to_string(),
                done.connector_id.clone(),
                done.outcome.clone(),
            ));
        }

        Err(KeyringError::OAuth(
            "no OAuth transaction found for state".to_string(),
        ))
    }

    /// Completes an in-flight OAuth transaction manually (used by mobile Chrome Custom Tabs
    /// callback fallback) and awaits encrypted token persistence.
    pub async fn complete_oauth_callback(
        &self,
        req: CompleteOAuthCallbackRequest,
    ) -> KeyringResult<ConnectorSummary> {
        let (submitter, mut rx) = {
            let store = self
                .oauth_flows
                .lock()
                .map_err(|_| KeyringError::OAuth("OAuth flow store poisoned".into()))?;
            if let Some(entry) = store.active.get(&req.state) {
                (entry.manual_submitter.clone(), entry.completion_rx.clone())
            } else if store.finished.contains_key(&req.state) {
                return Err(KeyringError::OAuth(
                    "OAuth callback transaction already finalized".to_string(),
                ));
            } else {
                return Err(KeyringError::OAuth(
                    "no pending OAuth transaction found for state".to_string(),
                ));
            }
        };

        submitter.submit(&req.state, req.code, req.iss)?;

        loop {
            if let Some(result) = rx.borrow().clone() {
                return result.map_err(PendingOAuthError::into_keyring);
            }
            if rx.changed().await.is_err() {
                if let Ok(store) = self.oauth_flows.lock() {
                    if let Some(done) = store.finished.get(&req.state) {
                        return done
                            .outcome
                            .clone()
                            .map_err(PendingOAuthError::into_keyring);
                    }
                }
                return Err(KeyringError::OAuth(
                    "OAuth completion task terminated unexpectedly".to_string(),
                ));
            }
        }
    }

    /// True revocation: atomically destroys local ciphertext and catalog cache (advancing
    /// `credential_epoch`) and attempts RFC 7009 remote revocation using strictly the decrypted
    /// `SecretPayload::OAuthTokens` routing metadata and auth method.
    pub async fn revoke_connector(&self, connector_id: &str) -> KeyringResult<RevokeOutcome> {
        self.revoke_connector_with_epoch(connector_id)
            .await
            .map(|(outcome, _)| outcome)
    }

    async fn revoke_connector_with_epoch(
        &self,
        connector_id: &str,
    ) -> KeyringResult<(RevokeOutcome, u64)> {
        let endpoint_before = self
            .vault
            .get_connector(connector_id)
            .ok()
            .map(|r| r.config.endpoint_url);
        let (post_revoke_epoch, prior) = self
            .vault
            .clear_credentials_returning_epoch(connector_id, true)?;
        self.clear_pending_approvals();
        if let Some(ref ep) = endpoint_before {
            self.mcp_client.clear_sessions_for_endpoint(ep);
        }
        let Some((maybe_secret, _prior_meta, prior_cfg)) = prior else {
            return Ok((
                RevokeOutcome {
                    connector_id: connector_id.to_string(),
                    local_cleared: true,
                    remote_revoked: false,
                    remote_note: Some("connector had no stored credentials".to_string()),
                },
                post_revoke_epoch,
            ));
        };
        if endpoint_before.as_deref() != Some(prior_cfg.endpoint_url.as_str()) {
            self.mcp_client
                .clear_sessions_for_endpoint(&prior_cfg.endpoint_url);
        }

        if prior_cfg.auth_mode == AuthMode::ApiKey {
            return Ok((
                RevokeOutcome {
                    connector_id: connector_id.to_string(),
                    local_cleared: true,
                    remote_revoked: false,
                    remote_note: Some(
                        "static api_key connectors have no remote revocation endpoint".to_string(),
                    ),
                },
                post_revoke_epoch,
            ));
        }

        let Some(SecretPayload::OAuthTokens {
            ref access_token,
            ref refresh_token,
            ref client_secret,
            ref revocation_endpoint,
            ref client_id,
            ref token_endpoint_auth_method,
            ..
        }) = maybe_secret
        else {
            return Ok((
                RevokeOutcome {
                    connector_id: connector_id.to_string(),
                    local_cleared: true,
                    remote_revoked: false,
                    remote_note: Some(
                        "local ciphertext cleared, but prior OAuth envelope could not be unsealed for remote revocation"
                            .to_string(),
                    ),
                },
                post_revoke_epoch,
            ));
        };

        let (remote_revoked, remote_note) = revoke_remote_tokens_with_params(
            &self.oauth_http,
            &self.config,
            &RevokeTokensParams {
                revocation_endpoint: revocation_endpoint.as_deref(),
                client_id: client_id.as_deref(),
                client_secret: client_secret.as_deref(),
                token_endpoint_auth_method: token_endpoint_auth_method.as_deref(),
                access_token: Some(access_token.as_str()),
                refresh_token: refresh_token.as_deref(),
            },
        )
        .await;

        Ok((
            RevokeOutcome {
                connector_id: connector_id.to_string(),
                local_cleared: true,
                remote_revoked,
                remote_note,
            },
            post_revoke_epoch,
        ))
    }

    /// Synchronizes a connector's tool catalog from upstream `tools/list` (with on-demand OAuth
    /// single-flight refresh and single 401 retry) and atomically updates the local non-secret
    /// cache ONLY if `credential_epoch` inside `.vault.lock` still matches the epoch captured
    /// before the upstream request.
    pub async fn sync_catalog(&self, connector_id: &str) -> KeyringResult<Vec<ToolDescriptor>> {
        let (auth_header, cfg, oauth_token_ctx) = self.resolve_auth_header(connector_id).await?;
        let sync_epoch = cfg.credential_epoch;

        let tools = match self
            .mcp_client
            .list_tools(&cfg.endpoint_url, &cfg.id, &cfg.name, Some(&auth_header))
            .await
        {
            Ok(tools) => tools,
            Err(McpCallError::Unauthorized { .. }) => {
                if let Some((epoch, rejected)) = oauth_token_ctx {
                    let refreshed_header = self
                        .refresh_after_unauthorized(connector_id, epoch, rejected)
                        .await?;
                    self.mcp_client
                        .list_tools(
                            &cfg.endpoint_url,
                            &cfg.id,
                            &cfg.name,
                            Some(&refreshed_header),
                        )
                        .await
                        .map_err(|err| err.into_keyring_error(connector_id))?
                } else {
                    return Err(KeyringError::AuthRequired {
                        connector_id: connector_id.to_string(),
                        reason: "upstream MCP server rejected credentials with 401 Unauthorized"
                            .to_string(),
                    });
                }
            }
            Err(err) => return Err(err.into_keyring_error(connector_id)),
        };

        self.vault
            .save_connector_tools_if_epoch(connector_id, sync_epoch, tools.clone())?;
        Ok(tools)
    }

    // -------------------------------------------------------------------------
    // Agent Data Plane operations (`PLG-8`)
    // -------------------------------------------------------------------------

    /// Searches cached external MCP tools without exposing secrets or flooding agent context.
    pub fn search_tools(&self, req: &SearchToolsRequest) -> KeyringResult<SearchToolsResponse> {
        let summaries = self.vault.list_connectors()?;
        let connectors_needing_auth: Vec<String> = summaries
            .into_iter()
            .filter(|s| {
                matches!(
                    s.auth_status,
                    AuthStatus::Unauthenticated | AuthStatus::NeedsReauth
                )
            })
            .map(|s| s.config.id)
            .collect();

        let cache = self.vault.load_catalog_cache()?;
        Ok(search_catalog(
            &cache,
            connectors_needing_auth,
            req,
            &self.config,
        ))
    }

    /// Executes an external MCP tool on the Agent Data Plane:
    /// 1. Atomically reads connector config + cached tool metadata (auto-syncing once if empty and
    ///    re-reading atomically so policy, `gate_epoch`, and descriptor belong to the same epoch).
    /// 2. Evaluates the two-tier permission gate BEFORE touching credentials or upstream MCP.
    /// 3. Resolves last-hop auth (with on-demand single-flight OAuth refresh if expiring) and
    ///    verifies `exec_cfg.credential_epoch == gate_epoch` before sending any upstream request.
    /// 4. Calls upstream Streamable HTTP MCP and replays exactly once on 401 after refresh.
    pub async fn call_tool(&self, req: &CallToolRequest) -> KeyringResult<CallToolOutcome> {
        // 1. Resolve authoritative (config, tool) from the same credential epoch.
        let (gate_cfg, tool) = self
            .resolve_connector_and_tool(&req.connector_id, &req.tool_name)
            .await?;
        let gate_epoch = gate_cfg.credential_epoch;
        let policy = gate_cfg.policy;

        // 2. Enforce two-tier permission gate BEFORE unsealing credentials or calling upstream.
        match evaluate_tool_call(
            policy,
            &req.caller,
            &tool,
            &req.arguments,
            Some(&self.approval_signer),
        ) {
            GateOutcome::Deny(err) => return Err(err),
            GateOutcome::RequireApproval(challenge) => {
                return Ok(CallToolOutcome::ApprovalRequired { challenge });
            }
            GateOutcome::Allow => {
                // If execution was allowed specifically via a one-time `approval_token` (i.e. not
                // read-only and not `bypass_permissions`), enforce single-use consumption.
                if tool.annotations.read_only_hint != Some(true) && !req.caller.bypass_permissions {
                    if let Some(token) = req.caller.approval_token.as_deref() {
                        self.consume_approval_token(token)?;
                    }
                }
            }
        }

        // 3. Resolve last-hop authentication header (on-demand refresh if expiring) and assert
        //    that the connector did not change epoch between gate evaluation and execution.
        let (auth_header, cfg, oauth_token_ctx) =
            self.resolve_auth_header(&req.connector_id).await?;
        if cfg.credential_epoch != gate_epoch {
            return Err(KeyringError::Upstream(format!(
                "connector '{}' changed between permission gate (epoch {gate_epoch}) and execution (epoch {}); retry request",
                req.connector_id, cfg.credential_epoch
            )));
        }

        // 4. Last-hop upstream Streamable HTTP call with single 401 refresh replay.
        let outcome = match self
            .mcp_client
            .call_tool(
                &cfg.endpoint_url,
                Some(&auth_header),
                &req.tool_name,
                &req.arguments,
            )
            .await
        {
            Ok(result) => result.into_outcome(),
            Err(McpCallError::Unauthorized { .. }) => {
                if let Some((epoch, rejected)) = oauth_token_ctx {
                    let refreshed_header = self
                        .refresh_after_unauthorized(&req.connector_id, epoch, rejected)
                        .await?;
                    self.mcp_client
                        .call_tool(
                            &cfg.endpoint_url,
                            Some(&refreshed_header),
                            &req.tool_name,
                            &req.arguments,
                        )
                        .await
                        .map_err(|err| err.into_keyring_error(&req.connector_id))?
                        .into_outcome()
                } else {
                    return Err(KeyringError::AuthRequired {
                        connector_id: req.connector_id.clone(),
                        reason: "upstream MCP server rejected credentials with 401 Unauthorized"
                            .to_string(),
                    });
                }
            }
            Err(err) => return Err(err.into_keyring_error(&req.connector_id)),
        };

        Ok(outcome)
    }

    // -------------------------------------------------------------------------
    // Two-Plane Wire RPC Dispatchers (used by `keyring-daemon` and `keyring-ffi`)
    // -------------------------------------------------------------------------

    /// Dispatches a top-level [`WireRequest`] strictly honoring `req.plane`.
    pub async fn dispatch_wire_request(&self, req: WireRequest) -> WireResponse {
        if let Err(err) = validate_wire_version(&req) {
            return WireResponse::err(req.id, &err);
        }

        let res = match req.plane {
            RpcPlane::Control => self.dispatch_control_op(&req.op, req.payload).await,
            RpcPlane::Data => self.dispatch_data_op(&req.op, req.payload).await,
        };

        match res {
            Ok(value) => WireResponse::ok(req.id, value),
            Err(err) => WireResponse::err(req.id, &err),
        }
    }

    /// Parses and dispatches a JSON [`WireRequest`] that MUST target [`RpcPlane::Control`].
    pub async fn dispatch_control_json(&self, raw_json: &str) -> WireResponse {
        let req: WireRequest = match serde_json::from_str(raw_json) {
            Ok(r) => r,
            Err(_) => {
                return WireResponse::err(
                    None,
                    &KeyringError::InvalidRequest(
                        "invalid control JSON request: malformed JSON or wire schema mismatch"
                            .to_string(),
                    ),
                );
            }
        };
        if req.plane != RpcPlane::Control {
            return WireResponse::err(
                req.id,
                &KeyringError::PlaneForbidden(
                    "control entrypoint accepts only plane=\"control\"".to_string(),
                ),
            );
        }
        self.dispatch_wire_request(req).await
    }

    /// Parses and dispatches a JSON [`WireRequest`] that MUST target [`RpcPlane::Data`].
    pub async fn dispatch_data_json(&self, raw_json: &str) -> WireResponse {
        let req: WireRequest = match serde_json::from_str(raw_json) {
            Ok(r) => r,
            Err(_) => {
                return WireResponse::err(
                    None,
                    &KeyringError::InvalidRequest(
                        "invalid data JSON request: malformed JSON or wire schema mismatch"
                            .to_string(),
                    ),
                );
            }
        };
        if req.plane != RpcPlane::Data {
            return WireResponse::err(
                req.id,
                &KeyringError::PlaneForbidden(
                    "data entrypoint accepts only plane=\"data\"".to_string(),
                ),
            );
        }
        self.dispatch_wire_request(req).await
    }

    async fn dispatch_control_op(&self, op: &str, payload: Value) -> KeyringResult<Value> {
        let Some(parsed) = ControlPlaneOp::parse(op) else {
            return Err(KeyringError::InvalidRequest(format!(
                "unknown control plane op '{op}'"
            )));
        };

        match parsed {
            ControlPlaneOp::VaultStatus => to_json(self.vault_status()?),
            ControlPlaneOp::ConnectorList => {
                to_json(json!({ "connectors": self.list_connectors()? }))
            }
            ControlPlaneOp::ConnectorUpsert => {
                let req: UpsertConnectorRequest = from_json(op, payload)?;
                to_json(self.upsert_connector(req)?)
            }
            ControlPlaneOp::ConnectorDelete => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct DeletePayload {
                    connector_id: String,
                }
                let req: DeletePayload = from_json(op, payload)?;
                to_json(self.delete_connector(&req.connector_id).await?)
            }
            ControlPlaneOp::ConnectorSetPolicy => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct SetPolicyPayload {
                    connector_id: String,
                    policy: PermissionPolicy,
                }
                let req: SetPolicyPayload = from_json(op, payload)?;
                to_json(self.set_policy(&req.connector_id, req.policy)?)
            }
            ControlPlaneOp::ConnectorSetApiKey => {
                let req: SetApiKeyRequest = from_json(op, payload)?;
                to_json(self.set_api_key(req)?)
            }
            ControlPlaneOp::ConnectorStartOAuth => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct StartOAuthPayload {
                    connector_id: String,
                }
                let req: StartOAuthPayload = from_json(op, payload)?;
                to_json(self.start_oauth(&req.connector_id).await?)
            }
            ControlPlaneOp::ConnectorOAuthStatus => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct OAuthStatusPayload {
                    state: String,
                }
                let req: OAuthStatusPayload = from_json(op, payload)?;
                to_json(self.oauth_status(&req.state)?)
            }
            ControlPlaneOp::ConnectorCompleteOAuthCallback => {
                let req: CompleteOAuthCallbackRequest = from_json(op, payload)?;
                to_json(self.complete_oauth_callback(req).await?)
            }
            ControlPlaneOp::ConnectorRevoke => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct RevokePayload {
                    connector_id: String,
                }
                let req: RevokePayload = from_json(op, payload)?;
                to_json(self.revoke_connector(&req.connector_id).await?)
            }
            ControlPlaneOp::ConnectorSyncCatalog => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct SyncPayload {
                    connector_id: String,
                }
                let req: SyncPayload = from_json(op, payload)?;
                let tools = self.sync_catalog(&req.connector_id).await?;
                Ok(json!({
                    "connectorId": req.connector_id,
                    "toolCount": tools.len(),
                    "tools": tools,
                }))
            }
            ControlPlaneOp::ApprovalIssue => {
                #[derive(Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct IssueApprovalPayload {
                    binding_digest: String,
                }
                let req: IssueApprovalPayload = from_json(op, payload)?;
                if req.binding_digest.trim().is_empty() {
                    return Err(KeyringError::InvalidRequest(
                        "binding_digest must not be empty".to_string(),
                    ));
                }
                let token = self.issue_approval_token(&req.binding_digest);
                Ok(json!({ "approvalToken": token }))
            }
        }
    }

    async fn dispatch_data_op(&self, op: &str, payload: Value) -> KeyringResult<Value> {
        match DataPlaneOp::parse(op) {
            Some(DataPlaneOp::ExternalMcpSearch) => {
                let req: SearchToolsRequest = from_json(op, payload)?;
                to_json(self.search_tools(&req)?)
            }
            Some(DataPlaneOp::ExternalMcpCall) => {
                let req: CallToolRequest = from_json(op, payload)?;
                to_json(self.call_tool(&req).await?)
            }
            None if ControlPlaneOp::parse(op).is_some() => Err(KeyringError::PlaneForbidden(
                format!("operation '{op}' is restricted to the Host Control Plane"),
            )),
            None => Err(KeyringError::InvalidRequest(format!(
                "unknown data plane op '{op}'"
            ))),
        }
    }

    // -------------------------------------------------------------------------
    // Internal credential, refresh, catalog & approval helpers
    // -------------------------------------------------------------------------

    async fn resolve_connector_and_tool(
        &self,
        connector_id: &str,
        tool_name: &str,
    ) -> KeyringResult<(ConnectorConfig, ToolDescriptor)> {
        let (cfg, maybe_tool, has_any_cached) =
            self.vault.get_connector_and_tool(connector_id, tool_name)?;
        if let Some(found) = maybe_tool {
            return Ok((cfg, found));
        }

        // If this connector has no cached catalog yet, perform a single on-demand sync and then
        // atomically re-read `(config, tool)` under `.vault.lock` so the permission gate evaluates
        // policy + descriptor from the exact same epoch.
        if !has_any_cached {
            self.sync_catalog(connector_id).await?;
            let (synced_cfg, synced_tool, _) =
                self.vault.get_connector_and_tool(connector_id, tool_name)?;
            if let Some(found) = synced_tool {
                return Ok((synced_cfg, found));
            }
        }

        Err(KeyringError::ToolNotFound {
            connector_id: connector_id.to_string(),
            tool_name: tool_name.to_string(),
        })
    }

    async fn resolve_auth_header(
        &self,
        connector_id: &str,
    ) -> KeyringResult<(
        AuthHeader,
        ConnectorConfig,
        Option<(u64, Zeroizing<String>)>,
    )> {
        let loaded = self.vault.load_secret(connector_id)?;
        let Some((payload, meta, cfg)) = loaded else {
            return Err(KeyringError::AuthRequired {
                connector_id: connector_id.to_string(),
                reason: "connector has no stored credentials".to_string(),
            });
        };

        if meta.needs_reauth {
            return Err(KeyringError::AuthRequired {
                connector_id: connector_id.to_string(),
                reason: "connector credentials require interactive re-authorization".to_string(),
            });
        }

        match (cfg.auth_mode, &payload) {
            (AuthMode::ApiKey, SecretPayload::ApiKey { api_key }) => {
                let header = build_api_key_header(&cfg, api_key);
                Ok((header, cfg, None))
            }
            (AuthMode::OAuth21, SecretPayload::OAuthTokens { .. }) => {
                let cred = payload_to_refreshable(&payload, &meta, &cfg)?;
                let epoch = cfg.credential_epoch;
                let effective = if cred.is_expiring(Utc::now(), self.config.refresh_lead_window) {
                    self.run_oauth_refresh(connector_id, epoch, RefreshTrigger::ExpiringSoon)
                        .await?
                } else {
                    cred
                };
                let token_copy = Zeroizing::new(effective.access_token.clone());
                let header = AuthHeader::bearer(effective.access_token.as_str());
                Ok((header, cfg, Some((epoch, token_copy))))
            }
            _ => Err(KeyringError::AuthRequired {
                connector_id: connector_id.to_string(),
                reason: "stored credential type does not match connector auth_mode".to_string(),
            }),
        }
    }

    async fn refresh_after_unauthorized(
        &self,
        connector_id: &str,
        expected_epoch: u64,
        rejected_access_token: Zeroizing<String>,
    ) -> KeyringResult<AuthHeader> {
        let refreshed = self
            .run_oauth_refresh(
                connector_id,
                expected_epoch,
                RefreshTrigger::Unauthorized {
                    rejected_access_token,
                },
            )
            .await?;
        Ok(AuthHeader::bearer(refreshed.access_token.as_str()))
    }

    async fn run_oauth_refresh(
        &self,
        connector_id: &str,
        expected_epoch: u64,
        trigger: RefreshTrigger,
    ) -> KeyringResult<RefreshableCredential> {
        let vault_load = Arc::clone(&self.vault);
        let vault_persist = Arc::clone(&self.vault);
        let conn_load = connector_id.to_string();
        let conn_persist = connector_id.to_string();
        let preserved_routing: Arc<StdMutex<(Option<String>, Option<String>)>> =
            Arc::new(StdMutex::new((None, None)));
        let routing_writer = Arc::clone(&preserved_routing);
        let routing_reader = Arc::clone(&preserved_routing);

        let result = self
            .refresher
            .refresh_with_http(
                &self.oauth_http,
                &self.config,
                RefreshContext {
                    connector_id,
                    expected_epoch,
                    trigger,
                    now: Utc::now(),
                },
                move || {
                    let vault = Arc::clone(&vault_load);
                    let cid = conn_load.clone();
                    let routing_slot = Arc::clone(&routing_writer);
                    async move {
                        let loaded = vault.load_secret(&cid)?;
                        let Some((payload, meta, cfg)) = loaded else {
                            return Err(KeyringError::AuthRequired {
                                connector_id: cid,
                                reason: "connector credentials were cleared before refresh"
                                    .to_string(),
                            });
                        };
                        if let SecretPayload::OAuthTokens {
                            ref revocation_endpoint,
                            ref issuer,
                            ..
                        } = payload
                        {
                            if let Ok(mut guard) = routing_slot.lock() {
                                *guard = (revocation_endpoint.clone(), issuer.clone());
                            }
                        }
                        payload_to_refreshable(&payload, &meta, &cfg)
                    }
                },
                move |updated| {
                    let vault = Arc::clone(&vault_persist);
                    let cid = conn_persist.clone();
                    let routing_slot = Arc::clone(&routing_reader);
                    async move {
                        let (revocation_endpoint, issuer) = routing_slot
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or((None, None));

                        let payload = SecretPayload::OAuthTokens {
                            access_token: updated.access_token.clone(),
                            refresh_token: updated.refresh_token.clone(),
                            client_secret: updated.client_secret.clone(),
                            token_type: Some(updated.token_type.clone()),
                            token_endpoint: Some(updated.token_endpoint.clone()),
                            revocation_endpoint,
                            issuer,
                            client_id: Some(updated.client_id.clone()),
                            token_endpoint_auth_method: updated.token_endpoint_auth_method.clone(),
                            resource: updated.resource.clone(),
                        };
                        let meta = CredentialMetadata {
                            expires_at: updated.expires_at,
                            has_refresh_token: updated.refresh_token.is_some(),
                            scopes: updated.scopes.clone(),
                            needs_reauth: false,
                        };

                        vault
                            .store_secret_if_epoch(&cid, updated.credential_epoch, &payload, meta)
                            .map(|_| ())
                    }
                },
            )
            .await;

        match result {
            Ok(outcome) => Ok(outcome.credential),
            Err(err @ KeyringError::AuthRequired { .. }) => {
                // Only mark needs_reauth on definitive AuthRequired (e.g., invalid_grant or an
                // actual upstream refresh returning the same rejected token), never on transient
                // OAuth errors (5xx, network timeout, or contention with non-refreshing flights).
                let _ = self
                    .vault
                    .mark_needs_reauth_if_epoch(connector_id, expected_epoch);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    fn clear_pending_approvals(&self) {
        let mut pending = self
            .pending_approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.clear();
    }

    fn consume_approval_token(&self, token: &str) -> KeyringResult<()> {
        let mut pending = self
            .pending_approvals
            .lock()
            .map_err(|_| KeyringError::InvalidRequest("approval token store poisoned".into()))?;
        let trimmed = token.trim();
        if !pending.consume(trimmed) {
            return Err(KeyringError::InvalidRequest(
                "approval_token has already been consumed or expired; request a fresh approval"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

fn build_oauth_status_result(
    state: String,
    connector_id: String,
    outcome: Result<ConnectorSummary, PendingOAuthError>,
) -> OAuthStatusResult {
    match outcome {
        Ok(summary) => OAuthStatusResult {
            state,
            connector_id,
            status: OAuthFlowStatus::Completed,
            connector: Some(summary),
            error: None,
        },
        Err(err) => {
            let keyring_err = err.into_keyring();
            OAuthStatusResult {
                state,
                connector_id,
                status: OAuthFlowStatus::Failed,
                connector: None,
                error: Some(WireError {
                    code: keyring_err.code(),
                    message: keyring_err.to_string(),
                }),
            }
        }
    }
}

fn payload_to_refreshable(
    payload: &SecretPayload,
    meta: &CredentialMetadata,
    cfg: &ConnectorConfig,
) -> KeyringResult<RefreshableCredential> {
    match payload {
        SecretPayload::OAuthTokens {
            access_token,
            refresh_token,
            client_secret,
            token_type,
            token_endpoint,
            client_id,
            token_endpoint_auth_method,
            resource,
            ..
        } => {
            let token_endpoint = token_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| KeyringError::AuthRequired {
                    connector_id: cfg.id.clone(),
                    reason: "encrypted OAuth payload missing token_endpoint".to_string(),
                })?
                .to_string();
            let client_id = client_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| KeyringError::AuthRequired {
                    connector_id: cfg.id.clone(),
                    reason: "encrypted OAuth payload missing client_id".to_string(),
                })?
                .to_string();
            Ok(RefreshableCredential {
                credential_epoch: cfg.credential_epoch,
                access_token: access_token.clone(),
                refresh_token: refresh_token.clone(),
                expires_at: meta.expires_at,
                token_endpoint,
                client_id,
                client_secret: client_secret.clone(),
                token_endpoint_auth_method: token_endpoint_auth_method.clone(),
                resource: resource.clone().or_else(|| Some(cfg.endpoint_url.clone())),
                scopes: meta.scopes.clone(),
                token_type: token_type
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Bearer".to_string()),
            })
        }
        SecretPayload::ApiKey { .. } => Err(KeyringError::InvalidRequest(format!(
            "connector '{}' uses api_key rather than oauth21",
            cfg.id
        ))),
    }
}

fn build_api_key_header(cfg: &ConnectorConfig, api_key: &str) -> AuthHeader {
    let header_name = cfg
        .api_key_header_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Authorization");
    let prefix = match cfg.api_key_prefix.as_deref() {
        Some(explicit) => explicit,
        None if header_name.eq_ignore_ascii_case("Authorization") => "Bearer ",
        None => "",
    };
    AuthHeader::custom(header_name, format!("{prefix}{api_key}"))
}

fn from_json<T: for<'de> Deserialize<'de>>(op: &str, value: Value) -> KeyringResult<T> {
    serde_json::from_value(value).map_err(|_| {
        KeyringError::InvalidRequest(format!(
            "invalid payload for operation '{op}': schema or field type mismatch"
        ))
    })
}

fn to_json<T: serde::Serialize>(value: T) -> KeyringResult<Value> {
    serde_json::to_value(value).map_err(|_| {
        KeyringError::InvalidRequest("failed to serialize gateway response".to_string())
    })
}
