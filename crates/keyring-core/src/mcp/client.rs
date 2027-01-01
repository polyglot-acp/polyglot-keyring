//! Vendor-neutral Streamable HTTP MCP client (`ADR 0001`, MCP 2025-06-18).
//!
//! Security and operational invariants:
//! - Enforces `https://` for remote endpoints; permits `http://127.0.0.1` / `http://[::1]` only
//!   when `KeyringConfig::allow_insecure_loopback` is explicitly enabled.
//! - Rejects userinfo embedded in endpoint URLs.
//! - Disables HTTP redirects (`reqwest::redirect::Policy::none()`) so credentials are never
//!   forwarded across redirect hops; any 3xx response fails closed with `KeyringError::UnsafeEndpoint`.
//! - Enforces `KeyringConfig::max_upstream_response_bytes` incrementally while streaming response
//!   chunks so malicious upstream servers cannot trigger OOM.
//! - Redacts all credential header values from `Debug`, `Display`, error strings, and tracing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use futures_util::StreamExt;
use reqwest::header::{HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::{redirect, Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::mcp::sse::{
    extract_jsonrpc_result_from_json, extract_jsonrpc_result_from_sse_event, IncrementalSseParser,
};
use crate::protocol::{CallToolOutcome, ToolAnnotations, ToolDescriptor};

/// HTTP header carrying the negotiated MCP protocol version.
const HEADER_MCP_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";

/// HTTP header carrying the opaque Streamable HTTP MCP session identifier.
const HEADER_MCP_SESSION_ID: &str = "Mcp-Session-Id";

/// `Accept` header advertised per MCP Streamable HTTP specification.
const MCP_ACCEPT_HEADER: &str = "application/json, text/event-stream";

/// Hard upper bound on `tools/list` pagination turns per catalog sync.
///
/// Rationale: With typical servers returning 20–100 tools per page and each response capped by
/// `KeyringConfig::max_upstream_response_bytes` (default 4 MiB), 64 pages accommodates thousands
/// of tools while preventing unbounded pagination loops from exhausting desktop/mobile memory.
const MAX_TOOLS_LIST_PAGES: usize = 64;

/// Maximum UTF-8 bytes copied into an error diagnostic snippet for non-2xx upstream HTTP bodies.
const MAX_ERROR_SNIPPET_BYTES: usize = 256;

/// Bounded read window inspected before redaction so secrets straddling `MAX_ERROR_SNIPPET_BYTES`
/// are fully scrubbed before truncating the diagnostic snippet.
const MAX_ERROR_READ_WINDOW_BYTES: usize = 4096;

/// Maximum number of cached `(endpoint_url, auth_fingerprint)` MCP sessions retained in memory.
///
/// Rationale: Bounds per-process memory in long-running daemons as OAuth access tokens rotate or
/// connectors are reconfigured, evicting the oldest cached session entry (FIFO) while preserving
/// hot sessions for active connectors.
const MAX_CACHED_MCP_SESSIONS: usize = 128;

/// Ephemeral last-hop authentication header held strictly in zeroized memory.
///
/// Custom `Debug` implementation guarantees `value` is never logged or formatted.
#[derive(Clone)]
pub struct AuthHeader {
    /// HTTP header name (e.g., `"Authorization"` or `"X-API-Key"`).
    pub name: String,
    /// Sensitive header value zeroized automatically on drop.
    pub value: Zeroizing<String>,
}

impl AuthHeader {
    /// Creates an `Authorization: Bearer <token>` header.
    pub fn bearer(token: impl Into<String>) -> Self {
        let mut raw = token.into();
        let formatted = format!("Bearer {raw}");
        zeroize::Zeroize::zeroize(&mut raw);
        Self {
            name: "Authorization".to_string(),
            value: Zeroizing::new(formatted),
        }
    }

    /// Creates a custom authentication header (e.g., API key with optional prefix).
    pub fn custom(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: Zeroizing::new(value.into()),
        }
    }
}

impl fmt::Debug for AuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthHeader")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Error returned by [`StreamableHttpMcpClient`] distinguishing upstream `401 Unauthorized`
/// (allowing `KeyringGateway` to trigger on-demand single-flight token refresh and replay once)
/// from all other [`KeyringError`] conditions.
#[derive(Debug, Error)]
pub enum McpCallError {
    /// Upstream MCP server rejected authentication with HTTP `401 Unauthorized`.
    #[error("upstream MCP server returned 401 Unauthorized")]
    Unauthorized {
        /// Optional raw `WWW-Authenticate` response header for RFC 9728 / OAuth challenge inspection.
        www_authenticate: Option<String>,
    },

    /// Any transport, security, protocol, or upstream error.
    #[error(transparent)]
    Other(#[from] KeyringError),
}

impl McpCallError {
    /// Converts this error into a [`KeyringError`] suitable for wire responses.
    pub fn into_keyring_error(self, connector_id: &str) -> KeyringError {
        match self {
            Self::Unauthorized { www_authenticate } => {
                let reason = match www_authenticate {
                    Some(challenge) if !challenge.trim().is_empty() => {
                        format!("upstream server returned 401 Unauthorized ({challenge})")
                    }
                    _ => "upstream server returned 401 Unauthorized".to_string(),
                };
                KeyringError::AuthRequired {
                    connector_id: connector_id.to_string(),
                    reason,
                }
            }
            Self::Other(err) => err,
        }
    }
}

/// Sanitized result returned by upstream MCP `tools/call`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    /// MCP `content` blocks returned by the upstream server.
    #[serde(default)]
    pub content: Vec<Value>,
    /// Optional MCP `structuredContent` payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
    /// Whether the upstream MCP tool marked the result `isError: true`.
    #[serde(default)]
    pub is_error: bool,
}

impl ToolCallResult {
    /// Converts this upstream MCP result into the wire [`CallToolOutcome::Completed`] variant.
    pub fn into_outcome(self) -> CallToolOutcome {
        CallToolOutcome::Completed {
            content: self.content,
            structured_content: self.structured_content,
            is_error: self.is_error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionCacheKey {
    endpoint_url: String,
    auth_fingerprint: Option<[u8; 32]>,
}

impl SessionCacheKey {
    fn from_url_and_auth(url: &Url, auth: Option<&AuthHeader>) -> Self {
        let auth_fingerprint = auth.map(|header| {
            let mut hasher = Sha256::new();
            hasher.update(header.name.trim().to_ascii_lowercase().as_bytes());
            hasher.update(b"\0");
            hasher.update(header.value.as_str().as_bytes());
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        });
        Self {
            endpoint_url: url.as_str().to_string(),
            auth_fingerprint,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedSession {
    session_id: Option<String>,
    protocol_version: String,
}

#[derive(Debug, Default)]
struct SessionCache {
    entries: HashMap<SessionCacheKey, CachedSession>,
    fifo: VecDeque<SessionCacheKey>,
}

impl SessionCache {
    fn get(&self, key: &SessionCacheKey) -> Option<CachedSession> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: SessionCacheKey, session: CachedSession) {
        let is_new = self.entries.insert(key.clone(), session).is_none();
        if is_new {
            self.fifo.push_back(key);
            while self.entries.len() > MAX_CACHED_MCP_SESSIONS {
                if let Some(oldest) = self.fifo.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn remove_if_matching(&mut self, key: &SessionCacheKey, expected_session_id: Option<&str>) {
        let should_remove = self
            .entries
            .get(key)
            .is_some_and(|cached| cached.session_id.as_deref() == expected_session_id);
        if should_remove {
            self.entries.remove(key);
            self.compact_fifo_if_sparse();
        }
    }

    fn remove_endpoint(&mut self, canonical_endpoint: &str) {
        let before = self.entries.len();
        self.entries
            .retain(|cache_key, _| cache_key.endpoint_url != canonical_endpoint);
        if self.entries.len() != before {
            self.fifo
                .retain(|cache_key| cache_key.endpoint_url != canonical_endpoint);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.fifo.clear();
    }

    fn compact_fifo_if_sparse(&mut self) {
        if self.fifo.len() > self.entries.len().saturating_mul(2).max(64) {
            self.fifo.retain(|k| self.entries.contains_key(k));
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawToolsListResult {
    #[serde(default)]
    tools: Vec<RawToolDefinition>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawToolDefinition {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    input_schema: Option<Value>,
    #[serde(default)]
    annotations: ToolAnnotations,
}

#[derive(Debug)]
enum RpcHttpOutcome {
    Result {
        value: Value,
        session_id: Option<String>,
    },
    SessionExpired,
}

/// Validates that `endpoint_url` is a safe MCP Streamable HTTP endpoint.
///
/// Enforces:
/// - Syntactically valid HTTP(S) URL with a non-empty host.
/// - No embedded username or password (`https://user:pass@...` is rejected).
/// - `https://` scheme for all non-loopback targets.
/// - `http://127.0.0.1` or `http://[::1]` only when `allow_insecure_loopback == true`.
pub fn validate_mcp_endpoint_url(
    endpoint_url: &str,
    allow_insecure_loopback: bool,
) -> KeyringResult<Url> {
    let trimmed = endpoint_url.trim();
    if trimmed.is_empty() {
        return Err(KeyringError::UnsafeEndpoint(
            "MCP endpoint URL must not be empty".to_string(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| KeyringError::UnsafeEndpoint(format!("invalid MCP endpoint URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KeyringError::UnsafeEndpoint(
            "MCP endpoint URL must not contain embedded credentials".to_string(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(KeyringError::UnsafeEndpoint(
            "MCP endpoint URL must contain a host".to_string(),
        ));
    };

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            let is_explicit_loopback = matches!(
                host,
                Host::Ipv4(Ipv4Addr::LOCALHOST) | Host::Ipv6(Ipv6Addr::LOCALHOST)
            );
            if allow_insecure_loopback && is_explicit_loopback {
                Ok(parsed)
            } else {
                Err(KeyringError::UnsafeEndpoint(
                    "remote MCP endpoints must use https:// (http://127.0.0.1 or http://[::1] requires allow_insecure_loopback)".to_string(),
                ))
            }
        }
        other => Err(KeyringError::UnsafeEndpoint(format!(
            "unsupported MCP endpoint scheme '{other}'; expected https"
        ))),
    }
}

/// Vendor-neutral Streamable HTTP MCP client supporting JSON and SSE (`text/event-stream`)
/// responses, `Mcp-Session-Id` lifecycle management, pagination, strict redirect refusal, and
/// bounded streaming response reads.
pub struct StreamableHttpMcpClient {
    http: Client,
    config: KeyringConfig,
    sessions: Mutex<SessionCache>,
    next_id: AtomicU64,
}

impl fmt::Debug for StreamableHttpMcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamableHttpMcpClient")
            .field("mcp_protocol_version", &self.config.mcp_protocol_version)
            .field(
                "max_upstream_response_bytes",
                &self.config.max_upstream_response_bytes,
            )
            .field(
                "allow_insecure_loopback",
                &self.config.allow_insecure_loopback,
            )
            .finish()
    }
}

impl StreamableHttpMcpClient {
    /// Builds a new [`StreamableHttpMcpClient`] with redirects strictly disabled and timeouts
    /// sourced from [`KeyringConfig`].
    pub fn new(config: KeyringConfig) -> KeyringResult<Self> {
        let http = Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(config.http_timeout)
            .timeout(config.http_timeout)
            .build()
            .map_err(|e| {
                KeyringError::Upstream(format!("failed to construct MCP HTTP client: {e}"))
            })?;

        Ok(Self {
            http,
            config,
            sessions: Mutex::new(SessionCache::default()),
            next_id: AtomicU64::new(1),
        })
    }

    /// Synchronously clears all cached `Mcp-Session-Id` entries for `endpoint_url` across all auth
    /// contexts (safe to invoke from synchronous gateway mutation paths such as `upsert_connector`).
    pub fn clear_sessions_for_endpoint(&self, endpoint_url: &str) {
        let key = Url::parse(endpoint_url.trim())
            .map(|u| u.to_string())
            .unwrap_or_else(|_| endpoint_url.trim().to_string());
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.remove_endpoint(&key);
    }

    /// Clears all cached `Mcp-Session-Id` entries for the given endpoint URL across auth contexts.
    pub async fn clear_session(&self, endpoint_url: &str) {
        self.clear_sessions_for_endpoint(endpoint_url);
    }

    /// Clears all cached `Mcp-Session-Id` entries.
    pub async fn clear_all_sessions(&self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.clear();
    }

    /// Performs a full Streamable HTTP MCP discovery handshake (`initialize` ->
    /// `notifications/initialized`) and fetches all pages of `tools/list`.
    ///
    /// Caches the resulting `Mcp-Session-Id` for subsequent `call_tool` invocations against the
    /// same endpoint.
    pub async fn list_tools(
        &self,
        endpoint_url: &str,
        connector_id: &str,
        connector_name: &str,
        auth: Option<&AuthHeader>,
    ) -> Result<Vec<ToolDescriptor>, McpCallError> {
        let url = validate_mcp_endpoint_url(endpoint_url, self.config.allow_insecure_loopback)?;
        let session = self.initialize_session(&url, auth).await?;

        let mut all_tools = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for _page in 0..MAX_TOOLS_LIST_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };

            let outcome = self
                .post_jsonrpc_request(&url, auth, Some(&session), "tools/list", params)
                .await?;

            let value = match outcome {
                RpcHttpOutcome::Result { value, .. } => value,
                RpcHttpOutcome::SessionExpired => {
                    self.remove_cached_session_if_matching(
                        &url,
                        auth,
                        session.session_id.as_deref(),
                    );
                    return Err(McpCallError::Other(KeyringError::Upstream(
                        "MCP session expired immediately during tools/list".to_string(),
                    )));
                }
            };

            let parsed: RawToolsListResult = serde_json::from_value(value).map_err(|e| {
                McpCallError::Other(KeyringError::Upstream(format!(
                    "malformed tools/list result from MCP server: {e}"
                )))
            })?;

            for raw in parsed.tools {
                let name = raw.name.trim().to_string();
                if name.is_empty() {
                    return Err(McpCallError::Other(KeyringError::Upstream(
                        "MCP server returned a tool with an empty name".to_string(),
                    )));
                }
                all_tools.push(ToolDescriptor {
                    connector_id: connector_id.to_string(),
                    connector_name: connector_name.to_string(),
                    name,
                    description: raw.description,
                    input_schema: raw
                        .input_schema
                        .unwrap_or_else(|| json!({ "type": "object" })),
                    annotations: raw.annotations,
                });
            }

            match parsed.next_cursor.filter(|c| !c.is_empty()) {
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(McpCallError::Other(KeyringError::Upstream(
                            "MCP tools/list pagination returned a duplicate cursor; aborting loop"
                                .to_string(),
                        )));
                    }
                    cursor = Some(next);
                }
                None => return Ok(all_tools),
            }
        }

        Err(McpCallError::Other(KeyringError::Upstream(format!(
            "MCP tools/list pagination exceeded safety limit of {MAX_TOOLS_LIST_PAGES} pages"
        ))))
    }

    /// Invokes an upstream MCP tool via `tools/call`, reusing any cached `Mcp-Session-Id` or
    /// performing `initialize` + `notifications/initialized` on demand.
    ///
    /// If the upstream server replies `404 Not Found` for a cached session, re-initializes the
    /// session **at most once** and replays the call once.
    pub async fn call_tool(
        &self,
        endpoint_url: &str,
        auth: Option<&AuthHeader>,
        tool_name: &str,
        arguments: &Map<String, Value>,
    ) -> Result<ToolCallResult, McpCallError> {
        let url = validate_mcp_endpoint_url(endpoint_url, self.config.allow_insecure_loopback)?;
        if tool_name.trim().is_empty() {
            return Err(McpCallError::Other(KeyringError::InvalidRequest(
                "tool_name must not be empty".to_string(),
            )));
        }

        let mut session = match self.get_cached_session(&url, auth) {
            Some(existing) => existing,
            None => self.initialize_session(&url, auth).await?,
        };

        let params = json!({
            "name": tool_name,
            "arguments": Value::Object(arguments.clone()),
        });

        // Bounded automatic retry budget: at most 1 re-initialize on 404 session expiry.
        let mut retried_session = false;
        loop {
            match self
                .post_jsonrpc_request(&url, auth, Some(&session), "tools/call", params.clone())
                .await?
            {
                RpcHttpOutcome::Result { value, .. } => {
                    let result: ToolCallResult = serde_json::from_value(value).map_err(|e| {
                        McpCallError::Other(KeyringError::Upstream(format!(
                            "malformed tools/call result from MCP server: {e}"
                        )))
                    })?;
                    return Ok(result);
                }
                RpcHttpOutcome::SessionExpired => {
                    self.remove_cached_session_if_matching(
                        &url,
                        auth,
                        session.session_id.as_deref(),
                    );
                    if retried_session {
                        return Err(McpCallError::Other(KeyringError::Upstream(
                            "MCP session expired again after automatic re-initialization"
                                .to_string(),
                        )));
                    }
                    retried_session = true;
                    tracing::debug!(
                        endpoint = %sanitize_url_for_log(&url),
                        "cached MCP session expired (HTTP 404); re-initializing once"
                    );
                    session = self.initialize_session(&url, auth).await?;
                }
            }
        }
    }

    fn get_cached_session(&self, url: &Url, auth: Option<&AuthHeader>) -> Option<CachedSession> {
        let key = SessionCacheKey::from_url_and_auth(url, auth);
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.get(&key)
    }

    fn set_cached_session(&self, url: &Url, auth: Option<&AuthHeader>, session: CachedSession) {
        let key = SessionCacheKey::from_url_and_auth(url, auth);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.insert(key, session);
    }

    fn remove_cached_session_if_matching(
        &self,
        url: &Url,
        auth: Option<&AuthHeader>,
        expected_session_id: Option<&str>,
    ) {
        let key = SessionCacheKey::from_url_and_auth(url, auth);
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.remove_if_matching(&key, expected_session_id);
    }

    async fn initialize_session(
        &self,
        url: &Url,
        auth: Option<&AuthHeader>,
    ) -> Result<CachedSession, McpCallError> {
        let params = json!({
            "protocolVersion": self.config.mcp_protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": self.config.oauth_client_name,
                "version": env!("CARGO_PKG_VERSION"),
            }
        });

        let outcome = self
            .post_jsonrpc_request(url, auth, None, "initialize", params)
            .await?;

        let (init_result, session_id) = match outcome {
            RpcHttpOutcome::Result { value, session_id } => (value, session_id),
            RpcHttpOutcome::SessionExpired => {
                return Err(McpCallError::Other(KeyringError::Upstream(
                    "MCP server returned HTTP 404 during initialize".to_string(),
                )));
            }
        };

        let negotiated_version = init_result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|v| !v.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| self.config.mcp_protocol_version.clone());

        let session = CachedSession {
            session_id,
            protocol_version: negotiated_version,
        };

        // Complete the MCP handshake before caching and issuing data requests.
        self.post_initialized_notification(url, auth, &session)
            .await?;

        self.set_cached_session(url, auth, session.clone());
        Ok(session)
    }

    async fn post_initialized_notification(
        &self,
        url: &Url,
        auth: Option<&AuthHeader>,
        session: &CachedSession,
    ) -> Result<(), McpCallError> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });

        let resp = self.send_mcp_post(url, auth, Some(session), &body).await?;

        let status = resp.status();
        self.check_common_status(status, &resp, auth)?;

        if status == StatusCode::ACCEPTED || status == StatusCode::NO_CONTENT {
            return Ok(());
        }
        if status.is_success() {
            // Drain up to the configured cap so malformed oversized bodies are still caught.
            let _ = self.read_bounded_body(resp).await?;
            return Ok(());
        }

        let snippet = self.read_error_snippet(resp, auth).await;
        Err(McpCallError::Other(KeyringError::Upstream(format!(
            "MCP notifications/initialized failed with HTTP {}{}",
            status.as_u16(),
            snippet
        ))))
    }

    async fn post_jsonrpc_request(
        &self,
        url: &Url,
        auth: Option<&AuthHeader>,
        session: Option<&CachedSession>,
        method: &str,
        params: Value,
    ) -> Result<RpcHttpOutcome, McpCallError> {
        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });

        let resp = self.send_mcp_post(url, auth, session, &body).await?;
        let status = resp.status();
        self.check_common_status(status, &resp, auth)?;

        if status == StatusCode::NOT_FOUND && session.and_then(|s| s.session_id.as_ref()).is_some()
        {
            return Ok(RpcHttpOutcome::SessionExpired);
        }

        if !status.is_success() {
            let snippet = self.read_error_snippet(resp, auth).await;
            return Err(McpCallError::Other(KeyringError::Upstream(format!(
                "MCP {method} failed with HTTP {}{}",
                status.as_u16(),
                snippet
            ))));
        }

        let returned_session_id = resp
            .headers()
            .get(HEADER_MCP_SESSION_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);

        let media_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(extract_media_type)
            .unwrap_or_default();

        let value = match media_type.as_str() {
            "text/event-stream" => self
                .read_sse_jsonrpc_result(resp, req_id)
                .await
                .map_err(|err| redact_keyring_error(err, auth))?,
            "application/json" | "" => {
                let bytes = self.read_bounded_body(resp).await?;
                extract_jsonrpc_result_from_json(&bytes, req_id)
                    .map_err(|err| redact_keyring_error(err, auth))?
            }
            other => {
                return Err(McpCallError::Other(KeyringError::Upstream(format!(
                    "unsupported MCP Content-Type '{other}' for method {method}"
                ))));
            }
        };

        Ok(RpcHttpOutcome::Result {
            value,
            session_id: returned_session_id,
        })
    }

    async fn send_mcp_post(
        &self,
        url: &Url,
        auth: Option<&AuthHeader>,
        session: Option<&CachedSession>,
        body: &Value,
    ) -> Result<Response, McpCallError> {
        let protocol_version = session
            .map(|s| s.protocol_version.as_str())
            .unwrap_or(self.config.mcp_protocol_version.as_str());

        let mut req = self
            .http
            .post(url.clone())
            .header(ACCEPT, MCP_ACCEPT_HEADER)
            .header(CONTENT_TYPE, "application/json")
            .header(HEADER_MCP_PROTOCOL_VERSION, protocol_version);

        if let Some(session_id) = session.and_then(|s| s.session_id.as_deref()) {
            req = req.header(HEADER_MCP_SESSION_ID, session_id);
        }

        if let Some(auth_header) = auth {
            let header_name =
                HeaderName::from_bytes(auth_header.name.trim().as_bytes()).map_err(|_| {
                    McpCallError::Other(KeyringError::InvalidRequest(format!(
                        "invalid authentication header name '{}'",
                        auth_header.name
                    )))
                })?;
            let mut header_value =
                HeaderValue::from_str(auth_header.value.as_str()).map_err(|_| {
                    // Never include the invalid secret value in error diagnostics.
                    McpCallError::Other(KeyringError::InvalidRequest(format!(
                        "authentication header '{}' contains invalid HTTP header bytes",
                        auth_header.name
                    )))
                })?;
            header_value.set_sensitive(true);
            req = req.header(header_name, header_value);
        }

        let payload = serde_json::to_vec(body).map_err(|e| {
            McpCallError::Other(KeyringError::InvalidRequest(format!(
                "failed to serialize MCP JSON-RPC request: {e}"
            )))
        })?;

        req.body(payload).send().await.map_err(|e| {
            let kind = if e.is_timeout() {
                "request timed out"
            } else if e.is_connect() {
                "connection failed"
            } else {
                "HTTP transport error"
            };
            tracing::debug!(
                endpoint = %sanitize_url_for_log(url),
                error_kind = kind,
                "upstream MCP HTTP request failed"
            );
            McpCallError::Other(KeyringError::Upstream(format!(
                "MCP HTTP {kind} contacting {}",
                sanitize_url_for_log(url)
            )))
        })
    }

    fn check_common_status(
        &self,
        status: StatusCode,
        resp: &Response,
        auth: Option<&AuthHeader>,
    ) -> Result<(), McpCallError> {
        if status.is_redirection() {
            return Err(McpCallError::Other(KeyringError::UnsafeEndpoint(format!(
                "upstream MCP endpoint returned HTTP {} redirect; refusing to follow or forward credentials",
                status.as_u16()
            ))));
        }

        if status == StatusCode::UNAUTHORIZED {
            let www_authenticate = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(|raw| sanitize_and_cap_text(raw, auth, MAX_ERROR_SNIPPET_BYTES))
                .filter(|s| !s.is_empty());
            return Err(McpCallError::Unauthorized { www_authenticate });
        }

        Ok(())
    }

    async fn read_sse_jsonrpc_result(
        &self,
        resp: Response,
        expected_id: u64,
    ) -> KeyringResult<Value> {
        let cap = self.config.max_upstream_response_bytes;
        if let Some(content_len) = resp.content_length() {
            if content_len > cap as u64 {
                return Err(KeyringError::Upstream(format!(
                    "upstream MCP response Content-Length ({content_len} bytes) exceeds max_upstream_response_bytes ({cap} bytes)"
                )));
            }
        }

        let mut total_bytes: usize = 0;
        let mut utf8_remainder: Vec<u8> = Vec::new();
        let mut parser = IncrementalSseParser::default();
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|_| {
                KeyringError::Upstream("failed reading upstream MCP SSE stream".to_string())
            })?;
            total_bytes = total_bytes.saturating_add(chunk.len());
            if total_bytes > cap {
                return Err(KeyringError::Upstream(format!(
                    "upstream MCP response exceeded max_upstream_response_bytes ({cap} bytes)"
                )));
            }

            utf8_remainder.extend_from_slice(&chunk);
            let valid_len = match std::str::from_utf8(&utf8_remainder) {
                Ok(_) => utf8_remainder.len(),
                Err(e) if e.error_len().is_none() => e.valid_up_to(),
                Err(_) => {
                    return Err(KeyringError::Upstream(
                        "MCP SSE response body was not valid UTF-8".to_string(),
                    ));
                }
            };

            if valid_len > 0 {
                let valid_str = std::str::from_utf8(&utf8_remainder[..valid_len])
                    .expect("validated UTF-8 prefix");
                let events = parser.push_str(valid_str);
                utf8_remainder.drain(..valid_len);
                for event in events {
                    if let Some(result) =
                        extract_jsonrpc_result_from_sse_event(&event, expected_id)?
                    {
                        return Ok(result);
                    }
                }
            }
        }

        if !utf8_remainder.is_empty() {
            return Err(KeyringError::Upstream(
                "MCP SSE response body ended with incomplete UTF-8 sequence".to_string(),
            ));
        }

        for event in parser.finish() {
            if let Some(result) = extract_jsonrpc_result_from_sse_event(&event, expected_id)? {
                return Ok(result);
            }
        }

        Err(KeyringError::Upstream(format!(
            "MCP SSE stream ended without a JSON-RPC response for request id {expected_id}"
        )))
    }

    async fn read_bounded_body(&self, resp: Response) -> KeyringResult<Vec<u8>> {
        let cap = self.config.max_upstream_response_bytes;
        if let Some(content_len) = resp.content_length() {
            if content_len > cap as u64 {
                return Err(KeyringError::Upstream(format!(
                    "upstream MCP response Content-Length ({content_len} bytes) exceeds max_upstream_response_bytes ({cap} bytes)"
                )));
            }
        }

        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|_| {
                KeyringError::Upstream("failed reading upstream MCP response stream".to_string())
            })?;
            if buf.len().saturating_add(chunk.len()) > cap {
                return Err(KeyringError::Upstream(format!(
                    "upstream MCP response exceeded max_upstream_response_bytes ({cap} bytes)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }

        Ok(buf)
    }

    async fn read_error_snippet(&self, resp: Response, auth: Option<&AuthHeader>) -> String {
        let read_limit = self
            .config
            .max_upstream_response_bytes
            .min(MAX_ERROR_READ_WINDOW_BYTES);
        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(Ok(chunk)) = stream.next().await {
            let remaining = read_limit.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= read_limit {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let sanitized = sanitize_and_cap_text(&text, auth, MAX_ERROR_SNIPPET_BYTES);
        if sanitized.is_empty() {
            String::new()
        } else {
            format!(": {sanitized}")
        }
    }
}

fn redact_keyring_error(err: KeyringError, auth: Option<&AuthHeader>) -> KeyringError {
    match err {
        KeyringError::Upstream(msg) => {
            KeyringError::Upstream(sanitize_and_cap_text(&msg, auth, MAX_ERROR_SNIPPET_BYTES))
        }
        other => other,
    }
}

fn sanitize_and_cap_text(raw: &str, auth: Option<&AuthHeader>, max_bytes: usize) -> String {
    let mut condensed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Some(auth_header) = auth {
        let raw_val = auth_header.value.as_str().trim();
        if !raw_val.is_empty() {
            condensed = condensed.replace(raw_val, "[REDACTED]");
            // Also scrub any scheme-stripped credential segment (e.g., "Bearer <tok>", "Token <key>").
            if let Some(trailing) = raw_val.split_whitespace().last() {
                if trailing != raw_val && trailing.len() >= 4 {
                    condensed = condensed.replace(trailing, "[REDACTED]");
                }
            }
        }
    }
    if condensed.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !condensed.is_char_boundary(end) {
            end -= 1;
        }
        condensed.truncate(end);
        condensed.push_str("...");
    }
    condensed
}

fn extract_media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn sanitize_url_for_log(url: &Url) -> String {
    let host = url.host_str().unwrap_or("<unknown>");
    match url.port() {
        Some(port) => format!("{}://{}:{}{}", url.scheme(), host, port, url.path()),
        None => format!("{}://{}{}", url.scheme(), host, url.path()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_header_debug_redacts_secret_value() {
        let h = AuthHeader::custom("X-API-Key", "super-secret-sentinel-9999");
        let rendered = format!("{h:?}");
        assert!(rendered.contains("X-API-Key"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("super-secret-sentinel-9999"));
    }

    #[test]
    fn endpoint_validation_enforces_https_and_loopback_opt_in() {
        assert!(validate_mcp_endpoint_url("https://mcp.example.com/v1", false).is_ok());
        assert!(validate_mcp_endpoint_url("http://mcp.example.com/v1", false).is_err());
        assert!(validate_mcp_endpoint_url("http://mcp.example.com/v1", true).is_err());
        assert!(validate_mcp_endpoint_url("http://127.0.0.1:8080/mcp", false).is_err());
        assert!(validate_mcp_endpoint_url("http://127.0.0.1:8080/mcp", true).is_ok());
        assert!(validate_mcp_endpoint_url("http://[::1]:8080/mcp", true).is_ok());
        assert!(validate_mcp_endpoint_url("https://user:pass@mcp.example.com/v1", false).is_err());
    }

    #[test]
    fn session_cache_enforces_bounded_cap_and_endpoint_eviction() {
        let mut cache = SessionCache::default();
        let url_a = Url::parse("https://a.example.com/mcp").expect("url a");
        let url_b = Url::parse("https://b.example.com/mcp").expect("url b");

        for i in 0..(MAX_CACHED_MCP_SESSIONS + 16) {
            let auth = AuthHeader::bearer(format!("tok-{i:04}"));
            let key = SessionCacheKey::from_url_and_auth(&url_a, Some(&auth));
            cache.insert(
                key,
                CachedSession {
                    session_id: Some(format!("sess-{i}")),
                    protocol_version: "2025-06-18".to_string(),
                },
            );
        }
        assert_eq!(cache.entries.len(), MAX_CACHED_MCP_SESSIONS);

        // Oldest entries were evicted FIFO while newest remain cached.
        let oldest_key =
            SessionCacheKey::from_url_and_auth(&url_a, Some(&AuthHeader::bearer("tok-0000")));
        let newest_key = SessionCacheKey::from_url_and_auth(
            &url_a,
            Some(&AuthHeader::bearer(format!(
                "tok-{:04}",
                MAX_CACHED_MCP_SESSIONS + 15
            ))),
        );
        assert!(cache.get(&oldest_key).is_none());
        assert!(cache.get(&newest_key).is_some());

        // Endpoint-scoped eviction drops url_a without touching url_b.
        let b_key = SessionCacheKey::from_url_and_auth(&url_b, None);
        cache.insert(
            b_key.clone(),
            CachedSession {
                session_id: Some("sess-b".to_string()),
                protocol_version: "2025-06-18".to_string(),
            },
        );
        cache.remove_endpoint(url_a.as_str());
        assert!(cache.get(&newest_key).is_none());
        assert!(cache.get(&b_key).is_some());
        assert_eq!(cache.entries.len(), 1);
    }
}
