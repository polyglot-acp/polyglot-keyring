//! Centralized runtime configuration and protocol bounds for `polyglot-keyring`.
//!
//! Origin: `AGENTS.md` Section 4 (zero ungrounded magic constants in business logic).
//! Purpose / invariant: Every timeout, response ceiling, refresh lead margin, and search cap is
//! centralized here with explicit physical/protocol rationale and caller override support.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Operational configuration injected into [`crate::gateway::KeyringGateway`] and sub-engines.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyringConfig {
    /// Upstream HTTP connect and request timeout for MCP/OAuth metadata and tool calls
    /// (bounded to prevent hung agent tool turns on unresponsive remote servers).
    pub http_timeout: Duration,

    /// Lead margin before an OAuth access token's `expires_at` timestamp at which an incoming
    /// tool call proactively triggers on-demand single-flight refresh (covers clock skew and
    /// RTT so the upstream hop does not fail mid-flight).
    pub refresh_lead_window: Duration,

    /// Maximum wait time for the ephemeral `127.0.0.1:0/callback` listener before closing the
    /// local socket automatically when a user abandons browser authorization.
    pub oauth_callback_timeout: Duration,

    /// Maximum UTF-8 response payload size accepted from upstream OAuth metadata or MCP HTTP
    /// endpoints (4 MiB memory safety cap protecting Desktop and Mobile hosts).
    pub max_upstream_response_bytes: usize,

    /// Default number of tool matches returned by `external_mcp.search` when the caller omits
    /// `limit` (keeps agent context budgets compact).
    pub default_search_limit: usize,

    /// Hard upper bound on `external_mcp.search` results per call (matches schema `maximum: 100`).
    pub max_search_limit: usize,

    /// Default client display name advertised during RFC 7591 Dynamic Client Registration.
    pub oauth_client_name: String,

    /// MCP protocol version advertised in `MCP-Protocol-Version` and `initialize`.
    pub mcp_protocol_version: String,

    /// Permits `http://127.0.0.1` / `http://[::1]` connector endpoints strictly for local
    /// loopback integration tests or opt-in local development servers. Must stay `false` in
    /// production defaults so remote connectors strictly require `https://`.
    pub allow_insecure_loopback: bool,
}

impl Default for KeyringConfig {
    fn default() -> Self {
        Self {
            http_timeout: Duration::from_secs(30),
            refresh_lead_window: Duration::from_secs(60),
            oauth_callback_timeout: Duration::from_secs(300),
            max_upstream_response_bytes: 4 * 1024 * 1024,
            default_search_limit: 15,
            max_search_limit: 100,
            oauth_client_name: "Polyglot".to_string(),
            mcp_protocol_version: "2025-06-18".to_string(),
            allow_insecure_loopback: false,
        }
    }
}
