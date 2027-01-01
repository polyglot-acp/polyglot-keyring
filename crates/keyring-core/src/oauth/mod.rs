//! Vendor-neutral OAuth 2.1 discovery, dynamic client registration (DCR), PKCE S256,
//! ephemeral loopback callback handling, on-demand single-flight token refresh, and
//! RFC 7009 true revocation.
//!
//! - **Upstream callers:** `crate::gateway` and `oauth` integration test suites.
//! - **Downstream callees:** `reqwest`, `sha2`, `rand`, `base64`, `url`, `zeroize`,
//!   `tokio::net::TcpListener`, and `crate::config::KeyringConfig`.

pub mod callback;
pub mod client;
pub mod discovery;
pub mod pkce;
pub mod refresh;
pub mod revoke;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::StreamExt;
use reqwest::redirect::Policy;
use serde::Deserialize;
use url::form_urlencoded;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};

pub use callback::{LoopbackCallbackHandle, ManualCallbackSubmitter, OAuthCallbackResult};
pub use client::{
    build_authorization_url, exchange_authorization_code, exchange_refresh_token,
    register_dynamic_client, AuthorizationCodeExchangeParams, AuthorizationRequestParams,
    OAuthTokenGrant, RefreshTokenExchangeParams, RegisteredOAuthClient,
};
pub use discovery::{
    discover_oauth_metadata, parse_www_authenticate_resource_metadata, AuthorizationServerMetadata,
    DiscoveredOAuth, ProtectedResourceMetadata,
};
pub use pkce::{generate_oauth_state, PkceChallenge, PKCE_METHOD_S256};
pub use refresh::{
    RefreshContext, RefreshOutcome, RefreshTrigger, RefreshableCredential, SingleFlightRefresher,
};
pub use revoke::{revoke_remote_tokens, revoke_remote_tokens_with_params, RevokeTokensParams};

/// Builds a hardened [`reqwest::Client`] for OAuth 2.1 endpoints.
///
/// Redirects are explicitly disabled (`Policy::none()`) so credentials, authorization codes,
/// refresh tokens, and client secrets are never forwarded across cross-origin redirects or
/// downgraded from HTTPS.
pub fn build_oauth_http_client(config: &KeyringConfig) -> KeyringResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(config.http_timeout)
        .redirect(Policy::none())
        .build()
        .map_err(|err| KeyringError::OAuth(format!("failed to construct OAuth HTTP client: {err}")))
}

/// Validates that an OAuth or MCP endpoint URL satisfies HTTPS and loopback safety invariants.
///
/// - Rejects embedded username/password credentials and URL fragments.
/// - Requires `https://` for all remote endpoints.
/// - Permits `http://` strictly for loopback IP literals (`127.0.0.1`, `[::1]`) when
///   `config.allow_insecure_loopback == true`.
pub fn validate_oauth_endpoint_url(raw_url: &str, config: &KeyringConfig) -> KeyringResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must not be empty".to_string(),
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| KeyringError::UnsafeEndpoint(format!("invalid endpoint URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must not contain embedded userinfo credentials".to_string(),
        ));
    }

    if parsed.fragment().is_some() {
        return Err(KeyringError::UnsafeEndpoint(
            "endpoint URL must not contain a URI fragment".to_string(),
        ));
    }

    let host = parsed.host().ok_or_else(|| {
        KeyringError::UnsafeEndpoint("endpoint URL must contain a valid host".to_string())
    })?;

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            let is_loopback_ip = match host {
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
                Host::Domain(_) => false,
            };
            if config.allow_insecure_loopback && is_loopback_ip {
                Ok(parsed)
            } else {
                Err(KeyringError::UnsafeEndpoint(
                    "non-HTTPS endpoint rejected (only loopback IP is permitted when allow_insecure_loopback is enabled)".to_string(),
                ))
            }
        }
        scheme => Err(KeyringError::UnsafeEndpoint(format!(
            "unsupported endpoint URL scheme '{scheme}'; expected https"
        ))),
    }
}

/// Constant-time byte slice equality check for CSRF `state` verification.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Reads an HTTP response body while strictly enforcing `max_bytes` before buffering in memory.
pub(crate) async fn read_bounded_body(
    response: reqwest::Response,
    max_bytes: usize,
) -> KeyringResult<Vec<u8>> {
    if let Some(content_len) = response.content_length() {
        if content_len > max_bytes as u64 {
            return Err(KeyringError::OAuth(format!(
                "upstream OAuth response exceeds configured limit of {max_bytes} bytes"
            )));
        }
    }

    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|err| {
            KeyringError::OAuth(format!("failed reading OAuth response body: {err}"))
        })?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(KeyringError::OAuth(format!(
                "upstream OAuth response exceeds configured limit of {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
struct OAuthErrorPayload {
    #[serde(default)]
    error: Option<String>,
}

/// Extracts only a sanitized RFC 6749 `error` code from a failed OAuth JSON response body.
///
/// Never echoes raw response bodies or free-form upstream strings into errors or logs to prevent
/// accidental secret reflection.
pub(crate) fn extract_sanitized_oauth_error_code(body: &[u8]) -> Option<String> {
    let parsed: OAuthErrorPayload = serde_json::from_slice(body).ok()?;
    let code = parsed.error?;
    sanitize_oauth_error_code(&code)
}

/// Validates that an OAuth error code consists strictly of bounded ASCII token characters.
pub(crate) fn sanitize_oauth_error_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Returns `true` when the client is configured for RFC 6749 §2.3.1 `client_secret_basic`
/// authentication and both `client_id` and `client_secret` are non-empty.
pub(crate) fn uses_client_secret_basic(
    auth_method: Option<&str>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> bool {
    auth_method.is_some_and(|m| m.trim().eq_ignore_ascii_case("client_secret_basic"))
        && client_id.is_some_and(|id| !id.trim().is_empty())
        && client_secret.is_some_and(|sec| !sec.is_empty())
}

/// Encodes an HTTP Basic `Authorization` header value per RFC 6749 §2.3.1
/// (`application/x-www-form-urlencoded` encoding of `client_id` and `client_secret` prior to
/// Base64 encoding) using zeroized temporary buffers.
pub(crate) fn build_client_secret_basic_header(
    client_id: &str,
    client_secret: &str,
) -> Zeroizing<String> {
    let encoded_id: String = form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    let encoded_secret = Zeroizing::new(
        form_urlencoded::byte_serialize(client_secret.as_bytes()).collect::<String>(),
    );
    let combined = Zeroizing::new(format!("{encoded_id}:{}", encoded_secret.as_str()));
    Zeroizing::new(format!(
        "Basic {}",
        BASE64_STANDARD.encode(combined.as_bytes())
    ))
}
