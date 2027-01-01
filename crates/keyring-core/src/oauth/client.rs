//! RFC 7591 Dynamic Client Registration (DCR), OAuth 2.1 authorization URL construction,
//! authorization code exchange (with CSRF `state`, PKCE `S256`, RFC 8707 `resource`, and
//! RFC 9207 `iss` mix-up protection), and refresh token exchange.
//!
//! - **Upstream callers:** `crate::oauth::refresh`, `crate::gateway`, and `oauth` tests.
//! - **Downstream callees:** `reqwest`, `url`, `chrono`, `zeroize`,
//!   `crate::config::KeyringConfig`, `crate::oauth::discovery`, `crate::oauth::pkce`,
//!   `crate::oauth::callback`.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use url::form_urlencoded;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::oauth::callback::OAuthCallbackResult;
use crate::oauth::discovery::AuthorizationServerMetadata;
use crate::oauth::pkce::PkceChallenge;
use crate::oauth::{
    build_client_secret_basic_header, constant_time_eq, extract_sanitized_oauth_error_code,
    read_bounded_body, uses_client_secret_basic, validate_oauth_endpoint_url,
};

/// Upper clamp (10 years) on upstream `expires_in` seconds to prevent `chrono::Duration` overflow.
const MAX_EXPIRES_IN_SECONDS: u64 = 10 * 365 * 24 * 60 * 60;

/// Public or confidential OAuth client credentials obtained via RFC 7591 DCR or static config.
///
/// Automatically zeroizes `client_secret` on drop and redacts it in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RegisteredOAuthClient {
    /// Registered OAuth `client_id`.
    #[zeroize(skip)]
    pub client_id: String,
    /// Optional confidential `client_secret` if issued by the authorization server.
    pub client_secret: Option<String>,
    /// Token endpoint authentication method (typically `"none"` for public native clients).
    #[zeroize(skip)]
    pub token_endpoint_auth_method: String,
}

impl std::fmt::Debug for RegisteredOAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredOAuthClient")
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .finish()
    }
}

/// Parameters for constructing a standard OAuth 2.1 authorization redirect URL.
#[derive(Debug, Clone)]
pub struct AuthorizationRequestParams<'a> {
    /// Authorization server's `authorization_endpoint` URL.
    pub authorization_endpoint: &'a str,
    /// Registered OAuth `client_id`.
    pub client_id: &'a str,
    /// Ephemeral local loopback redirect URI (`http://127.0.0.1:<port>/callback`).
    pub redirect_uri: &'a str,
    /// PKCE `S256` challenge pair.
    pub pkce: &'a PkceChallenge,
    /// High-entropy CSRF `state` token.
    pub state: &'a str,
    /// Canonical RFC 8707 `resource` indicator for the target MCP server.
    pub resource: &'a str,
    /// Optional space-separated scopes to request.
    pub scopes: &'a [String],
}

/// Borrowed parameter bundle for [`exchange_authorization_code`].
///
/// Redacts `pkce_verifier` and callback `code` in [`std::fmt::Debug`].
pub struct AuthorizationCodeExchangeParams<'a> {
    /// Validated RFC 8414 / OIDC authorization server metadata.
    pub metadata: &'a AuthorizationServerMetadata,
    /// Registered OAuth client credentials.
    pub client: &'a RegisteredOAuthClient,
    /// CSRF `state` originally sent in the authorization redirect.
    pub expected_state: &'a str,
    /// Callback parameters received via loopback listener or manual submission.
    pub callback: &'a OAuthCallbackResult,
    /// Exact `redirect_uri` sent in the authorization request.
    pub redirect_uri: &'a str,
    /// Secret PKCE `code_verifier` paired with the authorization request's `code_challenge`.
    pub pkce_verifier: &'a str,
    /// Canonical RFC 8707 `resource` indicator.
    pub resource: &'a str,
}

impl std::fmt::Debug for AuthorizationCodeExchangeParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationCodeExchangeParams")
            .field("issuer", &self.metadata.issuer)
            .field("client", &self.client)
            .field("callback", &self.callback)
            .field("redirect_uri", &self.redirect_uri)
            .field("pkce_verifier", &"[REDACTED]")
            .field("resource", &self.resource)
            .finish()
    }
}

/// Borrowed parameter bundle for [`exchange_refresh_token`].
///
/// Redacts `client_secret` and `refresh_token` in [`std::fmt::Debug`].
pub struct RefreshTokenExchangeParams<'a> {
    /// Optional owning connector identifier attached to `KeyringError::AuthRequired` on `invalid_grant`.
    pub connector_id: Option<&'a str>,
    /// Authorization server's `token_endpoint` URL.
    pub token_endpoint: &'a str,
    /// Registered OAuth `client_id`.
    pub client_id: &'a str,
    /// Optional confidential `client_secret`.
    pub client_secret: Option<&'a str>,
    /// Optional token endpoint auth method (`"client_secret_basic"`, `"client_secret_post"`, or `"none"`).
    pub token_endpoint_auth_method: Option<&'a str>,
    /// Current rotating OAuth `refresh_token`.
    pub refresh_token: &'a str,
    /// Optional RFC 8707 `resource` indicator.
    pub resource: Option<&'a str>,
}

impl std::fmt::Debug for RefreshTokenExchangeParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshTokenExchangeParams")
            .field("connector_id", &self.connector_id)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("refresh_token", &"[REDACTED]")
            .field("resource", &self.resource)
            .finish()
    }
}

/// Token grant returned by an OAuth 2.1 token endpoint (`authorization_code` or `refresh_token`).
///
/// Automatically zeroizes `access_token` and `refresh_token` on drop and redacts them in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OAuthTokenGrant {
    /// Bearer access token.
    pub access_token: String,
    /// Optional rotating refresh token.
    pub refresh_token: Option<String>,
    /// Optional UTC expiration timestamp computed from `expires_in`.
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Scopes granted by the authorization server (parsed from space-delimited `scope`).
    #[zeroize(skip)]
    pub scopes: Vec<String>,
    /// OAuth token type (defaults to `"Bearer"`).
    #[zeroize(skip)]
    pub token_type: String,
}

impl std::fmt::Debug for OAuthTokenGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenGrant")
            .field("access_token", &"[REDACTED]")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .field("token_type", &self.token_type)
            .finish()
    }
}

#[derive(Serialize)]
struct DynamicClientRegistrationRequest<'a> {
    client_name: &'a str,
    redirect_uris: [&'a str; 1],
    grant_types: [&'static str; 2],
    response_types: [&'static str; 1],
    token_endpoint_auth_method: &'static str,
}

#[derive(Deserialize)]
struct DynamicClientRegistrationResponse {
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
}

/// Registers a public OAuth 2.1 client dynamically via RFC 7591, or bypasses DCR when a
/// pre-configured `static_client_id` is supplied.
pub async fn register_dynamic_client(
    http: &reqwest::Client,
    config: &KeyringConfig,
    metadata: &AuthorizationServerMetadata,
    redirect_uri: &str,
    static_client_id: Option<&str>,
) -> KeyringResult<RegisteredOAuthClient> {
    if let Some(static_id) = static_client_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(RegisteredOAuthClient {
            client_id: static_id.to_string(),
            client_secret: None,
            token_endpoint_auth_method: "none".to_string(),
        });
    }

    let reg_endpoint = metadata.registration_endpoint.as_deref().ok_or_else(|| {
        KeyringError::OAuth(
            "authorization server does not advertise registration_endpoint and no static_client_id was provided".to_string(),
        )
    })?;
    let reg_url = validate_oauth_endpoint_url(reg_endpoint, config)?;

    let req_body = DynamicClientRegistrationRequest {
        client_name: &config.oauth_client_name,
        redirect_uris: [redirect_uri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
    };

    let resp = http
        .post(reg_url)
        .header(ACCEPT, "application/json")
        .json(&req_body)
        .send()
        .await
        .map_err(|err| {
            KeyringError::OAuth(format!("dynamic client registration request failed: {err}"))
        })?;

    let status = resp.status();
    let body = read_bounded_body(resp, config.max_upstream_response_bytes).await?;

    if !status.is_success() {
        let err_detail = match extract_sanitized_oauth_error_code(&body) {
            Some(code) => format!("HTTP {} ({code})", status.as_u16()),
            None => format!("HTTP {}", status.as_u16()),
        };
        return Err(KeyringError::OAuth(format!(
            "dynamic client registration rejected: {err_detail}"
        )));
    }

    let parsed: DynamicClientRegistrationResponse =
        serde_json::from_slice(&body).map_err(|_| {
            KeyringError::OAuth("invalid dynamic client registration response JSON".to_string())
        })?;

    if parsed.client_id.trim().is_empty() {
        return Err(KeyringError::OAuth(
            "dynamic client registration returned an empty client_id".to_string(),
        ));
    }

    Ok(RegisteredOAuthClient {
        client_id: parsed.client_id,
        client_secret: parsed.client_secret.filter(|s| !s.is_empty()),
        token_endpoint_auth_method: parsed
            .token_endpoint_auth_method
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "none".to_string()),
    })
}

/// Constructs an OAuth 2.1 authorization URL with PKCE `S256`, CSRF `state`, RFC 8707 `resource`,
/// and optional `scope`.
pub fn build_authorization_url(
    config: &KeyringConfig,
    params: &AuthorizationRequestParams<'_>,
) -> KeyringResult<String> {
    let mut url = validate_oauth_endpoint_url(params.authorization_endpoint, config)?;

    if params.client_id.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "OAuth client_id must not be empty".to_string(),
        ));
    }
    if params.redirect_uri.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "OAuth redirect_uri must not be empty".to_string(),
        ));
    }
    if params.state.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "OAuth state must not be empty".to_string(),
        ));
    }
    if params.resource.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "OAuth RFC 8707 resource must not be empty".to_string(),
        ));
    }

    let joined_scopes = params
        .scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    {
        let mut query = url.query_pairs_mut();
        query.append_pair("response_type", "code");
        query.append_pair("client_id", params.client_id);
        query.append_pair("redirect_uri", params.redirect_uri);
        query.append_pair("code_challenge", &params.pkce.challenge);
        query.append_pair("code_challenge_method", params.pkce.method);
        query.append_pair("state", params.state);
        query.append_pair("resource", params.resource);
        if !joined_scopes.is_empty() {
            query.append_pair("scope", &joined_scopes);
        }
    }

    Ok(url.into())
}

/// Validates callback CSRF `state` and RFC 9207 `iss` (mix-up protection), then exchanges the
/// authorization `code` + PKCE `code_verifier` at the authorization server's `token_endpoint`.
pub async fn exchange_authorization_code(
    http: &reqwest::Client,
    config: &KeyringConfig,
    params: &AuthorizationCodeExchangeParams<'_>,
) -> KeyringResult<OAuthTokenGrant> {
    if params.expected_state.is_empty()
        || !constant_time_eq(
            params.expected_state.as_bytes(),
            params.callback.state.as_bytes(),
        )
    {
        return Err(KeyringError::OAuth(
            "OAuth callback state mismatch".to_string(),
        ));
    }

    // RFC 9207: strict mix-up defense whenever the AS advertises `iss` support (or supplies `iss`).
    let callback_iss = params.callback.iss.as_deref();
    if params
        .metadata
        .authorization_response_iss_parameter_supported
    {
        match callback_iss {
            Some(iss) if iss == params.metadata.issuer => {}
            Some(_) => {
                return Err(KeyringError::OAuth(
                    "OAuth callback issuer mismatch (RFC 9207 mix-up protection)".to_string(),
                ));
            }
            None => {
                return Err(KeyringError::OAuth(
                    "OAuth callback missing required iss parameter (RFC 9207)".to_string(),
                ));
            }
        }
    } else if let Some(iss) = callback_iss {
        if iss != params.metadata.issuer {
            return Err(KeyringError::OAuth(
                "OAuth callback issuer mismatch (RFC 9207 mix-up protection)".to_string(),
            ));
        }
    }

    if params.callback.code.trim().is_empty() {
        return Err(KeyringError::OAuth(
            "OAuth callback missing authorization code".to_string(),
        ));
    }
    if params.pkce_verifier.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "PKCE code_verifier must not be empty".to_string(),
        ));
    }

    let token_url = validate_oauth_endpoint_url(&params.metadata.token_endpoint, config)?;
    let use_basic = uses_client_secret_basic(
        Some(&params.client.token_endpoint_auth_method),
        Some(&params.client.client_id),
        params.client.client_secret.as_deref(),
    );
    let basic_auth = if use_basic {
        Some(build_client_secret_basic_header(
            &params.client.client_id,
            params.client.client_secret.as_deref().unwrap_or_default(),
        ))
    } else {
        None
    };

    let encoded_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code");
        form.append_pair("code", &params.callback.code);
        form.append_pair("redirect_uri", params.redirect_uri);
        form.append_pair("code_verifier", params.pkce_verifier);
        if !params.resource.trim().is_empty() {
            form.append_pair("resource", params.resource);
        }
        if !use_basic {
            form.append_pair("client_id", &params.client.client_id);
            if let Some(secret) = params
                .client
                .client_secret
                .as_deref()
                .filter(|s| !s.is_empty())
            {
                form.append_pair("client_secret", secret);
            }
        }
        form.finish()
    };

    post_token_request(
        http,
        config,
        token_url,
        encoded_body,
        basic_auth.as_deref().map(String::as_str),
        None,
    )
    .await
    .map_err(|err| match err {
        TokenEndpointError::InvalidGrant { status } => KeyringError::OAuth(format!(
            "token endpoint rejected request: HTTP {status} (invalid_grant)"
        )),
        TokenEndpointError::Other(e) => e,
    })
}

/// Exchanges a refresh token for a fresh access token (and optional rotated refresh token).
///
/// - When the authorization server responds with a client-error `invalid_grant` (expired or
///   revoked refresh token), maps cleanly to [`KeyringError::AuthRequired`] so callers prompt
///   interactive re-authorization without leaking secret material.
/// - Network errors, timeouts, 5xx responses, and non-`invalid_grant` errors stay
///   [`KeyringError::OAuth`] so transient failures never trigger false re-auth prompts.
/// - If the authorization server omits `refresh_token` in its response, the prior `refresh_token`
///   is preserved automatically.
pub async fn exchange_refresh_token(
    http: &reqwest::Client,
    config: &KeyringConfig,
    params: &RefreshTokenExchangeParams<'_>,
) -> KeyringResult<OAuthTokenGrant> {
    if params.refresh_token.trim().is_empty() {
        return Err(KeyringError::OAuth(
            "cannot refresh OAuth session without a refresh token".to_string(),
        ));
    }
    if params.client_id.trim().is_empty() {
        return Err(KeyringError::OAuth(
            "cannot refresh OAuth session without a client_id".to_string(),
        ));
    }

    let token_url = validate_oauth_endpoint_url(params.token_endpoint, config)?;
    let use_basic = uses_client_secret_basic(
        params.token_endpoint_auth_method,
        Some(params.client_id),
        params.client_secret,
    );
    let basic_auth = if use_basic {
        Some(build_client_secret_basic_header(
            params.client_id,
            params.client_secret.unwrap_or_default(),
        ))
    } else {
        None
    };

    let encoded_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token");
        form.append_pair("refresh_token", params.refresh_token);
        if !use_basic {
            form.append_pair("client_id", params.client_id);
            if let Some(secret) = params.client_secret.filter(|s| !s.is_empty()) {
                form.append_pair("client_secret", secret);
            }
        }
        if let Some(res) = params.resource.map(str::trim).filter(|s| !s.is_empty()) {
            form.append_pair("resource", res);
        }
        form.finish()
    };

    post_token_request(
        http,
        config,
        token_url,
        encoded_body,
        basic_auth.as_deref().map(String::as_str),
        Some(params.refresh_token),
    )
    .await
    .map_err(|err| match err {
        TokenEndpointError::InvalidGrant { .. } => KeyringError::AuthRequired {
            connector_id: params.connector_id.unwrap_or("unknown").to_string(),
            reason: "OAuth refresh token expired or revoked (invalid_grant); interactive re-authorization required".to_string(),
        },
        TokenEndpointError::Other(e) => e,
    })
}

enum TokenEndpointError {
    InvalidGrant { status: u16 },
    Other(KeyringError),
}

async fn post_token_request(
    http: &reqwest::Client,
    config: &KeyringConfig,
    token_url: url::Url,
    encoded_body: String,
    basic_auth_header: Option<&str>,
    fallback_refresh_token: Option<&str>,
) -> Result<OAuthTokenGrant, TokenEndpointError> {
    let mut req = http
        .post(token_url)
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(auth_val) = basic_auth_header {
        req = req.header(AUTHORIZATION, auth_val);
    }

    let resp = req.body(encoded_body).send().await.map_err(|err| {
        TokenEndpointError::Other(KeyringError::OAuth(format!(
            "token endpoint request failed: {err}"
        )))
    })?;

    let status = resp.status();
    let body = read_bounded_body(resp, config.max_upstream_response_bytes)
        .await
        .map_err(TokenEndpointError::Other)?;

    if !status.is_success() {
        let parsed_code = extract_sanitized_oauth_error_code(&body);
        if status.is_client_error() && parsed_code.as_deref() == Some("invalid_grant") {
            return Err(TokenEndpointError::InvalidGrant {
                status: status.as_u16(),
            });
        }
        let err_detail = match parsed_code {
            Some(code) => format!("HTTP {} ({code})", status.as_u16()),
            None => format!("HTTP {}", status.as_u16()),
        };
        return Err(TokenEndpointError::Other(KeyringError::OAuth(format!(
            "token endpoint rejected request: {err_detail}"
        ))));
    }

    let parsed: TokenEndpointResponse = serde_json::from_slice(&body).map_err(|_| {
        TokenEndpointError::Other(KeyringError::OAuth(
            "invalid token endpoint response JSON".to_string(),
        ))
    })?;

    if parsed.access_token.trim().is_empty() {
        return Err(TokenEndpointError::Other(KeyringError::OAuth(
            "token endpoint returned an empty access_token".to_string(),
        )));
    }

    let expires_at = parsed.expires_in.map(|secs| {
        let clamped = secs.min(MAX_EXPIRES_IN_SECONDS) as i64;
        Utc::now() + ChronoDuration::seconds(clamped)
    });

    let scopes = parsed
        .scope
        .map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .unwrap_or_default();

    let refresh_token = parsed
        .refresh_token
        .filter(|t| !t.is_empty())
        .or_else(|| fallback_refresh_token.map(str::to_string));

    let token_type = parsed
        .token_type
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| "Bearer".to_string());

    Ok(OAuthTokenGrant {
        access_token: parsed.access_token,
        refresh_token,
        expires_at,
        scopes,
        token_type,
    })
}
