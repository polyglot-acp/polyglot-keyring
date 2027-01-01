//! Standard OAuth 2.1 metadata discovery:
//! - RFC 9728 OAuth 2.0 Protected Resource Metadata (`WWW-Authenticate` + `.well-known`)
//! - RFC 8414 OAuth 2.0 Authorization Server Metadata (with OIDC Discovery fallback)
//!
//! - **Upstream callers:** `crate::gateway` and `oauth` tests.
//! - **Downstream callees:** `reqwest`, `url`, `crate::config::KeyringConfig`,
//!   and `crate::oauth::{validate_oauth_endpoint_url, read_bounded_body}`.

use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::oauth::pkce::PKCE_METHOD_S256;
use crate::oauth::{read_bounded_body, validate_oauth_endpoint_url};

const WELL_KNOWN_PROTECTED_RESOURCE: &str = "/.well-known/oauth-protected-resource";
const WELL_KNOWN_AUTH_SERVER: &str = "/.well-known/oauth-authorization-server";
const WELL_KNOWN_OIDC_CONFIG: &str = "/.well-known/openid-configuration";

/// RFC 9728 Protected Resource Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    /// Protected resource identifier URL (RFC 8707 `resource`).
    pub resource: String,
    /// Ordered list of OAuth 2.0 authorization server issuer URLs protecting this resource.
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// Scopes understood by the protected resource.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Supported methods for presenting Bearer tokens (e.g., `["header"]`).
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,
    /// Optional human-readable resource display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    /// Optional URL to human-readable resource documentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
}

/// RFC 8414 Authorization Server Metadata (also compatible with OIDC Discovery 1.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    /// Authorization server's issuer identifier URL.
    pub issuer: String,
    /// URL of the authorization endpoint.
    pub authorization_endpoint: String,
    /// URL of the token endpoint.
    pub token_endpoint: String,
    /// Optional RFC 7591 Dynamic Client Registration endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// Optional RFC 7009 Token Revocation endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// Scopes advertised by the authorization server.
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    /// Supported OAuth response types (must include `"code"` if present).
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    /// Supported OAuth grant types.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    /// Supported token endpoint authentication methods.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// Supported PKCE code challenge methods (must include `"S256"` per RFC 8414 §2 / MCP 2025-06-18).
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    /// RFC 9207 flag indicating whether the authorization response includes an `iss` parameter.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

/// Aggregated result of standard RFC 9728 + RFC 8414/OIDC OAuth 2.1 discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredOAuth {
    /// Canonical protected resource identifier bound into RFC 8707 `resource` parameters.
    pub resource: String,
    /// Protected Resource Metadata if advertised by the resource server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_resource: Option<ProtectedResourceMetadata>,
    /// Validated Authorization Server Metadata.
    pub authorization_server: AuthorizationServerMetadata,
    /// Optional scope hint parsed from a `401 WWW-Authenticate: Bearer ... scope="..."` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_scope: Option<String>,
}

#[derive(Clone, Copy)]
enum PrmDiscoverySource {
    /// Retrieved via explicit `401 WWW-Authenticate resource_metadata="..."` or path-scoped well-known.
    Exact,
    /// Retrieved via fallback root `/.well-known/oauth-protected-resource`.
    RootWellKnown,
}

enum JsonFetchOutcome<T> {
    Found(T),
    NotFound,
    HttpStatus(u16),
}

/// Parses an RFC 9728 / RFC 6750 `WWW-Authenticate` header for a `Bearer` challenge containing
/// `resource_metadata="..."` and an optional `scope="..."`.
///
/// Handles multiple comma-separated challenges, case-insensitive scheme/parameter names,
/// quoted-string escapes (`\"`, `\\`), and unquoted token parameter values.
pub fn parse_www_authenticate_resource_metadata(
    header_value: &str,
) -> Option<(String, Option<String>)> {
    let bytes = header_value.as_bytes();
    let len = bytes.len();
    let mut pos = 0;

    while pos < len {
        skip_ws_and_commas(bytes, &mut pos);
        if pos >= len {
            break;
        }

        let scheme = match read_token(header_value, &mut pos) {
            Some(tok) => tok,
            None => {
                pos += 1;
                continue;
            }
        };

        let is_bearer = scheme.eq_ignore_ascii_case("Bearer");
        let mut resource_metadata: Option<String> = None;
        let mut scope: Option<String> = None;

        // Parse auth-params belonging to this challenge until the next challenge or EOF.
        loop {
            skip_ws(bytes, &mut pos);
            if pos >= len {
                break;
            }

            // A comma may separate auth-params of the current challenge OR start a new challenge.
            if bytes[pos] == b',' {
                pos += 1;
                skip_ws(bytes, &mut pos);
                if pos >= len {
                    break;
                }
                // Peek ahead: if the next token is NOT followed by '=', it is a new auth-scheme.
                if !looks_like_auth_param(header_value, pos) {
                    break;
                }
            } else if !looks_like_auth_param(header_value, pos) {
                // Token68 or unexpected delimiter; skip past this token to avoid infinite loop.
                if read_token(header_value, &mut pos).is_none() {
                    pos += 1;
                }
                continue;
            }

            let key = match read_token(header_value, &mut pos) {
                Some(k) => k,
                None => break,
            };
            skip_ws(bytes, &mut pos);
            if pos >= len || bytes[pos] != b'=' {
                break;
            }
            pos += 1; // consume '='
            skip_ws(bytes, &mut pos);

            let value = if pos < len && bytes[pos] == b'"' {
                read_quoted_string(header_value, &mut pos)?
            } else {
                read_token(header_value, &mut pos).unwrap_or_default()
            };

            if is_bearer {
                if key.eq_ignore_ascii_case("resource_metadata") && !value.trim().is_empty() {
                    resource_metadata = Some(value.trim().to_string());
                } else if key.eq_ignore_ascii_case("scope") && !value.trim().is_empty() {
                    scope = Some(value.trim().to_string());
                }
            }
        }

        if is_bearer {
            if let Some(rm) = resource_metadata {
                return Some((rm, scope));
            }
        }
    }

    None
}

/// Discovers OAuth 2.1 Protected Resource Metadata (RFC 9728) and Authorization Server Metadata
/// (RFC 8414 with OIDC Discovery fallback) dynamically for any standard remote MCP endpoint.
pub async fn discover_oauth_metadata(
    http: &reqwest::Client,
    config: &KeyringConfig,
    endpoint_url: &str,
) -> KeyringResult<DiscoveredOAuth> {
    let endpoint = validate_oauth_endpoint_url(endpoint_url, config)?;

    // Step 1: Probe endpoint_url for 401 + WWW-Authenticate: Bearer resource_metadata="..."
    let mut challenge_scope: Option<String> = None;
    let mut explicit_prm_url: Option<String> = None;

    if let Ok(resp) = http
        .get(endpoint.clone())
        .header(ACCEPT, "application/json")
        .send()
        .await
    {
        if resp.status() == StatusCode::UNAUTHORIZED {
            for header_val in resp.headers().get_all(WWW_AUTHENTICATE) {
                if let Ok(raw) = header_val.to_str() {
                    if let Some((rm_url, scope)) = parse_www_authenticate_resource_metadata(raw) {
                        explicit_prm_url = Some(rm_url);
                        challenge_scope = scope;
                        break;
                    }
                }
            }
        }
    }

    // Step 2: Fetch Protected Resource Metadata (explicit WWW-Authenticate URL or RFC 9728 well-known)
    let protected_resource = if let Some(prm_url) = explicit_prm_url {
        let validated_prm = validate_oauth_endpoint_url(&prm_url, config)?;
        match fetch_json_response::<ProtectedResourceMetadata>(
            http,
            config,
            &validated_prm,
            "protected resource metadata",
        )
        .await?
        {
            JsonFetchOutcome::Found(prm) => {
                validate_protected_resource_metadata(
                    &prm,
                    &endpoint,
                    PrmDiscoverySource::Exact,
                    config,
                )?;
                Some(prm)
            }
            JsonFetchOutcome::NotFound => {
                return Err(KeyringError::OAuth(
                    "protected resource metadata endpoint returned HTTP 404".to_string(),
                ));
            }
            JsonFetchOutcome::HttpStatus(code) => {
                return Err(KeyringError::OAuth(format!(
                    "protected resource metadata endpoint returned HTTP {code}"
                )));
            }
        }
    } else {
        fetch_well_known_protected_resource(http, config, &endpoint).await?
    };

    // Step 3: Determine Authorization Server issuer (PRM authorization_servers[0] or endpoint origin)
    let issuer_raw = protected_resource
        .as_ref()
        .and_then(|prm| prm.authorization_servers.first())
        .cloned()
        .unwrap_or_else(|| origin_string(&endpoint));

    let issuer_url = validate_oauth_endpoint_url(&issuer_raw, config)?;

    // Step 4: Fetch RFC 8414 Authorization Server Metadata (with OIDC Discovery fallback on 404)
    let authorization_server =
        fetch_authorization_server_metadata(http, config, &issuer_url).await?;

    // Step 5: Enforce OAuth 2.1 security invariants on discovered AS metadata
    validate_authorization_server_metadata(&authorization_server, &issuer_url, config)?;

    let resource = protected_resource
        .as_ref()
        .map(|prm| prm.resource.clone())
        .unwrap_or_else(|| endpoint.as_str().to_string());

    Ok(DiscoveredOAuth {
        resource,
        protected_resource,
        authorization_server,
        challenge_scope,
    })
}

async fn fetch_well_known_protected_resource(
    http: &reqwest::Client,
    config: &KeyringConfig,
    endpoint: &Url,
) -> KeyringResult<Option<ProtectedResourceMetadata>> {
    let candidates = build_protected_resource_well_known_urls(endpoint)?;
    for (candidate, source) in candidates {
        match fetch_json_response::<ProtectedResourceMetadata>(
            http,
            config,
            &candidate,
            "protected resource metadata",
        )
        .await?
        {
            JsonFetchOutcome::Found(prm) => {
                validate_protected_resource_metadata(&prm, endpoint, source, config)?;
                return Ok(Some(prm));
            }
            JsonFetchOutcome::NotFound | JsonFetchOutcome::HttpStatus(_) => continue,
        }
    }
    Ok(None)
}

async fn fetch_authorization_server_metadata(
    http: &reqwest::Client,
    config: &KeyringConfig,
    issuer_url: &Url,
) -> KeyringResult<AuthorizationServerMetadata> {
    let candidates = build_authorization_server_well_known_urls(issuer_url)?;
    let mut last_error: Option<KeyringError> = None;

    for candidate in candidates {
        match fetch_json_response::<AuthorizationServerMetadata>(
            http,
            config,
            &candidate,
            "authorization server metadata",
        )
        .await
        {
            Ok(JsonFetchOutcome::Found(doc)) => return Ok(doc),
            Ok(JsonFetchOutcome::NotFound) => continue,
            Ok(JsonFetchOutcome::HttpStatus(code)) => {
                last_error = Some(KeyringError::OAuth(format!(
                    "authorization server metadata endpoint returned HTTP {code}"
                )));
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        KeyringError::OAuth(
            "authorization server metadata discovery returned 404 on all RFC 8414 and OIDC well-known paths".to_string(),
        )
    }))
}

async fn fetch_json_response<T: for<'de> Deserialize<'de>>(
    http: &reqwest::Client,
    config: &KeyringConfig,
    url: &Url,
    label: &str,
) -> KeyringResult<JsonFetchOutcome<T>> {
    let resp = http
        .get(url.clone())
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|err| KeyringError::OAuth(format!("failed to fetch {label}: {err}")))?;

    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(JsonFetchOutcome::NotFound);
    }
    if !status.is_success() {
        return Ok(JsonFetchOutcome::HttpStatus(status.as_u16()));
    }

    let body = read_bounded_body(resp, config.max_upstream_response_bytes).await?;
    let parsed = serde_json::from_slice(&body)
        .map_err(|err| KeyringError::OAuth(format!("invalid {label} JSON: {err}")))?;
    Ok(JsonFetchOutcome::Found(parsed))
}

/// Builds RFC 9728 Section 3.1 well-known candidate URLs for a protected resource endpoint.
fn build_protected_resource_well_known_urls(
    endpoint: &Url,
) -> KeyringResult<Vec<(Url, PrmDiscoverySource)>> {
    let origin = origin_string(endpoint);
    let trimmed_path = endpoint.path().trim_end_matches('/');
    let mut urls = Vec::new();

    if !trimmed_path.is_empty() && trimmed_path != "/" {
        let path_specific = format!("{origin}{WELL_KNOWN_PROTECTED_RESOURCE}{trimmed_path}");
        let parsed = Url::parse(&path_specific).map_err(|err| {
            KeyringError::OAuth(format!(
                "failed to construct path-scoped PRM well-known URL: {err}"
            ))
        })?;
        urls.push((parsed, PrmDiscoverySource::Exact));
    }

    let root = format!("{origin}{WELL_KNOWN_PROTECTED_RESOURCE}");
    let parsed_root = Url::parse(&root).map_err(|err| {
        KeyringError::OAuth(format!(
            "failed to construct root PRM well-known URL: {err}"
        ))
    })?;
    urls.push((parsed_root, PrmDiscoverySource::RootWellKnown));

    Ok(urls)
}

/// Builds RFC 8414 Section 3.1 and OIDC Discovery 1.0 candidate URLs for an issuer URL.
fn build_authorization_server_well_known_urls(issuer: &Url) -> KeyringResult<Vec<Url>> {
    let origin = origin_string(issuer);
    let trimmed_path = issuer.path().trim_end_matches('/');
    let mut raw_candidates = Vec::new();

    if trimmed_path.is_empty() || trimmed_path == "/" {
        raw_candidates.push(format!("{origin}{WELL_KNOWN_AUTH_SERVER}"));
        raw_candidates.push(format!("{origin}{WELL_KNOWN_OIDC_CONFIG}"));
    } else {
        // RFC 8414 Section 3.1 path insertion between host and issuer path component.
        raw_candidates.push(format!("{origin}{WELL_KNOWN_AUTH_SERVER}{trimmed_path}"));
        // OIDC path insertion (used by MCP OAuth 2025-06-18 fallback order).
        raw_candidates.push(format!("{origin}{WELL_KNOWN_OIDC_CONFIG}{trimmed_path}"));
        // Classic OIDC Discovery 1.0 Section 4 path suffix append.
        raw_candidates.push(format!("{origin}{trimmed_path}{WELL_KNOWN_OIDC_CONFIG}"));
    }

    raw_candidates
        .into_iter()
        .map(|raw| {
            Url::parse(&raw).map_err(|err| {
                KeyringError::OAuth(format!(
                    "failed to construct authorization server discovery URL: {err}"
                ))
            })
        })
        .collect()
}

/// Enforces RFC 9728 §2 and §3.3 protected resource binding to prevent cross-resource token
/// impersonation (RFC 9728 §7.3).
fn validate_protected_resource_metadata(
    prm: &ProtectedResourceMetadata,
    endpoint: &Url,
    source: PrmDiscoverySource,
    config: &KeyringConfig,
) -> KeyringResult<()> {
    if prm.resource.trim().is_empty() {
        return Err(KeyringError::OAuth(
            "protected resource metadata missing required 'resource' identifier (RFC 9728 §2)"
                .to_string(),
        ));
    }

    let advertised = validate_oauth_endpoint_url(&prm.resource, config)?;
    if origin_string(&advertised) != origin_string(endpoint) {
        return Err(KeyringError::OAuth(
            "protected resource metadata 'resource' origin mismatch (RFC 9728 §3.3)".to_string(),
        ));
    }

    let advertised_path = normalize_path(advertised.path());
    let endpoint_path = normalize_path(endpoint.path());
    let path_matches = match source {
        PrmDiscoverySource::Exact => {
            advertised_path == endpoint_path && advertised.query() == endpoint.query()
        }
        PrmDiscoverySource::RootWellKnown => {
            advertised_path.is_empty()
                || advertised_path == endpoint_path
                || endpoint_path.starts_with(&format!("{advertised_path}/"))
        }
    };

    if !path_matches {
        return Err(KeyringError::OAuth(
            "protected resource metadata 'resource' path does not match endpoint (RFC 9728 §3.3)"
                .to_string(),
        ));
    }

    for server in &prm.authorization_servers {
        validate_oauth_endpoint_url(server, config)?;
    }
    Ok(())
}

fn validate_authorization_server_metadata(
    metadata: &AuthorizationServerMetadata,
    expected_issuer: &Url,
    config: &KeyringConfig,
) -> KeyringResult<()> {
    let advertised_issuer = validate_oauth_endpoint_url(&metadata.issuer, config)?;

    // RFC 8414 Section 3.3: advertised issuer must match the discovered issuer URL.
    if normalize_issuer_for_discovery(&advertised_issuer)
        != normalize_issuer_for_discovery(expected_issuer)
    {
        return Err(KeyringError::OAuth(
            "authorization server metadata issuer mismatch (RFC 8414 Section 3.3)".to_string(),
        ));
    }

    validate_oauth_endpoint_url(&metadata.authorization_endpoint, config)?;
    validate_oauth_endpoint_url(&metadata.token_endpoint, config)?;

    if let Some(ref reg) = metadata.registration_endpoint {
        validate_oauth_endpoint_url(reg, config)?;
    }
    if let Some(ref rev) = metadata.revocation_endpoint {
        validate_oauth_endpoint_url(rev, config)?;
    }

    // RFC 8414 §2 & MCP 2025-06-18: omitting `code_challenge_methods_supported` indicates no PKCE
    // support; unconditionally require `"S256"`.
    if !metadata
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == PKCE_METHOD_S256)
    {
        return Err(KeyringError::OAuth(
            "authorization server does not advertise required PKCE S256 support".to_string(),
        ));
    }

    if !metadata.response_types_supported.is_empty()
        && !metadata
            .response_types_supported
            .iter()
            .any(|rt| rt == "code")
    {
        return Err(KeyringError::OAuth(
            "authorization server does not support OAuth 2.1 authorization code response_type"
                .to_string(),
        ));
    }

    Ok(())
}

fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/" {
        ""
    } else {
        trimmed
    }
}

fn normalize_issuer_for_discovery(url: &Url) -> String {
    url.as_str().trim_end_matches('/').to_string()
}

fn origin_string(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn skip_ws_and_commas(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b',') {
        *pos += 1;
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn read_token(input: &str, pos: &mut usize) -> Option<String> {
    let bytes = input.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && is_tchar(bytes[*pos]) {
        *pos += 1;
    }
    if *pos > start {
        Some(input[start..*pos].to_string())
    } else {
        None
    }
}

fn looks_like_auth_param(input: &str, start: usize) -> bool {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && is_tchar(bytes[i]) {
        i += 1;
    }
    if i == start {
        return false;
    }
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i < bytes.len() && bytes[i] == b'='
}

fn read_quoted_string(input: &str, pos: &mut usize) -> Option<String> {
    let bytes = input.as_bytes();
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return None;
    }
    *pos += 1; // opening quote

    let mut out = String::new();
    let mut chars = input[*pos..].char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match ch {
            '\\' => {
                if let Some((_, escaped)) = chars.next() {
                    out.push(escaped);
                } else {
                    return None;
                }
            }
            '"' => {
                *pos += offset + 1;
                return Some(out);
            }
            other => out.push(other),
        }
    }
    None
}
