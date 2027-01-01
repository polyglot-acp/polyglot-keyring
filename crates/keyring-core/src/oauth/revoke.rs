//! RFC 7009 OAuth 2.0 Token Revocation ("true revocation").
//!
//! Never panics and never blocks local ciphertext erasure: when the upstream authorization server
//! does not advertise a `revocation_endpoint` or is unreachable, returns `(false, Some(note))`
//! with a strictly non-secret diagnostic note so the caller still atomically wipes local state.
//!
//! - **Upstream callers:** `crate::gateway` and `oauth` tests.
//! - **Downstream callees:** `reqwest`, `url`, `crate::config::KeyringConfig`,
//!   `crate::oauth::{validate_oauth_endpoint_url, read_bounded_body, build_client_secret_basic_header}`.

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use url::form_urlencoded;

use crate::config::KeyringConfig;
use crate::oauth::{
    build_client_secret_basic_header, extract_sanitized_oauth_error_code, read_bounded_body,
    uses_client_secret_basic, validate_oauth_endpoint_url,
};

/// Borrowed parameter bundle for [`revoke_remote_tokens_with_params`] supporting explicit
/// `token_endpoint_auth_method` selection (`"client_secret_basic"` vs `"client_secret_post"` / `"none"`).
///
/// Redacts `client_secret`, `access_token`, and `refresh_token` in [`std::fmt::Debug`].
pub struct RevokeTokensParams<'a> {
    /// Dynamically discovered RFC 7009 `revocation_endpoint` URL.
    pub revocation_endpoint: Option<&'a str>,
    /// Optional registered OAuth `client_id`.
    pub client_id: Option<&'a str>,
    /// Optional confidential `client_secret`.
    pub client_secret: Option<&'a str>,
    /// Optional token endpoint auth method (`"client_secret_basic"`, `"client_secret_post"`, or `"none"`).
    pub token_endpoint_auth_method: Option<&'a str>,
    /// Optional current access token to revoke.
    pub access_token: Option<&'a str>,
    /// Optional current refresh token to revoke (revoked first per RFC 7009).
    pub refresh_token: Option<&'a str>,
}

impl std::fmt::Debug for RevokeTokensParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevokeTokensParams")
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("has_access_token", &self.access_token.is_some())
            .field("has_refresh_token", &self.refresh_token.is_some())
            .finish()
    }
}

/// Attempts RFC 7009 token revocation against the dynamically discovered `revocation_endpoint`.
///
/// Revokes `refresh_token` first (preferred per RFC 7009 so associated access tokens are often
/// invalidated together), followed by `access_token`. Returns `(remote_revoked, remote_note)`.
pub async fn revoke_remote_tokens(
    http: &reqwest::Client,
    config: &KeyringConfig,
    revocation_endpoint: Option<&str>,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    access_token: Option<&str>,
    refresh_token: Option<&str>,
) -> (bool, Option<String>) {
    revoke_remote_tokens_with_params(
        http,
        config,
        &RevokeTokensParams {
            revocation_endpoint,
            client_id,
            client_secret,
            token_endpoint_auth_method: None,
            access_token,
            refresh_token,
        },
    )
    .await
}

/// Attempts RFC 7009 token revocation with explicit [`RevokeTokensParams`], including
/// RFC 6749 §2.3.1 `client_secret_basic` HTTP Basic authentication when configured.
pub async fn revoke_remote_tokens_with_params(
    http: &reqwest::Client,
    config: &KeyringConfig,
    params: &RevokeTokensParams<'_>,
) -> (bool, Option<String>) {
    let Some(endpoint_raw) = params
        .revocation_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            false,
            Some("authorization server did not advertise a revocation_endpoint".to_string()),
        );
    };

    let endpoint_url = match validate_oauth_endpoint_url(endpoint_raw, config) {
        Ok(url) => url,
        Err(_) => {
            return (
                false,
                Some("revocation_endpoint rejected by endpoint security policy".to_string()),
            );
        }
    };

    let refresh_opt = params
        .refresh_token
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let access_opt = params.access_token.map(str::trim).filter(|s| !s.is_empty());

    let mut targets: Vec<(&str, &str)> = Vec::with_capacity(2);
    if let Some(rt) = refresh_opt {
        targets.push((rt, "refresh_token"));
    }
    if let Some(at) = access_opt {
        if refresh_opt != Some(at) {
            targets.push((at, "access_token"));
        }
    }

    if targets.is_empty() {
        return (
            false,
            Some("no remote OAuth tokens present to revoke".to_string()),
        );
    }

    let mut failures: Vec<String> = Vec::new();
    for (token, hint) in targets {
        if let Err(note) =
            revoke_single_token(http, config, &endpoint_url, params, token, hint).await
        {
            failures.push(format!("{hint}: {note}"));
        }
    }

    if failures.is_empty() {
        (true, None)
    } else {
        (false, Some(failures.join("; ")))
    }
}

async fn revoke_single_token(
    http: &reqwest::Client,
    config: &KeyringConfig,
    endpoint_url: &url::Url,
    params: &RevokeTokensParams<'_>,
    token: &str,
    token_type_hint: &str,
) -> Result<(), String> {
    let use_basic = uses_client_secret_basic(
        params.token_endpoint_auth_method,
        params.client_id,
        params.client_secret,
    );
    let basic_auth = if use_basic {
        Some(build_client_secret_basic_header(
            params.client_id.unwrap_or_default().trim(),
            params.client_secret.unwrap_or_default(),
        ))
    } else {
        None
    };

    let encoded_body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("token", token);
        form.append_pair("token_type_hint", token_type_hint);
        if !use_basic {
            if let Some(cid) = params.client_id.map(str::trim).filter(|s| !s.is_empty()) {
                form.append_pair("client_id", cid);
            }
            if let Some(secret) = params.client_secret.filter(|s| !s.is_empty()) {
                form.append_pair("client_secret", secret);
            }
        }
        form.finish()
    };

    let mut req = http
        .post(endpoint_url.clone())
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(auth_val) = basic_auth.as_deref() {
        req = req.header(AUTHORIZATION, auth_val);
    }

    let resp = req
        .body(encoded_body)
        .send()
        .await
        .map_err(|_| "revocation endpoint unreachable".to_string())?;

    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }

    let body = read_bounded_body(resp, config.max_upstream_response_bytes)
        .await
        .unwrap_or_default();
    match extract_sanitized_oauth_error_code(&body) {
        Some(code) => Err(format!("HTTP {} ({code})", status.as_u16())),
        None => Err(format!("HTTP {}", status.as_u16())),
    }
}
