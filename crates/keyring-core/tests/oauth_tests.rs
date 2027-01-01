use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use keyring_core::config::KeyringConfig;
use keyring_core::error::ErrorCode;
use keyring_core::oauth::{
    build_authorization_url, build_oauth_http_client, discover_oauth_metadata,
    exchange_authorization_code, exchange_refresh_token, generate_oauth_state,
    parse_www_authenticate_resource_metadata, register_dynamic_client,
    revoke_remote_tokens_with_params, validate_oauth_endpoint_url, AuthorizationCodeExchangeParams,
    AuthorizationRequestParams, AuthorizationServerMetadata, LoopbackCallbackHandle,
    OAuthCallbackResult, OAuthTokenGrant, PkceChallenge, ProtectedResourceMetadata, RefreshContext,
    RefreshTokenExchangeParams, RefreshTrigger, RefreshableCredential, RegisteredOAuthClient,
    RevokeTokensParams, SingleFlightRefresher, PKCE_METHOD_S256,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, Notify, RwLock};
use url::Url;
use zeroize::Zeroizing;

fn loopback_test_config() -> KeyringConfig {
    KeyringConfig {
        allow_insecure_loopback: true,
        http_timeout: Duration::from_secs(5),
        oauth_callback_timeout: Duration::from_secs(5),
        ..KeyringConfig::default()
    }
}

/// Minimal deterministic local HTTP mock server bound to `127.0.0.1:0`.
struct MockOAuthServer {
    base_url: String,
    state: Arc<MockOAuthState>,
    shutdown: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

struct MockOAuthState {
    mode: MockDiscoveryMode,
    dcr_calls: AtomicUsize,
    token_calls: AtomicUsize,
    refresh_calls: AtomicUsize,
    revoke_calls: Mutex<Vec<(String, String)>>,
    token_auth_headers: Mutex<Vec<Option<String>>>,
    token_form_bodies: Mutex<Vec<HashMap<String, String>>>,
    revoke_auth_headers: Mutex<Vec<Option<String>>>,
    revoke_form_bodies: Mutex<Vec<HashMap<String, String>>>,
    issued_codes: Mutex<HashMap<String, IssuedAuthCode>>,
    // Strict refresh token rotation state:
    active_refresh_token: Mutex<String>,
    consumed_refresh_tokens: Mutex<HashSet<String>>,
    rotation_counter: AtomicUsize,
    refresh_expires_in_secs: u64,
    refresh_error_override: Mutex<Option<(String, String)>>,
    sticky_refresh_access_token: Option<String>,
    family_compromised: AtomicBool,
    // Optional deterministic pause hook after consuming a refresh token (for cancellation tests):
    on_refresh_consumed: Option<Arc<Notify>>,
    release_refresh_response: Option<Arc<Notify>>,
}

impl Default for MockOAuthState {
    fn default() -> Self {
        Self {
            mode: MockDiscoveryMode::StandardRfc9728And8414,
            dcr_calls: AtomicUsize::new(0),
            token_calls: AtomicUsize::new(0),
            refresh_calls: AtomicUsize::new(0),
            revoke_calls: Mutex::new(Vec::new()),
            token_auth_headers: Mutex::new(Vec::new()),
            token_form_bodies: Mutex::new(Vec::new()),
            revoke_auth_headers: Mutex::new(Vec::new()),
            revoke_form_bodies: Mutex::new(Vec::new()),
            issued_codes: Mutex::new(HashMap::new()),
            active_refresh_token: Mutex::new(String::new()),
            consumed_refresh_tokens: Mutex::new(HashSet::new()),
            rotation_counter: AtomicUsize::new(0),
            refresh_expires_in_secs: 3600,
            refresh_error_override: Mutex::new(None),
            sticky_refresh_access_token: None,
            family_compromised: AtomicBool::new(false),
            on_refresh_consumed: None,
            release_refresh_response: None,
        }
    }
}

#[derive(Default, Clone, Copy)]
enum MockDiscoveryMode {
    #[default]
    StandardRfc9728And8414,
    OidcPathFallback,
    MissingPrmFallbackToOrigin,
    PlainPkceOnlyInsecure,
    OmittedPkceInsecure,
    EmptyPkceInsecure,
    CrossOriginPrmImpersonation,
    WrongPathPrmImpersonation,
    EmptyResourcePrm,
}

struct IssuedAuthCode {
    code_challenge: String,
    redirect_uri: String,
    client_id: String,
    resource: String,
}

impl MockOAuthServer {
    async fn start(state: MockOAuthState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock oauth server");
        let port = listener.local_addr().expect("mock local_addr").port();
        let base_url = format!("http://127.0.0.1:{port}");
        let state = Arc::new(state);
        let shutdown = Arc::new(Notify::new());

        let task_state = Arc::clone(&state);
        let task_base = base_url.clone();
        let task_shutdown = Arc::clone(&shutdown);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = task_shutdown.notified() => break,
                    accept = listener.accept() => {
                        let Ok((stream, _)) = accept else { break };
                        let st = Arc::clone(&task_state);
                        let base = task_base.clone();
                        tokio::spawn(async move {
                            handle_mock_http(stream, &base, st).await;
                        });
                    }
                }
            }
        });

        Self {
            base_url,
            state,
            shutdown,
            task,
        }
    }
}

impl Drop for MockOAuthServer {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
        self.task.abort();
    }
}

struct MockHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_full_http_request(stream: &mut TcpStream) -> Option<MockHttpRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    Some(MockHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn send_mock_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, String)],
    content_type: &str,
    body: &str,
) {
    let mut headers = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        headers.push_str(&format!("{k}: {v}\r\n"));
    }
    headers.push_str("\r\n");
    let _ = stream.write_all(headers.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_mock_http(mut stream: TcpStream, base_url: &str, state: Arc<MockOAuthState>) {
    let Some(req) = read_full_http_request(&mut stream).await else {
        return;
    };
    let MockHttpRequest {
        method,
        target,
        headers,
        body,
    } = req;

    let parsed_url = Url::parse(&format!("{base_url}{target}")).expect("parse mock target");
    let path = parsed_url.path();

    match (method.as_str(), path) {
        ("GET", "/redirect-trap") => {
            send_mock_response(
                &mut stream,
                "302 Found",
                &[("Location", format!("{base_url}/mcp"))],
                "text/plain",
                "redirect",
            )
            .await;
        }
        ("GET", "/mcp") => match state.mode {
            MockDiscoveryMode::MissingPrmFallbackToOrigin => {
                send_mock_response(
                    &mut stream,
                    "401 Unauthorized",
                    &[],
                    "application/json",
                    r#"{"error":"unauthorized"}"#,
                )
                .await;
            }
            MockDiscoveryMode::OidcPathFallback => {
                let prm_url = format!("{base_url}/.well-known/oauth-protected-resource/mcp");
                let www_auth = format!("Bearer resource_metadata=\"{prm_url}\"");
                send_mock_response(
                    &mut stream,
                    "401 Unauthorized",
                    &[("WWW-Authenticate", www_auth)],
                    "application/json",
                    r#"{"error":"unauthorized"}"#,
                )
                .await;
            }
            _ => {
                let prm_url = format!("{base_url}/.well-known/oauth-protected-resource/mcp");
                let www_auth = format!(
                    "Bearer realm=\"OAuth\", resource_metadata=\"{prm_url}\", scope=\"read write\""
                );
                send_mock_response(
                    &mut stream,
                    "401 Unauthorized",
                    &[("WWW-Authenticate", www_auth)],
                    "application/json",
                    r#"{"error":"unauthorized"}"#,
                )
                .await;
            }
        },
        ("GET", "/.well-known/oauth-protected-resource/mcp") => match state.mode {
            MockDiscoveryMode::MissingPrmFallbackToOrigin => {
                send_mock_response(&mut stream, "404 Not Found", &[], "text/plain", "not found")
                    .await;
            }
            MockDiscoveryMode::OidcPathFallback => {
                let doc = json!({
                    "resource": format!("{base_url}/mcp"),
                    "authorization_servers": [format!("{base_url}/tenant1")],
                    "scopes_supported": ["read"],
                    "bearer_methods_supported": ["header"]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::CrossOriginPrmImpersonation => {
                let doc = json!({
                    "resource": "https://victim.example.com/mcp",
                    "authorization_servers": [base_url]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::WrongPathPrmImpersonation => {
                let doc = json!({
                    "resource": format!("{base_url}/other"),
                    "authorization_servers": [base_url]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::EmptyResourcePrm => {
                let doc = json!({
                    "resource": "",
                    "authorization_servers": [base_url]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            _ => {
                let doc = json!({
                    "resource": format!("{base_url}/mcp"),
                    "authorization_servers": [base_url],
                    "scopes_supported": ["read", "write"],
                    "bearer_methods_supported": ["header"]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
        },
        ("GET", "/.well-known/oauth-protected-resource") => {
            send_mock_response(&mut stream, "404 Not Found", &[], "text/plain", "not found").await;
        }
        ("GET", "/.well-known/oauth-authorization-server") => match state.mode {
            MockDiscoveryMode::StandardRfc9728And8414
            | MockDiscoveryMode::MissingPrmFallbackToOrigin => {
                let doc = json!({
                    "issuer": base_url,
                    "authorization_endpoint": format!("{base_url}/authorize"),
                    "token_endpoint": format!("{base_url}/token"),
                    "registration_endpoint": format!("{base_url}/register"),
                    "revocation_endpoint": format!("{base_url}/revoke"),
                    "scopes_supported": ["read", "write"],
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                    "code_challenge_methods_supported": ["S256"],
                    "authorization_response_iss_parameter_supported": true
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::PlainPkceOnlyInsecure => {
                let doc = json!({
                    "issuer": base_url,
                    "authorization_endpoint": format!("{base_url}/authorize"),
                    "token_endpoint": format!("{base_url}/token"),
                    "code_challenge_methods_supported": ["plain"]
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::OmittedPkceInsecure => {
                let doc = json!({
                    "issuer": base_url,
                    "authorization_endpoint": format!("{base_url}/authorize"),
                    "token_endpoint": format!("{base_url}/token")
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            MockDiscoveryMode::EmptyPkceInsecure => {
                let doc = json!({
                    "issuer": base_url,
                    "authorization_endpoint": format!("{base_url}/authorize"),
                    "token_endpoint": format!("{base_url}/token"),
                    "code_challenge_methods_supported": []
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            }
            _ => {
                send_mock_response(&mut stream, "404 Not Found", &[], "text/plain", "not found")
                    .await;
            }
        },
        ("GET", "/tenant1/.well-known/openid-configuration") => {
            if matches!(state.mode, MockDiscoveryMode::OidcPathFallback) {
                let issuer = format!("{base_url}/tenant1");
                let doc = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{base_url}/tenant1/authorize"),
                    "token_endpoint": format!("{base_url}/tenant1/token"),
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                    "authorization_response_iss_parameter_supported": true
                });
                send_mock_response(
                    &mut stream,
                    "200 OK",
                    &[],
                    "application/json",
                    &doc.to_string(),
                )
                .await;
            } else {
                send_mock_response(&mut stream, "404 Not Found", &[], "text/plain", "not found")
                    .await;
            }
        }
        ("POST", "/register") => {
            state.dcr_calls.fetch_add(1, Ordering::SeqCst);
            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            assert_eq!(
                req.get("token_endpoint_auth_method")
                    .and_then(Value::as_str),
                Some("none")
            );
            let resp = json!({
                "client_id": "dcr-client-001",
                "token_endpoint_auth_method": "none"
            });
            send_mock_response(
                &mut stream,
                "201 Created",
                &[],
                "application/json",
                &resp.to_string(),
            )
            .await;
        }
        ("POST", "/token") => {
            state.token_calls.fetch_add(1, Ordering::SeqCst);
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            let auth_header = headers.get("authorization").cloned();
            state
                .token_auth_headers
                .lock()
                .unwrap()
                .push(auth_header.clone());
            state.token_form_bodies.lock().unwrap().push(form.clone());

            match form.get("grant_type").map(String::as_str) {
                Some("authorization_code") => {
                    let code = form.get("code").cloned().unwrap_or_default();
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let redirect_uri = form.get("redirect_uri").cloned().unwrap_or_default();
                    let client_id = form
                        .get("client_id")
                        .cloned()
                        .or_else(|| auth_header.as_deref().and_then(decode_basic_auth_client_id))
                        .unwrap_or_default();
                    let resource = form.get("resource").cloned().unwrap_or_default();

                    let issued = state.issued_codes.lock().unwrap().remove(&code);
                    let Some(issued) = issued else {
                        send_mock_response(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            "application/json",
                            r#"{"error":"invalid_grant"}"#,
                        )
                        .await;
                        return;
                    };

                    let expected_challenge =
                        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    if expected_challenge != issued.code_challenge
                        || redirect_uri != issued.redirect_uri
                        || client_id != issued.client_id
                        || resource != issued.resource
                    {
                        send_mock_response(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            "application/json",
                            r#"{"error":"invalid_grant"}"#,
                        )
                        .await;
                        return;
                    }

                    *state.active_refresh_token.lock().unwrap() = "rt-initial-001".to_string();
                    let resp = json!({
                        "access_token": "at-initial-001",
                        "refresh_token": "rt-initial-001",
                        "expires_in": 3600,
                        "scope": "read write",
                        "token_type": "Bearer"
                    });
                    send_mock_response(
                        &mut stream,
                        "200 OK",
                        &[],
                        "application/json",
                        &resp.to_string(),
                    )
                    .await;
                }
                Some("refresh_token") => {
                    state.refresh_calls.fetch_add(1, Ordering::SeqCst);
                    let provided_rt = form.get("refresh_token").cloned().unwrap_or_default();

                    let err_override = state.refresh_error_override.lock().unwrap().clone();
                    if let Some((status_line, err_body)) = err_override {
                        send_mock_response(
                            &mut stream,
                            &status_line,
                            &[],
                            "application/json",
                            &err_body,
                        )
                        .await;
                        return;
                    }

                    if state.family_compromised.load(Ordering::SeqCst) {
                        send_mock_response(
                            &mut stream,
                            "400 Bad Request",
                            &[],
                            "application/json",
                            r#"{"error":"invalid_grant"}"#,
                        )
                        .await;
                        return;
                    }

                    let rotation_result = {
                        let mut active = state.active_refresh_token.lock().unwrap();
                        let mut consumed = state.consumed_refresh_tokens.lock().unwrap();

                        // Strict Refresh Token Rotation: reusing an old refresh token invalidates the entire family!
                        if consumed.contains(&provided_rt) || *active != provided_rt {
                            state.family_compromised.store(true, Ordering::SeqCst);
                            None
                        } else {
                            let gen = state.rotation_counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let next_access = state
                                .sticky_refresh_access_token
                                .clone()
                                .unwrap_or_else(|| format!("at-rotated-{gen}"));
                            let next_refresh = format!("rt-rotated-{gen}");
                            consumed.insert(provided_rt);
                            *active = next_refresh.clone();
                            Some(json!({
                                "access_token": next_access,
                                "refresh_token": next_refresh,
                                "expires_in": state.refresh_expires_in_secs,
                                "scope": "read write",
                                "token_type": "Bearer"
                            }))
                        }
                    };

                    if let Some(on_consumed) = &state.on_refresh_consumed {
                        on_consumed.notify_one();
                    }
                    if let Some(release) = &state.release_refresh_response {
                        release.notified().await;
                    }

                    match rotation_result {
                        Some(resp) => {
                            send_mock_response(
                                &mut stream,
                                "200 OK",
                                &[],
                                "application/json",
                                &resp.to_string(),
                            )
                            .await;
                        }
                        None => {
                            send_mock_response(
                                &mut stream,
                                "400 Bad Request",
                                &[],
                                "application/json",
                                r#"{"error":"invalid_grant"}"#,
                            )
                            .await;
                        }
                    }
                }
                _ => {
                    send_mock_response(
                        &mut stream,
                        "400 Bad Request",
                        &[],
                        "application/json",
                        r#"{"error":"unsupported_grant_type"}"#,
                    )
                    .await;
                }
            }
        }
        ("POST", "/revoke") => {
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            state
                .revoke_auth_headers
                .lock()
                .unwrap()
                .push(headers.get("authorization").cloned());
            state.revoke_form_bodies.lock().unwrap().push(form.clone());
            let token = form.get("token").cloned().unwrap_or_default();
            let hint = form.get("token_type_hint").cloned().unwrap_or_default();
            state.revoke_calls.lock().unwrap().push((hint, token));
            send_mock_response(&mut stream, "200 OK", &[], "application/json", "").await;
        }
        _ => {
            send_mock_response(&mut stream, "404 Not Found", &[], "text/plain", "not found").await;
        }
    }
}

fn decode_basic_auth_client_id(header_val: &str) -> Option<String> {
    let encoded = header_val.strip_prefix("Basic ")?;
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (raw_id, _) = decoded_str.split_once(':')?;
    let pair = format!("id={raw_id}");
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
}

#[test]
fn golden_oauth_discovery_fixture_and_www_authenticate_parse_cleanly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_path = manifest_dir
        .join("..")
        .join("..")
        .join("spec")
        .join("fixtures")
        .join("oauth_discovery_golden.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read oauth_discovery_golden.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse golden fixture JSON");

    let www_auth = doc
        .get("wwwAuthenticate")
        .and_then(Value::as_str)
        .expect("wwwAuthenticate string");
    let (rm_url, scope) =
        parse_www_authenticate_resource_metadata(www_auth).expect("parse Bearer resource_metadata");
    assert_eq!(
        rm_url,
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    );
    assert_eq!(scope.as_deref(), Some("read write"));

    // Multiple challenges & case-insensitive scheme/params
    let multi = r#"Basic realm="ignored", bearer scope="read", RESOURCE_METADATA="https://mcp.example.com/.well-known/oauth-protected-resource""#;
    let (rm2, scope2) =
        parse_www_authenticate_resource_metadata(multi).expect("parse multi-challenge");
    assert_eq!(
        rm2,
        "https://mcp.example.com/.well-known/oauth-protected-resource"
    );
    assert_eq!(scope2.as_deref(), Some("read"));

    let prm: ProtectedResourceMetadata = serde_json::from_value(
        doc.get("protectedResourceMetadata")
            .cloned()
            .expect("protectedResourceMetadata"),
    )
    .expect("deserialize ProtectedResourceMetadata");
    assert_eq!(prm.resource, "https://mcp.example.com/mcp");
    assert_eq!(prm.authorization_servers, vec!["https://auth.example.com"]);

    let as_meta: AuthorizationServerMetadata = serde_json::from_value(
        doc.get("authorizationServerMetadata")
            .cloned()
            .expect("authorizationServerMetadata"),
    )
    .expect("deserialize AuthorizationServerMetadata");
    assert_eq!(as_meta.issuer, "https://auth.example.com");
    assert!(as_meta.authorization_response_iss_parameter_supported);
    assert_eq!(as_meta.code_challenge_methods_supported, vec!["S256"]);
}

#[test]
fn pkce_rfc7636_golden_vector_and_secret_debug_redaction() {
    // RFC 7636 Appendix B official test vector
    let golden_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string();
    let pkce = PkceChallenge::from_verifier(golden_verifier.clone()).expect("valid verifier");
    assert_eq!(pkce.method, PKCE_METHOD_S256);
    assert_eq!(
        pkce.challenge,
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    let debug_pkce = format!("{pkce:?}");
    assert!(!debug_pkce.contains(&golden_verifier));
    assert!(debug_pkce.contains("[REDACTED]"));

    let generated = PkceChallenge::generate();
    assert_eq!(generated.verifier.len(), 43);
    assert_eq!(generated.method, PKCE_METHOD_S256);
    assert_ne!(generated.verifier.as_str(), generated.challenge.as_str());

    let state1 = generate_oauth_state();
    let state2 = generate_oauth_state();
    assert_eq!(state1.len(), 43);
    assert_ne!(state1, state2);

    let grant = OAuthTokenGrant {
        access_token: "test-access-sentinel-9991".to_string(),
        refresh_token: Some("test-refresh-sentinel-9992".to_string()),
        expires_at: None,
        scopes: vec!["read".to_string()],
        token_type: "Bearer".to_string(),
    };
    let debug_grant = format!("{grant:?}");
    assert!(!debug_grant.contains("test-access-sentinel-9991"));
    assert!(!debug_grant.contains("test-refresh-sentinel-9992"));
}

#[test]
fn endpoint_url_security_policy_enforces_https_and_loopback_opt_in() {
    let prod_cfg = KeyringConfig::default();
    assert!(validate_oauth_endpoint_url("https://mcp.example.com/mcp", &prod_cfg).is_ok());
    assert_eq!(
        validate_oauth_endpoint_url("http://127.0.0.1:8080/mcp", &prod_cfg)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafeEndpoint
    );
    assert_eq!(
        validate_oauth_endpoint_url("http://mcp.example.com/mcp", &prod_cfg)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafeEndpoint
    );
    assert_eq!(
        validate_oauth_endpoint_url("https://user:pass@mcp.example.com/mcp", &prod_cfg)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafeEndpoint
    );
    assert_eq!(
        validate_oauth_endpoint_url("https://mcp.example.com/mcp#frag", &prod_cfg)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafeEndpoint
    );

    let dev_cfg = loopback_test_config();
    assert!(validate_oauth_endpoint_url("http://127.0.0.1:8080/mcp", &dev_cfg).is_ok());
    assert!(validate_oauth_endpoint_url("http://[::1]:8080/mcp", &dev_cfg).is_ok());
    assert_eq!(
        validate_oauth_endpoint_url("http://mcp.example.com/mcp", &dev_cfg)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafeEndpoint
    );
}

#[tokio::test]
async fn end_to_end_discovery_dcr_pkce_loopback_callback_token_and_revocation() {
    let server = MockOAuthServer::start(MockOAuthState::default()).await;
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("build oauth http client");

    // Verify redirect policy is strictly none (no automatic redirect following)
    let redirect_resp = http
        .get(format!("{}/redirect-trap", server.base_url))
        .send()
        .await
        .expect("redirect request");
    assert_eq!(redirect_resp.status().as_u16(), 302);

    // 1. Standard RFC 9728 + RFC 8414 discovery
    let endpoint_url = format!("{}/mcp", server.base_url);
    let discovered = discover_oauth_metadata(&http, &cfg, &endpoint_url)
        .await
        .expect("discover oauth metadata");
    assert_eq!(discovered.resource, endpoint_url);
    assert_eq!(discovered.challenge_scope.as_deref(), Some("read write"));
    assert_eq!(discovered.authorization_server.issuer, server.base_url);
    assert!(
        discovered
            .authorization_server
            .authorization_response_iss_parameter_supported
    );

    // 2. Bind ephemeral loopback callback listener
    let state = generate_oauth_state();
    let pkce = PkceChallenge::generate();
    let callback_handle = LoopbackCallbackHandle::bind(state.clone(), cfg.oauth_callback_timeout)
        .await
        .expect("bind loopback callback");
    let redirect_uri = callback_handle.redirect_uri().to_string();
    let callback_port = callback_handle.port();
    assert!(redirect_uri.starts_with("http://127.0.0.1:"));
    assert!(redirect_uri.ends_with("/callback"));

    // 3. Static client bypass skips DCR
    let static_client = register_dynamic_client(
        &http,
        &cfg,
        &discovered.authorization_server,
        &redirect_uri,
        Some("static-client-xyz"),
    )
    .await
    .expect("static client bypass");
    assert_eq!(static_client.client_id, "static-client-xyz");
    assert_eq!(server.state.dcr_calls.load(Ordering::SeqCst), 0);

    // 4. RFC 7591 Dynamic Client Registration
    let client = register_dynamic_client(
        &http,
        &cfg,
        &discovered.authorization_server,
        &redirect_uri,
        None,
    )
    .await
    .expect("dynamic client registration");
    assert_eq!(client.client_id, "dcr-client-001");
    assert_eq!(client.token_endpoint_auth_method, "none");
    assert_eq!(server.state.dcr_calls.load(Ordering::SeqCst), 1);

    // 5. Build standard OAuth 2.1 authorization URL
    let scopes = vec!["read".to_string(), "write".to_string()];
    let auth_url = build_authorization_url(
        &cfg,
        &AuthorizationRequestParams {
            authorization_endpoint: &discovered.authorization_server.authorization_endpoint,
            client_id: &client.client_id,
            redirect_uri: &redirect_uri,
            pkce: &pkce,
            state: &state,
            resource: &discovered.resource,
            scopes: &scopes,
        },
    )
    .expect("build authorization url");

    let parsed_auth = Url::parse(&auth_url).expect("parse auth url");
    let query_map: HashMap<String, String> = parsed_auth.query_pairs().into_owned().collect();
    assert_eq!(
        query_map.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        query_map.get("client_id").map(String::as_str),
        Some("dcr-client-001")
    );
    assert_eq!(
        query_map.get("code_challenge").map(String::as_str),
        Some(pkce.challenge.as_str())
    );
    assert_eq!(
        query_map.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        query_map.get("state").map(String::as_str),
        Some(state.as_str())
    );
    assert_eq!(
        query_map.get("resource").map(String::as_str),
        Some(discovered.resource.as_str())
    );
    assert_eq!(
        query_map.get("scope").map(String::as_str),
        Some("read write")
    );

    // Register issued authorization code on mock AS
    let issued_code = "auth-code-test-12345".to_string();
    server.state.issued_codes.lock().unwrap().insert(
        issued_code.clone(),
        IssuedAuthCode {
            code_challenge: pkce.challenge.clone(),
            redirect_uri: redirect_uri.clone(),
            client_id: client.client_id.clone(),
            resource: discovered.resource.clone(),
        },
    );

    // 6. Simulate browser hitting /favicon.ico (ignored) then /callback?code=...&state=...&iss=...
    let browser_client = build_oauth_http_client(&cfg).expect("browser http client");
    let favicon_resp = browser_client
        .get(format!("http://127.0.0.1:{callback_port}/favicon.ico"))
        .send()
        .await
        .expect("favicon request");
    assert_eq!(favicon_resp.status().as_u16(), 404);

    let mut cb_url = Url::parse(&redirect_uri).expect("parse redirect_uri");
    cb_url
        .query_pairs_mut()
        .append_pair("code", &issued_code)
        .append_pair("state", &state)
        .append_pair("iss", &discovered.authorization_server.issuer);
    let cb_resp = browser_client
        .get(cb_url)
        .send()
        .await
        .expect("send loopback callback");
    assert_eq!(cb_resp.status().as_u16(), 200);
    let cb_html = cb_resp.text().await.expect("read callback html");
    assert!(cb_html.contains("Authorization complete"));

    let cb_result = callback_handle.wait().await.expect("callback succeeded");
    assert_eq!(cb_result.state, state);
    assert_eq!(cb_result.code, issued_code);
    assert_eq!(
        cb_result.iss.as_deref(),
        Some(discovered.authorization_server.issuer.as_str())
    );

    // Listener port MUST be closed immediately once wait() returns (deterministic, zero sleep)
    let second_conn = TcpStream::connect(("127.0.0.1", callback_port)).await;
    assert!(
        second_conn.is_err(),
        "loopback callback port must be closed immediately after single callback"
    );

    // 7. Exchange authorization code + PKCE verifier for token grant
    let grant = exchange_authorization_code(
        &http,
        &cfg,
        &AuthorizationCodeExchangeParams {
            metadata: &discovered.authorization_server,
            client: &client,
            expected_state: &state,
            callback: &cb_result,
            redirect_uri: &redirect_uri,
            pkce_verifier: pkce.verifier.as_str(),
            resource: &discovered.resource,
        },
    )
    .await
    .expect("exchange authorization code");
    assert_eq!(grant.access_token, "at-initial-001");
    assert_eq!(grant.refresh_token.as_deref(), Some("rt-initial-001"));
    assert!(grant.expires_at.is_some());
    assert_eq!(grant.scopes, vec!["read", "write"]);
    assert_eq!(grant.token_type, "Bearer");

    // 8. RFC 7009 true revocation (refresh_token first, then access_token)
    let (remote_revoked, remote_note) = revoke_remote_tokens_with_params(
        &http,
        &cfg,
        &RevokeTokensParams {
            revocation_endpoint: discovered
                .authorization_server
                .revocation_endpoint
                .as_deref(),
            client_id: Some(&client.client_id),
            client_secret: client.client_secret.as_deref(),
            token_endpoint_auth_method: Some(&client.token_endpoint_auth_method),
            access_token: Some(&grant.access_token),
            refresh_token: grant.refresh_token.as_deref(),
        },
    )
    .await;
    assert!(remote_revoked);
    assert!(remote_note.is_none());

    let recorded_revokes = server.state.revoke_calls.lock().unwrap().clone();
    assert_eq!(
        recorded_revokes,
        vec![
            ("refresh_token".to_string(), "rt-initial-001".to_string()),
            ("access_token".to_string(), "at-initial-001".to_string()),
        ]
    );
}

#[tokio::test]
async fn discovery_supports_oidc_origin_fallbacks_and_rejects_prm_impersonation_or_missing_s256() {
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");

    // 1. OIDC Discovery 1.0 fallback when RFC 8414 returns 404 on path-scoped issuer
    let oidc_server = MockOAuthServer::start(MockOAuthState {
        mode: MockDiscoveryMode::OidcPathFallback,
        ..Default::default()
    })
    .await;
    let oidc_discovered =
        discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", oidc_server.base_url))
            .await
            .expect("OIDC path fallback succeeds");
    assert_eq!(
        oidc_discovered.authorization_server.issuer,
        format!("{}/tenant1", oidc_server.base_url)
    );

    // 2. Fallback to endpoint origin when PRM is absent (404)
    let origin_server = MockOAuthServer::start(MockOAuthState {
        mode: MockDiscoveryMode::MissingPrmFallbackToOrigin,
        ..Default::default()
    })
    .await;
    let origin_discovered =
        discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", origin_server.base_url))
            .await
            .expect("origin fallback succeeds");
    assert!(origin_discovered.protected_resource.is_none());
    assert_eq!(
        origin_discovered.authorization_server.issuer,
        origin_server.base_url
    );

    // 3. Reject AS advertising only PKCE `plain`, omitted PKCE, or empty PKCE list (RFC 8414 §2 / MCP)
    for mode in [
        MockDiscoveryMode::PlainPkceOnlyInsecure,
        MockDiscoveryMode::OmittedPkceInsecure,
        MockDiscoveryMode::EmptyPkceInsecure,
    ] {
        let srv = MockOAuthServer::start(MockOAuthState {
            mode,
            ..Default::default()
        })
        .await;
        let err = discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", srv.base_url))
            .await
            .expect_err("AS without PKCE S256 must be rejected");
        assert_eq!(err.code(), ErrorCode::OAuthError);
    }

    // 4. Reject RFC 9728 §3.3 PRM resource impersonation (cross-origin, wrong path, empty resource)
    for mode in [
        MockDiscoveryMode::CrossOriginPrmImpersonation,
        MockDiscoveryMode::WrongPathPrmImpersonation,
        MockDiscoveryMode::EmptyResourcePrm,
    ] {
        let srv = MockOAuthServer::start(MockOAuthState {
            mode,
            ..Default::default()
        })
        .await;
        let err = discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", srv.base_url))
            .await
            .expect_err("mismatched or empty PRM resource must fail closed");
        assert_eq!(err.code(), ErrorCode::OAuthError);
    }
}

#[tokio::test]
async fn security_negatives_reject_state_mismatch_iss_tampering_and_error_callbacks() {
    let server = MockOAuthServer::start(MockOAuthState::default()).await;
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");
    let discovered = discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", server.base_url))
        .await
        .expect("discover");
    let client = register_dynamic_client(
        &http,
        &cfg,
        &discovered.authorization_server,
        "http://127.0.0.1:12345/callback",
        Some("static-client"),
    )
    .await
    .expect("client");
    let pkce = PkceChallenge::generate();

    // 1. State mismatch at exchange layer must fail BEFORE touching /token
    let bad_state_cb = OAuthCallbackResult {
        state: "tampered-state-bbb".to_string(),
        code: "code-001".to_string(),
        iss: Some(discovered.authorization_server.issuer.clone()),
    };
    let err = exchange_authorization_code(
        &http,
        &cfg,
        &AuthorizationCodeExchangeParams {
            metadata: &discovered.authorization_server,
            client: &client,
            expected_state: "expected-state-aaa",
            callback: &bad_state_cb,
            redirect_uri: "http://127.0.0.1:12345/callback",
            pkce_verifier: pkce.verifier.as_str(),
            resource: &discovered.resource,
        },
    )
    .await
    .expect_err("state mismatch must fail");
    assert_eq!(err.code(), ErrorCode::OAuthError);
    assert_eq!(server.state.token_calls.load(Ordering::SeqCst), 0);

    // 2. RFC 9207 tampered iss must fail BEFORE touching /token
    let bad_iss_cb = OAuthCallbackResult {
        state: "expected-state-aaa".to_string(),
        code: "code-001".to_string(),
        iss: Some("https://evil.example.com".to_string()),
    };
    let err_iss = exchange_authorization_code(
        &http,
        &cfg,
        &AuthorizationCodeExchangeParams {
            metadata: &discovered.authorization_server,
            client: &client,
            expected_state: "expected-state-aaa",
            callback: &bad_iss_cb,
            redirect_uri: "http://127.0.0.1:12345/callback",
            pkce_verifier: pkce.verifier.as_str(),
            resource: &discovered.resource,
        },
    )
    .await
    .expect_err("tampered iss must fail");
    assert_eq!(err_iss.code(), ErrorCode::OAuthError);
    assert_eq!(server.state.token_calls.load(Ordering::SeqCst), 0);

    // 3. RFC 9207 missing iss when AS advertises iss support must fail
    let missing_iss_cb = OAuthCallbackResult {
        state: "expected-state-aaa".to_string(),
        code: "code-001".to_string(),
        iss: None,
    };
    let err_missing_iss = exchange_authorization_code(
        &http,
        &cfg,
        &AuthorizationCodeExchangeParams {
            metadata: &discovered.authorization_server,
            client: &client,
            expected_state: "expected-state-aaa",
            callback: &missing_iss_cb,
            redirect_uri: "http://127.0.0.1:12345/callback",
            pkce_verifier: pkce.verifier.as_str(),
            resource: &discovered.resource,
        },
    )
    .await
    .expect_err("missing iss must fail");
    assert_eq!(err_missing_iss.code(), ErrorCode::OAuthError);
    assert_eq!(server.state.token_calls.load(Ordering::SeqCst), 0);

    // 4. Loopback callback noise resilience: mismatched/missing state returns 400 and keeps
    //    listening until the genuine matching-state callback completes, then closes the port.
    let cb1 = LoopbackCallbackHandle::bind("good-state".to_string(), cfg.oauth_callback_timeout)
        .await
        .expect("bind cb1");
    let cb1_port = cb1.port();
    for noise_query in [
        "code=noise&state=wrong-state",
        "code=noise-no-state",
        "error=access_denied",
        "error=access_denied&state=wrong-state",
    ] {
        let noise_resp = http
            .get(format!(
                "http://127.0.0.1:{cb1_port}/callback?{noise_query}"
            ))
            .send()
            .await
            .expect("send mismatched-state noise");
        assert_eq!(noise_resp.status().as_u16(), 400);
    }

    let ok_resp = http
        .get(format!(
            "http://127.0.0.1:{cb1_port}/callback?code=valid-code-after-noise&state=good-state"
        ))
        .send()
        .await
        .expect("send valid matching-state callback");
    assert_eq!(ok_resp.status().as_u16(), 200);
    let cb1_res = cb1
        .wait()
        .await
        .expect("listener must survive mismatched-state noise and deliver valid callback");
    assert_eq!(cb1_res.code, "valid-code-after-noise");
    assert!(TcpStream::connect(("127.0.0.1", cb1_port)).await.is_err());

    // 5. Loopback callback error query with matching state returns non-secret error (never reflects sensitive description)
    let cb2 = LoopbackCallbackHandle::bind("state-err".to_string(), cfg.oauth_callback_timeout)
        .await
        .expect("bind cb2");
    let cb2_port = cb2.port();
    let resp2 = http
        .get(format!(
            "http://127.0.0.1:{cb2_port}/callback?error=access_denied&state=state-err&error_description=secret-token-leak-sentinel"
        ))
        .send()
        .await
        .expect("send error callback");
    assert_eq!(resp2.status().as_u16(), 400);
    let html2 = resp2.text().await.expect("html2");
    assert!(!html2.contains("secret-token-leak-sentinel"));
    let err_cb2 = cb2.wait().await.expect_err("cb2 must return error");
    assert_eq!(err_cb2.code(), ErrorCode::OAuthError);
    assert!(err_cb2.to_string().contains("access_denied"));
    assert!(!err_cb2.to_string().contains("secret-token-leak-sentinel"));
    assert!(TcpStream::connect(("127.0.0.1", cb2_port)).await.is_err());
}

#[tokio::test]
async fn manual_callback_and_idle_browser_preconnect_never_block_loopback_listener() {
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");

    // Case A: Idle speculative TCP preconnect held open while real GET /callback arrives
    let handle_a = LoopbackCallbackHandle::bind("state-a".to_string(), Duration::from_secs(30))
        .await
        .expect("bind handle_a");
    let port_a = handle_a.port();
    let _idle_preconnect = TcpStream::connect(("127.0.0.1", port_a))
        .await
        .expect("open idle preconnect socket");

    let resp = tokio::time::timeout(
        Duration::from_secs(2),
        http.get(format!(
            "http://127.0.0.1:{port_a}/callback?code=code-a&state=state-a"
        ))
        .send(),
    )
    .await
    .expect("GET /callback must not be head-of-line blocked by idle preconnect")
    .expect("callback HTTP response");
    assert_eq!(resp.status().as_u16(), 200);

    let res_a = tokio::time::timeout(Duration::from_secs(2), handle_a.wait())
        .await
        .expect("wait must close immediately despite open idle preconnect")
        .expect("callback result");
    assert_eq!(res_a.code, "code-a");
    assert!(TcpStream::connect(("127.0.0.1", port_a)).await.is_err());

    // Case B: Idle speculative TCP preconnect held open while submit_manual_callback completes
    let handle_b =
        LoopbackCallbackHandle::bind("mobile-state-1".to_string(), Duration::from_secs(30))
            .await
            .expect("bind handle_b");
    let port_b = handle_b.port();
    let _idle_preconnect_b = TcpStream::connect(("127.0.0.1", port_b))
        .await
        .expect("open idle preconnect socket b");

    // Bad state on manual callback is rejected without closing the pending transaction
    assert!(handle_b
        .submit_manual_callback("wrong-state", "code-x".to_string(), None)
        .is_err());

    handle_b
        .submit_manual_callback(
            "mobile-state-1",
            "manual-code-999".to_string(),
            Some("https://auth.example.com".to_string()),
        )
        .expect("manual callback accepted");

    // Second submission loses race
    assert!(handle_b
        .submit_manual_callback("mobile-state-1", "duplicate-code".to_string(), None)
        .is_err());

    let res_b = tokio::time::timeout(Duration::from_secs(2), handle_b.wait())
        .await
        .expect(
            "manual completion must shut down loopback listener immediately despite idle socket",
        )
        .expect("wait receives manual result");
    assert_eq!(res_b.code, "manual-code-999");
    assert_eq!(res_b.iss.as_deref(), Some("https://auth.example.com"));
    assert!(TcpStream::connect(("127.0.0.1", port_b)).await.is_err());
}

#[tokio::test]
async fn loopback_callback_auto_closes_on_timeout() {
    let handle =
        LoopbackCallbackHandle::bind("timeout-state".to_string(), Duration::from_millis(50))
            .await
            .expect("bind loopback");
    let port = handle.port();

    let err = handle
        .wait()
        .await
        .expect_err("abandoned callback must time out");
    assert_eq!(err.code(), ErrorCode::OAuthError);
    assert!(err.to_string().contains("timed out"));
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
}

#[tokio::test]
async fn single_flight_refresh_coalesces_10_concurrent_callers_under_strict_token_rotation() {
    let server = MockOAuthServer::start(MockOAuthState {
        active_refresh_token: Mutex::new("rt-0".to_string()),
        ..Default::default()
    })
    .await;
    let cfg = loopback_test_config();
    let http = Arc::new(build_oauth_http_client(&cfg).expect("http client"));
    let refresher = Arc::new(SingleFlightRefresher::new());

    let now = Utc::now();
    let initial_cred = RefreshableCredential {
        credential_epoch: 1,
        access_token: "at-0".to_string(),
        refresh_token: Some("rt-0".to_string()),
        // Already expired so all 10 concurrent tasks hit the refresh path
        expires_at: Some(now - ChronoDuration::seconds(10)),
        token_endpoint: format!("{}/token", server.base_url),
        client_id: "dcr-client-001".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: Some(format!("{}/mcp", server.base_url)),
        scopes: vec!["read".to_string()],
        token_type: "Bearer".to_string(),
    };
    let store = Arc::new(RwLock::new(initial_cred));

    // Phase 1: 10 concurrent tasks hit ExpiringSoon simultaneously via deterministic Barrier
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let b = Arc::clone(&barrier);
        let r = Arc::clone(&refresher);
        let h = Arc::clone(&http);
        let c = cfg.clone();
        let s = Arc::clone(&store);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let load_store = Arc::clone(&s);
            let save_store = Arc::clone(&s);
            r.refresh_with_http(
                &h,
                &c,
                RefreshContext {
                    connector_id: "connector-alpha",
                    expected_epoch: 1,
                    trigger: RefreshTrigger::ExpiringSoon,
                    now,
                },
                move || {
                    let load_store = Arc::clone(&load_store);
                    async move { Ok(load_store.read().await.clone()) }
                },
                move |updated| {
                    let save_store = Arc::clone(&save_store);
                    async move {
                        *save_store.write().await = updated;
                        Ok(())
                    }
                },
            )
            .await
        }));
    }

    let mut refreshed_count = 0usize;
    for handle in handles {
        let outcome = handle
            .await
            .expect("task join")
            .expect("single-flight refresh must succeed for all 10 callers");
        assert_eq!(outcome.credential.access_token, "at-rotated-1");
        assert_eq!(
            outcome.credential.refresh_token.as_deref(),
            Some("rt-rotated-1")
        );
        if outcome.refreshed {
            refreshed_count += 1;
        }
    }

    assert_eq!(
        server.state.refresh_calls.load(Ordering::SeqCst),
        1,
        "upstream /token MUST receive exactly 1 refresh request across 10 concurrent callers"
    );
    assert_eq!(refreshed_count, 1);
    assert!(
        !server.state.family_compromised.load(Ordering::SeqCst),
        "strict refresh token rotation family must remain uncompromised"
    );

    // Phase 2: 10 concurrent callers all receive upstream 401 for `at-rotated-1` while not expired
    let barrier_401 = Arc::new(Barrier::new(10));
    let mut handles_401 = Vec::with_capacity(10);
    for _ in 0..10 {
        let b = Arc::clone(&barrier_401);
        let r = Arc::clone(&refresher);
        let h = Arc::clone(&http);
        let c = cfg.clone();
        let s = Arc::clone(&store);
        handles_401.push(tokio::spawn(async move {
            b.wait().await;
            let load_store = Arc::clone(&s);
            let save_store = Arc::clone(&s);
            r.refresh_with_http(
                &h,
                &c,
                RefreshContext {
                    connector_id: "connector-alpha",
                    expected_epoch: 1,
                    trigger: RefreshTrigger::Unauthorized {
                        rejected_access_token: Zeroizing::new("at-rotated-1".to_string()),
                    },
                    now,
                },
                move || {
                    let load_store = Arc::clone(&load_store);
                    async move { Ok(load_store.read().await.clone()) }
                },
                move |updated| {
                    let save_store = Arc::clone(&save_store);
                    async move {
                        *save_store.write().await = updated;
                        Ok(())
                    }
                },
            )
            .await
        }));
    }

    let mut refreshed_401_count = 0usize;
    for handle in handles_401 {
        let outcome = handle
            .await
            .expect("task join 401")
            .expect("401 single-flight refresh succeeds");
        assert_eq!(outcome.credential.access_token, "at-rotated-2");
        assert_eq!(
            outcome.credential.refresh_token.as_deref(),
            Some("rt-rotated-2")
        );
        if outcome.refreshed {
            refreshed_401_count += 1;
        }
    }

    assert_eq!(server.state.refresh_calls.load(Ordering::SeqCst), 2);
    assert_eq!(refreshed_401_count, 1);
    assert!(!server.state.family_compromised.load(Ordering::SeqCst));
}

#[tokio::test]
async fn single_flight_refresh_is_cancellation_safe_and_coalesces_short_ttl_tokens() {
    // Part 1: Cancellation safety — drop Caller 1 after AS consumes `rt-0`, verify Caller 2
    // receives rotated `rt-rotated-1` and `refresh_calls == 1` without family compromise.
    let consumed_notify = Arc::new(Notify::new());
    let release_notify = Arc::new(Notify::new());

    let server = MockOAuthServer::start(MockOAuthState {
        active_refresh_token: Mutex::new("rt-0".to_string()),
        on_refresh_consumed: Some(Arc::clone(&consumed_notify)),
        release_refresh_response: Some(Arc::clone(&release_notify)),
        ..Default::default()
    })
    .await;
    let cfg = loopback_test_config();
    let http = Arc::new(build_oauth_http_client(&cfg).expect("http client"));
    let refresher = Arc::new(SingleFlightRefresher::new());
    let now = Utc::now();

    let store = Arc::new(RwLock::new(RefreshableCredential {
        credential_epoch: 1,
        access_token: "at-0".to_string(),
        refresh_token: Some("rt-0".to_string()),
        expires_at: Some(now - ChronoDuration::seconds(5)),
        token_endpoint: format!("{}/token", server.base_url),
        client_id: "dcr-client-001".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: None,
        scopes: vec!["read".to_string()],
        token_type: "Bearer".to_string(),
    }));

    let r1 = Arc::clone(&refresher);
    let h1 = Arc::clone(&http);
    let c1 = cfg.clone();
    let s1 = Arc::clone(&store);
    let caller1 = tokio::spawn(async move {
        let ls = Arc::clone(&s1);
        let ss = Arc::clone(&s1);
        r1.refresh_with_http(
            &h1,
            &c1,
            RefreshContext {
                connector_id: "connector-cancel",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls = Arc::clone(&ls);
                async move { Ok(ls.read().await.clone()) }
            },
            move |u| {
                let ss = Arc::clone(&ss);
                async move {
                    *ss.write().await = u;
                    Ok(())
                }
            },
        )
        .await
    });

    // Wait until Mock AS has consumed `rt-0` and rotated to `rt-rotated-1`
    consumed_notify.notified().await;

    // Caller 2 joins the in-flight refresh BEFORE Caller 1 is cancelled
    let r2 = Arc::clone(&refresher);
    let h2 = Arc::clone(&http);
    let c2 = cfg.clone();
    let s2 = Arc::clone(&store);
    let caller2 = tokio::spawn(async move {
        let ls = Arc::clone(&s2);
        let ss = Arc::clone(&s2);
        r2.refresh_with_http(
            &h2,
            &c2,
            RefreshContext {
                connector_id: "connector-cancel",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls = Arc::clone(&ls);
                async move { Ok(ls.read().await.clone()) }
            },
            move |u| {
                let ss = Arc::clone(&ss);
                async move {
                    *ss.write().await = u;
                    Ok(())
                }
            },
        )
        .await
    });

    // Cancel Caller 1 mid-flight while Mock AS response is still paused
    caller1.abort();
    let _ = caller1.await;

    // Release Mock AS response
    release_notify.notify_one();

    let outcome2 = caller2
        .await
        .expect("caller2 join")
        .expect("caller2 must succeed despite caller1 cancellation");
    assert_eq!(outcome2.credential.access_token, "at-rotated-1");
    assert_eq!(
        outcome2.credential.refresh_token.as_deref(),
        Some("rt-rotated-1")
    );
    assert_eq!(
        store.read().await.refresh_token.as_deref(),
        Some("rt-rotated-1")
    );
    assert_eq!(server.state.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(!server.state.family_compromised.load(Ordering::SeqCst));

    // Part 2: Short-TTL tokens (expires_in = 10s <= refresh_lead_window = 60s) must still
    // coalesce 10 concurrent callers to exactly 1 upstream refresh call.
    let short_ttl_server = MockOAuthServer::start(MockOAuthState {
        active_refresh_token: Mutex::new("rt-short-0".to_string()),
        refresh_expires_in_secs: 10,
        ..Default::default()
    })
    .await;
    let short_store = Arc::new(RwLock::new(RefreshableCredential {
        credential_epoch: 1,
        access_token: "at-short-0".to_string(),
        refresh_token: Some("rt-short-0".to_string()),
        expires_at: Some(now - ChronoDuration::seconds(1)),
        token_endpoint: format!("{}/token", short_ttl_server.base_url),
        client_id: "dcr-client-001".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: None,
        scopes: vec![],
        token_type: "Bearer".to_string(),
    }));

    let barrier = Arc::new(Barrier::new(10));
    let mut short_handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let b = Arc::clone(&barrier);
        let r = Arc::clone(&refresher);
        let h = Arc::clone(&http);
        let c = cfg.clone();
        let s = Arc::clone(&short_store);
        short_handles.push(tokio::spawn(async move {
            b.wait().await;
            let ls = Arc::clone(&s);
            let ss = Arc::clone(&s);
            r.refresh_with_http(
                &h,
                &c,
                RefreshContext {
                    connector_id: "connector-short-ttl",
                    expected_epoch: 1,
                    trigger: RefreshTrigger::ExpiringSoon,
                    now,
                },
                move || {
                    let ls = Arc::clone(&ls);
                    async move { Ok(ls.read().await.clone()) }
                },
                move |u| {
                    let ss = Arc::clone(&ss);
                    async move {
                        *ss.write().await = u;
                        Ok(())
                    }
                },
            )
            .await
        }));
    }

    for handle in short_handles {
        let out = handle
            .await
            .expect("short ttl join")
            .expect("short ttl refresh ok");
        assert_eq!(out.credential.access_token, "at-rotated-1");
    }
    assert_eq!(
        short_ttl_server.state.refresh_calls.load(Ordering::SeqCst),
        1,
        "short-TTL tokens (expires_in <= lead_window) must still coalesce to 1 refresh"
    );
}

#[tokio::test]
async fn single_flight_isolates_distinct_connectors_preserves_unrotated_rt_and_guards_epoch() {
    let refresher = Arc::new(SingleFlightRefresher::new());
    let now = Utc::now();
    let expired = Some(now - ChronoDuration::seconds(5));

    let make_cred = |epoch: u64, token: &str| RefreshableCredential {
        credential_epoch: epoch,
        access_token: token.to_string(),
        refresh_token: Some("rt-persistent".to_string()),
        expires_at: expired,
        token_endpoint: "https://auth.example.com/token".to_string(),
        client_id: "client-1".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: None,
        scopes: vec!["read".to_string()],
        token_type: "Bearer".to_string(),
    };

    // 1. Connector A enters refresh and pauses on Notify; Connector B must complete without blocking
    let a_entered = Arc::new(Notify::new());
    let release_a = Arc::new(Notify::new());

    let r_a = Arc::clone(&refresher);
    let a_entered_tx = Arc::clone(&a_entered);
    let release_a_rx = Arc::clone(&release_a);
    let cred_a = make_cred(1, "at-a-old");
    let task_a = tokio::spawn(async move {
        r_a.refresh_if_needed(
            RefreshContext {
                connector_id: "connector-a",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            Duration::from_secs(60),
            move || {
                let cred_a = cred_a.clone();
                async move { Ok(cred_a) }
            },
            move |_cur| {
                let a_entered_tx = Arc::clone(&a_entered_tx);
                let release_a_rx = Arc::clone(&release_a_rx);
                async move {
                    a_entered_tx.notify_one();
                    release_a_rx.notified().await;
                    Ok(OAuthTokenGrant {
                        access_token: "at-a-new".to_string(),
                        // Simulate AS not rotating refresh_token
                        refresh_token: None,
                        expires_at: Some(now + ChronoDuration::hours(1)),
                        scopes: vec![],
                        token_type: "Bearer".to_string(),
                    })
                }
            },
            |_| async move { Ok(()) },
        )
        .await
    });

    // Wait deterministically until Connector A holds its in-flight slot
    a_entered.notified().await;

    // Connector B refreshes concurrently while Connector A is paused
    let cred_b = make_cred(1, "at-b-old");
    let outcome_b = refresher
        .refresh_if_needed(
            RefreshContext {
                connector_id: "connector-b",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            Duration::from_secs(60),
            move || {
                let cred_b = cred_b.clone();
                async move { Ok(cred_b) }
            },
            move |_| async move {
                Ok(OAuthTokenGrant {
                    access_token: "at-b-new".to_string(),
                    refresh_token: Some("rt-b-rotated".to_string()),
                    expires_at: Some(now + ChronoDuration::hours(1)),
                    scopes: vec!["write".to_string()],
                    token_type: "Bearer".to_string(),
                })
            },
            |_| async move { Ok(()) },
        )
        .await
        .expect("connector-b must not be blocked by connector-a");
    assert_eq!(outcome_b.credential.access_token, "at-b-new");
    assert_eq!(
        outcome_b.credential.refresh_token.as_deref(),
        Some("rt-b-rotated")
    );

    // Release Connector A and verify non-rotated refresh_token is preserved
    release_a.notify_one();
    let outcome_a = task_a.await.expect("join a").expect("connector-a ok");
    assert_eq!(outcome_a.credential.access_token, "at-a-new");
    assert_eq!(
        outcome_a.credential.refresh_token.as_deref(),
        Some("rt-persistent"),
        "existing refresh_token must be preserved when server omits rotated refresh_token"
    );

    // 2. Epoch mismatch during refresh fails closed with AuthRequired
    let cred_epoch2 = make_cred(2, "at-epoch-2");
    let epoch_err = refresher
        .refresh_if_needed(
            RefreshContext {
                connector_id: "connector-a",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            Duration::from_secs(60),
            move || {
                let cred_epoch2 = cred_epoch2.clone();
                async move { Ok(cred_epoch2) }
            },
            |_| async move { unreachable!("must not call upstream on epoch mismatch") },
            |_| async move { unreachable!("must not persist on epoch mismatch") },
        )
        .await
        .expect_err("epoch mismatch must fail closed");
    assert_eq!(epoch_err.code(), ErrorCode::AuthRequired);
}

#[tokio::test]
async fn refresh_error_mapping_distinguishes_invalid_grant_from_transient_failures() {
    let server = MockOAuthServer::start(MockOAuthState::default()).await;
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");
    let refresher = SingleFlightRefresher::new();
    let now = Utc::now();

    let make_store = |token_endpoint: String| {
        Arc::new(RwLock::new(RefreshableCredential {
            credential_epoch: 1,
            access_token: "at-expired-sentinel".to_string(),
            refresh_token: Some("rt-revoked-sentinel".to_string()),
            expires_at: Some(now - ChronoDuration::seconds(30)),
            token_endpoint,
            client_id: "dcr-client-001".to_string(),
            client_secret: Some("cs-secret-sentinel".to_string()),
            token_endpoint_auth_method: None,
            resource: None,
            scopes: vec!["read".to_string()],
            token_type: "Bearer".to_string(),
        }))
    };

    // 1. Upstream `invalid_grant` (expired/revoked refresh token) -> ErrorCode::AuthRequired (secret-safe)
    *server.state.refresh_error_override.lock().unwrap() = Some((
        "400 Bad Request".to_string(),
        r#"{"error":"invalid_grant","error_description":"rt-revoked-sentinel expired"}"#
            .to_string(),
    ));
    let store1 = make_store(format!("{}/token", server.base_url));
    let ls1 = Arc::clone(&store1);
    let ss1 = Arc::clone(&store1);
    let err_invalid_grant = refresher
        .refresh_with_http(
            &http,
            &cfg,
            RefreshContext {
                connector_id: "conn-revoked",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls1 = Arc::clone(&ls1);
                async move { Ok(ls1.read().await.clone()) }
            },
            move |u| {
                let ss1 = Arc::clone(&ss1);
                async move {
                    *ss1.write().await = u;
                    Ok(())
                }
            },
        )
        .await
        .expect_err("invalid_grant must fail");
    assert_eq!(err_invalid_grant.code(), ErrorCode::AuthRequired);
    let rendered = err_invalid_grant.to_string();
    assert!(rendered.contains("conn-revoked"));
    assert!(!rendered.contains("rt-revoked-sentinel"));
    assert!(!rendered.contains("at-expired-sentinel"));
    assert!(!rendered.contains("cs-secret-sentinel"));

    // 2. Upstream 503 transient failure -> stays ErrorCode::OAuthError (never false re-auth)
    *server.state.refresh_error_override.lock().unwrap() = Some((
        "503 Service Unavailable".to_string(),
        r#"{"error":"temporarily_unavailable"}"#.to_string(),
    ));
    let store2 = make_store(format!("{}/token", server.base_url));
    let ls2 = Arc::clone(&store2);
    let ss2 = Arc::clone(&store2);
    let err_503 = refresher
        .refresh_with_http(
            &http,
            &cfg,
            RefreshContext {
                connector_id: "conn-503",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls2 = Arc::clone(&ls2);
                async move { Ok(ls2.read().await.clone()) }
            },
            move |u| {
                let ss2 = Arc::clone(&ss2);
                async move {
                    *ss2.write().await = u;
                    Ok(())
                }
            },
        )
        .await
        .expect_err("503 must fail");
    assert_eq!(err_503.code(), ErrorCode::OAuthError);

    // 3. Upstream 500 even if body mentions invalid_grant -> stays ErrorCode::OAuthError
    *server.state.refresh_error_override.lock().unwrap() = Some((
        "500 Internal Server Error".to_string(),
        r#"{"error":"invalid_grant"}"#.to_string(),
    ));
    let store3 = make_store(format!("{}/token", server.base_url));
    let ls3 = Arc::clone(&store3);
    let ss3 = Arc::clone(&store3);
    let err_500 = refresher
        .refresh_with_http(
            &http,
            &cfg,
            RefreshContext {
                connector_id: "conn-500",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls3 = Arc::clone(&ls3);
                async move { Ok(ls3.read().await.clone()) }
            },
            move |u| {
                let ss3 = Arc::clone(&ss3);
                async move {
                    *ss3.write().await = u;
                    Ok(())
                }
            },
        )
        .await
        .expect_err("500 must fail");
    assert_eq!(err_500.code(), ErrorCode::OAuthError);

    // 4. Network connection failure -> stays ErrorCode::OAuthError
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_port = dead_listener.local_addr().expect("addr").port();
    drop(dead_listener);

    let store4 = make_store(format!("http://127.0.0.1:{dead_port}/token"));
    let ls4 = Arc::clone(&store4);
    let ss4 = Arc::clone(&store4);
    let err_net = refresher
        .refresh_with_http(
            &http,
            &cfg,
            RefreshContext {
                connector_id: "conn-net",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls4 = Arc::clone(&ls4);
                async move { Ok(ls4.read().await.clone()) }
            },
            move |u| {
                let ss4 = Arc::clone(&ss4);
                async move {
                    *ss4.write().await = u;
                    Ok(())
                }
            },
        )
        .await
        .expect_err("network error must fail");
    assert_eq!(err_net.code(), ErrorCode::OAuthError);
}

#[tokio::test(flavor = "current_thread")]
async fn unauthorized_joining_non_refreshing_expiring_soon_flight_recontends_once_and_bounds_loop()
{
    let server = MockOAuthServer::start(MockOAuthState {
        active_refresh_token: Mutex::new("rt-x-0".to_string()),
        ..Default::default()
    })
    .await;
    let cfg = loopback_test_config();
    let http = Arc::new(build_oauth_http_client(&cfg).expect("http client"));
    let refresher = Arc::new(SingleFlightRefresher::new());
    let now = Utc::now();

    // Token X is NOT near expiry (1 hour remaining), yet upstream rejected it with 401 for Caller B.
    let store = Arc::new(RwLock::new(RefreshableCredential {
        credential_epoch: 1,
        access_token: "token-X".to_string(),
        refresh_token: Some("rt-x-0".to_string()),
        expires_at: Some(now + ChronoDuration::hours(1)),
        token_endpoint: format!("{}/token", server.base_url),
        client_id: "dcr-client-001".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: None,
        scopes: vec!["read".to_string()],
        token_type: "Bearer".to_string(),
    }));

    let a_in_load = Arc::new(Notify::new());
    let release_a_load = Arc::new(Notify::new());

    // Caller A enters with `ExpiringSoon` and pauses deterministically inside `load_current`.
    let r_a = Arc::clone(&refresher);
    let h_a = Arc::clone(&http);
    let c_a = cfg.clone();
    let s_a = Arc::clone(&store);
    let a_in_load_tx = Arc::clone(&a_in_load);
    let release_a_rx = Arc::clone(&release_a_load);
    let caller_a = tokio::spawn(async move {
        let ls = Arc::clone(&s_a);
        let ss = Arc::clone(&s_a);
        r_a.refresh_with_http(
            &h_a,
            &c_a,
            RefreshContext {
                connector_id: "conn-401-join",
                expected_epoch: 1,
                trigger: RefreshTrigger::ExpiringSoon,
                now,
            },
            move || {
                let ls = Arc::clone(&ls);
                let entered = Arc::clone(&a_in_load_tx);
                let release = Arc::clone(&release_a_rx);
                async move {
                    entered.notify_one();
                    release.notified().await;
                    Ok(ls.read().await.clone())
                }
            },
            move |u| {
                let ss = Arc::clone(&ss);
                async move {
                    *ss.write().await = u;
                    Ok(())
                }
            },
        )
        .await
    });

    // Wait deterministically until Caller A owns the in-flight slot and is paused inside `load`.
    a_in_load.notified().await;

    // Caller B enters with `Unauthorized("token-X")` and joins Caller A's in-flight watch channel.
    let b_started = Arc::new(Notify::new());
    let r_b = Arc::clone(&refresher);
    let h_b = Arc::clone(&http);
    let c_b = cfg.clone();
    let s_b = Arc::clone(&store);
    let b_started_tx = Arc::clone(&b_started);
    let caller_b = tokio::spawn(async move {
        b_started_tx.notify_one();
        let ls = Arc::clone(&s_b);
        let ss = Arc::clone(&s_b);
        r_b.refresh_with_http(
            &h_b,
            &c_b,
            RefreshContext {
                connector_id: "conn-401-join",
                expected_epoch: 1,
                trigger: RefreshTrigger::Unauthorized {
                    rejected_access_token: Zeroizing::new("token-X".to_string()),
                },
                now,
            },
            move || {
                let ls = Arc::clone(&ls);
                async move { Ok(ls.read().await.clone()) }
            },
            move |u| {
                let ss = Arc::clone(&ss);
                async move {
                    *ss.write().await = u;
                    Ok(())
                }
            },
        )
        .await
    });

    // Under current_thread scheduler, yielding after `b_started` deterministically polls Caller B
    // into `await_flight(entry.rx)` before releasing Caller A.
    b_started.notified().await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    // Release Caller A: A sees token-X is not expiring and returns token-X without refreshing.
    release_a_load.notify_one();

    let outcome_a = caller_a.await.expect("join A").expect("A ok");
    assert_eq!(outcome_a.credential.access_token, "token-X");
    assert!(!outcome_a.refreshed);

    // Caller B MUST NOT receive rejected `token-X`; it re-contends once and gets the fresh token.
    let outcome_b = caller_b.await.expect("join B").expect("B ok");
    assert_eq!(outcome_b.credential.access_token, "at-rotated-1");
    assert_eq!(
        outcome_b.credential.refresh_token.as_deref(),
        Some("rt-rotated-1")
    );
    assert!(outcome_b.refreshed);
    assert_eq!(
        server.state.refresh_calls.load(Ordering::SeqCst),
        1,
        "upstream /token MUST receive exactly 1 refresh request"
    );

    // Part 2: Bounded loop guard — if upstream keeps returning the exact same rejected token-X,
    // `Unauthorized` must stop immediately and return `ErrorCode::AuthRequired` (never infinite loop).
    let sticky_server = MockOAuthServer::start(MockOAuthState {
        active_refresh_token: Mutex::new("rt-sticky-0".to_string()),
        sticky_refresh_access_token: Some("token-X".to_string()),
        ..Default::default()
    })
    .await;
    let sticky_store = Arc::new(RwLock::new(RefreshableCredential {
        credential_epoch: 1,
        access_token: "token-X".to_string(),
        refresh_token: Some("rt-sticky-0".to_string()),
        expires_at: Some(now + ChronoDuration::hours(1)),
        token_endpoint: format!("{}/token", sticky_server.base_url),
        client_id: "dcr-client-001".to_string(),
        client_secret: None,
        token_endpoint_auth_method: None,
        resource: None,
        scopes: vec![],
        token_type: "Bearer".to_string(),
    }));
    let ls = Arc::clone(&sticky_store);
    let ss = Arc::clone(&sticky_store);
    let sticky_err = refresher
        .refresh_with_http(
            &http,
            &cfg,
            RefreshContext {
                connector_id: "conn-401-sticky",
                expected_epoch: 1,
                trigger: RefreshTrigger::Unauthorized {
                    rejected_access_token: Zeroizing::new("token-X".to_string()),
                },
                now,
            },
            move || {
                let ls = Arc::clone(&ls);
                async move { Ok(ls.read().await.clone()) }
            },
            move |u| {
                let ss = Arc::clone(&ss);
                async move {
                    *ss.write().await = u;
                    Ok(())
                }
            },
        )
        .await
        .expect_err("returning the same rejected token after refresh must fail closed");
    assert_eq!(sticky_err.code(), ErrorCode::AuthRequired);
    assert_eq!(
        sticky_server.state.refresh_calls.load(Ordering::SeqCst),
        1,
        "must stop immediately once an upstream refresh returned the same rejected token"
    );
}

#[tokio::test]
async fn client_secret_basic_sends_rfc6749_basic_auth_header_without_form_secret() {
    let server = MockOAuthServer::start(MockOAuthState::default()).await;
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");
    let discovered = discover_oauth_metadata(&http, &cfg, &format!("{}/mcp", server.base_url))
        .await
        .expect("discover");

    // Include special characters to verify RFC 6749 §2.3.1 application/x-www-form-urlencoded encoding
    let client_id = "client+id/1";
    let client_secret = "s3cr3t:val=1";
    let expected_basic = format!(
        "Basic {}",
        BASE64_STANDARD.encode("client%2Bid%2F1:s3cr3t%3Aval%3D1".as_bytes())
    );

    let client = RegisteredOAuthClient {
        client_id: client_id.to_string(),
        client_secret: Some(client_secret.to_string()),
        token_endpoint_auth_method: "client_secret_basic".to_string(),
    };
    let pkce = PkceChallenge::generate();
    let redirect_uri = "http://127.0.0.1:45678/callback";
    let code = "basic-auth-code-001".to_string();
    server.state.issued_codes.lock().unwrap().insert(
        code.clone(),
        IssuedAuthCode {
            code_challenge: pkce.challenge.clone(),
            redirect_uri: redirect_uri.to_string(),
            client_id: client_id.to_string(),
            resource: discovered.resource.clone(),
        },
    );

    // 1. Authorization code exchange uses Basic Auth header and omits client_secret/client_id from form
    let grant = exchange_authorization_code(
        &http,
        &cfg,
        &AuthorizationCodeExchangeParams {
            metadata: &discovered.authorization_server,
            client: &client,
            expected_state: "state-basic",
            callback: &OAuthCallbackResult {
                state: "state-basic".to_string(),
                code,
                iss: Some(discovered.authorization_server.issuer.clone()),
            },
            redirect_uri,
            pkce_verifier: pkce.verifier.as_str(),
            resource: &discovered.resource,
        },
    )
    .await
    .expect("authorization_code exchange with client_secret_basic");
    assert_eq!(grant.access_token, "at-initial-001");

    // 2. Refresh token exchange uses Basic Auth header and omits client_secret/client_id from form
    let refreshed = exchange_refresh_token(
        &http,
        &cfg,
        &RefreshTokenExchangeParams {
            connector_id: Some("conn-basic"),
            token_endpoint: &discovered.authorization_server.token_endpoint,
            client_id,
            client_secret: Some(client_secret),
            token_endpoint_auth_method: Some("client_secret_basic"),
            refresh_token: grant.refresh_token.as_deref().expect("refresh token"),
            resource: Some(&discovered.resource),
        },
    )
    .await
    .expect("refresh_token exchange with client_secret_basic");
    assert_eq!(refreshed.access_token, "at-rotated-1");

    // Verify both /token requests sent exact Basic header and zero form credentials
    let token_headers = server.state.token_auth_headers.lock().unwrap().clone();
    let token_forms = server.state.token_form_bodies.lock().unwrap().clone();
    assert_eq!(token_headers.len(), 2);
    for (hdr, form) in token_headers.iter().zip(token_forms.iter()) {
        assert_eq!(hdr.as_deref(), Some(expected_basic.as_str()));
        assert!(!form.contains_key("client_secret"));
        assert!(!form.contains_key("client_id"));
    }

    // 3. RFC 7009 revocation uses Basic Auth header and omits client_secret/client_id from form
    let (revoked, note) = revoke_remote_tokens_with_params(
        &http,
        &cfg,
        &RevokeTokensParams {
            revocation_endpoint: discovered
                .authorization_server
                .revocation_endpoint
                .as_deref(),
            client_id: Some(client_id),
            client_secret: Some(client_secret),
            token_endpoint_auth_method: Some("client_secret_basic"),
            access_token: Some(&refreshed.access_token),
            refresh_token: refreshed.refresh_token.as_deref(),
        },
    )
    .await;
    assert!(revoked);
    assert!(note.is_none());

    let revoke_headers = server.state.revoke_auth_headers.lock().unwrap().clone();
    let revoke_forms = server.state.revoke_form_bodies.lock().unwrap().clone();
    assert_eq!(revoke_headers.len(), 2);
    for (hdr, form) in revoke_headers.iter().zip(revoke_forms.iter()) {
        assert_eq!(hdr.as_deref(), Some(expected_basic.as_str()));
        assert!(!form.contains_key("client_secret"));
        assert!(!form.contains_key("client_id"));
    }
}

#[tokio::test]
async fn revocation_reports_false_honestly_when_endpoint_missing_or_unreachable() {
    let cfg = loopback_test_config();
    let http = build_oauth_http_client(&cfg).expect("http client");

    // 1. Missing revocation_endpoint
    let (revoked_none, note_none) = revoke_remote_tokens_with_params(
        &http,
        &cfg,
        &RevokeTokensParams {
            revocation_endpoint: None,
            client_id: Some("client-1"),
            client_secret: None,
            token_endpoint_auth_method: None,
            access_token: Some("secret-access-sentinel"),
            refresh_token: Some("secret-refresh-sentinel"),
        },
    )
    .await;
    assert!(!revoked_none);
    let note_none = note_none.expect("diagnostic note present");
    assert!(!note_none.contains("secret-access-sentinel"));
    assert!(!note_none.contains("secret-refresh-sentinel"));

    // 2. Deterministic closed loopback port (unreachable remote server)
    let temp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let dead_port = temp_listener.local_addr().expect("dead addr").port();
    drop(temp_listener);

    let dead_endpoint = format!("http://127.0.0.1:{dead_port}/revoke");
    let (revoked_dead, note_dead) = revoke_remote_tokens_with_params(
        &http,
        &cfg,
        &RevokeTokensParams {
            revocation_endpoint: Some(&dead_endpoint),
            client_id: Some("client-1"),
            client_secret: Some("secret-client-sentinel"),
            token_endpoint_auth_method: None,
            access_token: Some("secret-access-sentinel"),
            refresh_token: Some("secret-refresh-sentinel"),
        },
    )
    .await;
    assert!(!revoked_dead);
    let note_dead = note_dead.expect("unreachable diagnostic note");
    assert!(!note_dead.contains("secret-access-sentinel"));
    assert!(!note_dead.contains("secret-refresh-sentinel"));
    assert!(!note_dead.contains("secret-client-sentinel"));
}
