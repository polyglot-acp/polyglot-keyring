//! End-to-end integration tests for [`KeyringGateway`] (`ADR 0001` Wave 2.0).
//!
//! Spins up a generic local loopback (`127.0.0.1:0`) OAuth 2.1 + Streamable HTTP MCP mock server
//! (zero vendor hardcoding) and verifies:
//! - Full OAuth 2.1 flow (PRM -> AS -> DCR with `client_secret_basic` -> PKCE S256 + RFC 8707
//!   `resource` -> loopback `/callback` -> encrypted vault storage with zero plaintext leakage).
//! - Restart persistence of encrypted `token_endpoint_auth_method` and `resource` across 401
//!   on-demand single-flight refresh (with Refresh Token Rotation) and RFC 7009 true revocation.
//! - Two-tier permission gate (`standard` with one-time nonce `approval_token` replay protection
//!   and re-approval support vs `read_only` hard lock overriding `bypassPermissions`).
//! - Mid-login endpoint URL change rejection (`install_secret_if_epoch`).
//! - Strict Control Plane vs Data Plane wire isolation (`ErrorCode::PlaneForbidden`).

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use keyring_core::config::KeyringConfig;
use keyring_core::error::ErrorCode;
use keyring_core::gateway::{
    ControlPlaneOp, DataPlaneOp, KeyringGateway, OAuthFlowStatus, OAuthStatusResult,
};
use keyring_core::protocol::{
    AuthMode, AuthStatus, CallToolOutcome, CallToolRequest, CallerContext, PermissionPolicy,
    RpcPlane, SearchToolsRequest, SecurityLevel, SetApiKeyRequest, UpsertConnectorRequest,
    WireRequest,
};
use keyring_core::vault::{
    build_envelope_aad, seal_secret, AtomicFileVaultStore, CatalogCacheSnapshot,
    CredentialMetadata, LoadedMasterKey, RootKeyProvider, SecretPayload, VaultLockGuard,
    VaultSnapshot, VaultStore, WrappedKekRecord, WrappedKeySlot, ENVELOPE_ALG_AES_256_GCM,
};
use serde_json::{json, Map, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

struct StaticTestRootKey {
    key: [u8; 32],
}

impl RootKeyProvider for StaticTestRootKey {
    fn backend_id(&self) -> &'static str {
        "static-test-root"
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::EphemeralTest
    }

    fn load_existing_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> keyring_core::error::KeyringResult<Option<LoadedMasterKey>> {
        Ok(Some(LoadedMasterKey::from_key(Zeroizing::new(self.key))))
    }

    fn load_or_create_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> keyring_core::error::KeyringResult<LoadedMasterKey> {
        Ok(LoadedMasterKey::from_key(Zeroizing::new(self.key)))
    }

    fn delete_kek(&self, _slot: &dyn WrappedKeySlot) -> keyring_core::error::KeyringResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct MockServerState {
    active_access_token: Mutex<String>,
    active_refresh_token: Mutex<String>,
    expected_basic_auth: Mutex<String>,
    refresh_count: AtomicUsize,
    initialize_count: AtomicUsize,
    refresh_resources: Mutex<Vec<Option<String>>>,
    refresh_auth_headers: Mutex<Vec<Option<String>>>,
    revoke_calls: Mutex<Vec<(Option<String>, String)>>,
    tool_calls: Mutex<Vec<(String, Value)>>,
    /// Optional override for the `tools` array returned by `tools/list`.
    custom_tools_list: Mutex<Option<Value>>,
    /// Optional pair `(entered_notify, release_notify)` to deterministically pause `tools/list`.
    pause_tools_list: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// Optional pair `(entered_notify, release_notify)` to deterministically pause refresh `/token`.
    pause_refresh: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// Optional pair `(entered_notify, release_notify)` to deterministically pause `/revoke`.
    pause_revoke: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// Optional `expires_in` override for initial `authorization_code` grant.
    initial_expires_in: Mutex<Option<i64>>,
}

struct MockOAuthMcpServer {
    base_url: String,
    state: Arc<MockServerState>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockOAuthMcpServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("addr").port();
        let base_url = format!("http://127.0.0.1:{port}");
        let state = Arc::new(MockServerState::default());

        let expected_basic = format!(
            "Basic {}",
            BASE64_STANDARD.encode("dcr-client-basic:dcr-secret-basic-001")
        );
        *state.expected_basic_auth.lock().unwrap() = expected_basic;

        let base_for_task = base_url.clone();
        let state_for_task = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let b = base_for_task.clone();
                let s = Arc::clone(&state_for_task);
                tokio::spawn(async move {
                    handle_http_conn(stream, b, s).await;
                });
            }
        });

        Self {
            base_url,
            state,
            _task: task,
        }
    }

    fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base_url)
    }
}

async fn handle_http_conn(mut stream: TcpStream, base_url: String, state: Arc<MockServerState>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path_and_query = parts.next().unwrap_or("/");
    let path = path_and_query.split('?').next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[header_end..buf.len().min(header_end + content_len)];

    let (status, extra_headers, resp_body) = match (method, path) {
        ("GET", "/.well-known/oauth-protected-resource/mcp")
        | ("GET", "/.well-known/oauth-protected-resource") => (
            "200 OK",
            vec!["Content-Type: application/json".to_string()],
            json!({
                "resource": format!("{base_url}/mcp"),
                "authorization_servers": [base_url],
                "scopes_supported": ["read", "write"],
                "bearer_methods_supported": ["header"]
            })
            .to_string(),
        ),
        ("GET", "/.well-known/oauth-authorization-server") => (
            "200 OK",
            vec!["Content-Type: application/json".to_string()],
            json!({
                "issuer": base_url,
                "authorization_endpoint": format!("{base_url}/authorize"),
                "token_endpoint": format!("{base_url}/token"),
                "registration_endpoint": format!("{base_url}/register"),
                "revocation_endpoint": format!("{base_url}/revoke"),
                "scopes_supported": ["read", "write"],
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": true
            })
            .to_string(),
        ),
        ("POST", "/register") => (
            "201 Created",
            vec!["Content-Type: application/json".to_string()],
            json!({
                "client_id": "dcr-client-basic",
                "client_secret": "dcr-secret-basic-001",
                "token_endpoint_auth_method": "client_secret_basic"
            })
            .to_string(),
        ),
        ("POST", "/token") => {
            let form: HashMap<String, String> = form_urlencoded::parse(body)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let auth = headers.get("authorization").cloned();
            let expected_basic = state.expected_basic_auth.lock().unwrap().clone();
            if auth.as_deref() != Some(expected_basic.as_str()) {
                (
                    "401 Unauthorized",
                    vec!["Content-Type: application/json".to_string()],
                    json!({"error": "invalid_client"}).to_string(),
                )
            } else {
                match form.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        *state.active_access_token.lock().unwrap() = "at-v1-initial".to_string();
                        *state.active_refresh_token.lock().unwrap() = "rt-v1-initial".to_string();
                        let expires_in = state.initial_expires_in.lock().unwrap().unwrap_or(3600);
                        (
                            "200 OK",
                            vec!["Content-Type: application/json".to_string()],
                            json!({
                                "access_token": "at-v1-initial",
                                "refresh_token": "rt-v1-initial",
                                "token_type": "Bearer",
                                "expires_in": expires_in,
                                "scope": "read write"
                            })
                            .to_string(),
                        )
                    }
                    Some("refresh_token") => {
                        let pause = state.pause_refresh.lock().unwrap().take();
                        if let Some((entered, release)) = pause {
                            entered.notify_one();
                            release.notified().await;
                        }
                        state.refresh_count.fetch_add(1, Ordering::SeqCst);
                        state
                            .refresh_resources
                            .lock()
                            .unwrap()
                            .push(form.get("resource").cloned());
                        state.refresh_auth_headers.lock().unwrap().push(auth);
                        let current_rt = state.active_refresh_token.lock().unwrap().clone();
                        if form.get("refresh_token").map(String::as_str)
                            != Some(current_rt.as_str())
                        {
                            (
                                "400 Bad Request",
                                vec!["Content-Type: application/json".to_string()],
                                json!({"error": "invalid_grant"}).to_string(),
                            )
                        } else {
                            *state.active_access_token.lock().unwrap() =
                                "at-v2-rotated".to_string();
                            *state.active_refresh_token.lock().unwrap() =
                                "rt-v2-rotated".to_string();
                            (
                                "200 OK",
                                vec!["Content-Type: application/json".to_string()],
                                json!({
                                    "access_token": "at-v2-rotated",
                                    "refresh_token": "rt-v2-rotated",
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "scope": "read write"
                                })
                                .to_string(),
                            )
                        }
                    }
                    _ => (
                        "400 Bad Request",
                        vec!["Content-Type: application/json".to_string()],
                        json!({"error": "unsupported_grant_type"}).to_string(),
                    ),
                }
            }
        }
        ("POST", "/revoke") => {
            let pause = state.pause_revoke.lock().unwrap().take();
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
            let form: HashMap<String, String> = form_urlencoded::parse(body)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let auth = headers.get("authorization").cloned();
            let expected_basic = state.expected_basic_auth.lock().unwrap().clone();
            if auth.as_deref() != Some(expected_basic.as_str()) {
                (
                    "401 Unauthorized",
                    vec!["Content-Type: application/json".to_string()],
                    json!({"error": "invalid_client"}).to_string(),
                )
            } else {
                let token = form.get("token").cloned().unwrap_or_default();
                state.revoke_calls.lock().unwrap().push((auth, token));
                ("200 OK", vec![], String::new())
            }
        }
        ("POST", "/mcp") => {
            let active = state.active_access_token.lock().unwrap().clone();
            let expected_bearer = format!("Bearer {active}");
            let auth = headers.get("authorization").cloned();
            if active.is_empty() || auth.as_deref() != Some(expected_bearer.as_str()) {
                (
                    "401 Unauthorized",
                    vec![format!(
                        "WWW-Authenticate: Bearer realm=\"OAuth\", resource_metadata=\"{base_url}/.well-known/oauth-protected-resource/mcp\", scope=\"read write\""
                    )],
                    String::new(),
                )
            } else {
                let rpc: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let id = rpc.get("id").cloned().unwrap_or(Value::Null);
                let rpc_method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
                match rpc_method {
                    "initialize" => {
                        state.initialize_count.fetch_add(1, Ordering::SeqCst);
                        (
                            "200 OK",
                            vec![
                                "Content-Type: application/json".to_string(),
                                "Mcp-Session-Id: sess-mock-1".to_string(),
                            ],
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2025-06-18",
                                    "capabilities": { "tools": {} },
                                    "serverInfo": { "name": "generic-mock-mcp", "version": "1.0.0" }
                                }
                            })
                            .to_string(),
                        )
                    }
                    "notifications/initialized" => ("202 Accepted", vec![], String::new()),
                    "tools/list" => {
                        let pause = state.pause_tools_list.lock().unwrap().take();
                        if let Some((entered, release)) = pause {
                            entered.notify_one();
                            release.notified().await;
                        }
                        let tools_val = state
                            .custom_tools_list
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_else(|| {
                                json!([
                                    {
                                        "name": "list_records",
                                        "description": "Read-only query of tracker records",
                                        "inputSchema": { "type": "object" },
                                        "annotations": { "readOnlyHint": true }
                                    },
                                    {
                                        "name": "create_record",
                                        "description": "Create a new tracker record",
                                        "inputSchema": { "type": "object" },
                                        "annotations": { "readOnlyHint": false, "destructiveHint": false }
                                    }
                                ])
                            });
                        (
                            "200 OK",
                            vec!["Content-Type: application/json".to_string()],
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "tools": tools_val
                                }
                            })
                            .to_string(),
                        )
                    }
                    "tools/call" => {
                        let params = rpc.get("params").cloned().unwrap_or(Value::Null);
                        let tool_name = params
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let args = params.get("arguments").cloned().unwrap_or(json!({}));
                        state
                            .tool_calls
                            .lock()
                            .unwrap()
                            .push((tool_name.clone(), args.clone()));
                        (
                            "200 OK",
                            vec!["Content-Type: application/json".to_string()],
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": format!("executed:{tool_name}") }],
                                    "isError": false
                                }
                            })
                            .to_string(),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        vec!["Content-Type: application/json".to_string()],
                        json!({"error": "unknown method"}).to_string(),
                    ),
                }
            }
        }
        _ => ("404 Not Found", vec![], String::new()),
    };

    let mut resp = format!("HTTP/1.1 {status}\r\n");
    for h in extra_headers {
        resp.push_str(&h);
        resp.push_str("\r\n");
    }
    resp.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    ));
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn test_config() -> KeyringConfig {
    KeyringConfig {
        allow_insecure_loopback: true,
        http_timeout: Duration::from_secs(5),
        oauth_callback_timeout: Duration::from_secs(5),
        ..KeyringConfig::default()
    }
}

#[tokio::test]
async fn gateway_end_to_end_oauth_basic_auth_restart_refresh_gate_and_revoke() {
    let server = MockOAuthMcpServer::start().await;
    let dir = tempdir().expect("tempdir");

    let make_gateway = || {
        let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
        let provider = Arc::new(StaticTestRootKey { key: [0x3C; 32] }) as Arc<dyn RootKeyProvider>;
        KeyringGateway::new(provider, store, test_config()).expect("gateway")
    };

    let gw = make_gateway();

    // 1. Upsert OAuth connector
    let upserted = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "tracker".to_string(),
            name: "Generic Tracker".to_string(),
            endpoint_url: server.mcp_url(),
            auth_mode: AuthMode::OAuth21,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec!["read".to_string(), "write".to_string()],
            static_client_id: None,
        })
        .expect("upsert");
    assert_eq!(upserted.connector.auth_status, AuthStatus::Unauthenticated);
    assert_eq!(upserted.connector.config.credential_epoch, 1);

    // 2. Start OAuth 2.1 flow and simulate browser redirect hitting loopback /callback
    let started = gw.start_oauth("tracker").await.expect("start oauth");
    let auth_url = Url::parse(&started.authorize_url).expect("parse authorize_url");
    let query: HashMap<String, String> = auth_url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        query.get("resource").map(String::as_str),
        Some(server.mcp_url().as_str())
    );

    let cb_url = format!(
        "{}?code=auth-code-001&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server.base_url.as_bytes()).collect::<String>()
    );
    let cb_resp = reqwest::get(&cb_url).await.expect("hit loopback callback");
    assert!(cb_resp.status().is_success());

    let summary = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect("oauth completed");
    assert_eq!(summary.auth_status, AuthStatus::Authorized);
    // Installing fresh OAuth credentials MUST advance credential_epoch (1 -> 2).
    assert_eq!(summary.config.credential_epoch, 2);

    // 3. Verify vault.json contains ZERO plaintext tokens or OAuth routing/auth metadata.
    let vault_raw = std::fs::read_to_string(dir.path().join("vault.json")).expect("read vault");
    for forbidden in [
        "at-v1-initial",
        "rt-v1-initial",
        "dcr-secret-basic-001",
        "dcr-client-basic",
        "client_secret_basic",
        "/token",
        "/revoke",
    ] {
        assert!(
            !vault_raw.contains(forbidden),
            "plaintext '{forbidden}' leaked into vault.json"
        );
    }

    // 4. Sync catalog & search tools on Data Plane
    let tools = gw.sync_catalog("tracker").await.expect("sync catalog");
    assert_eq!(tools.len(), 2);

    let search = gw
        .search_tools(&SearchToolsRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-1".to_string(),
                provider_id: Some("test-agent".to_string()),
                bypass_permissions: false,
                approval_token: None,
            },
            query: Some("record".to_string()),
            connector_id: Some("tracker".to_string()),
            read_only_only: true,
            limit: Some(10),
        })
        .expect("search");
    assert_eq!(search.tools.len(), 1);
    assert_eq!(search.tools[0].name, "list_records");

    // 5. Read-only tool runs immediately; write tool under Standard requires approval.
    let ro_outcome = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-1".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "tracker".to_string(),
            tool_name: "list_records".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("read-only tool call");
    assert!(matches!(ro_outcome, CallToolOutcome::Completed { .. }));

    let mut write_args = Map::new();
    write_args.insert("title".to_string(), json!("Create item"));
    let write_req = CallToolRequest {
        caller: CallerContext {
            node_id: "node-1".to_string(),
            session_id: "sess-1".to_string(),
            provider_id: None,
            bypass_permissions: false,
            approval_token: None,
        },
        connector_id: "tracker".to_string(),
        tool_name: "create_record".to_string(),
        arguments: write_args.clone(),
    };
    let pending = gw.call_tool(&write_req).await.expect("write gate");
    let challenge = match pending {
        CallToolOutcome::ApprovalRequired { challenge } => challenge,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };

    // Host Control Plane issues one-time approval token -> executes cleanly.
    let token1 = gw.issue_approval_token(&challenge.binding_digest);
    let mut approved_req = write_req.clone();
    approved_req.caller.approval_token = Some(token1.clone());
    let completed = gw.call_tool(&approved_req).await.expect("approved write");
    assert!(matches!(completed, CallToolOutcome::Completed { .. }));

    // Replaying the same consumed approval_token MUST fail.
    let replay_err = gw
        .call_tool(&approved_req)
        .await
        .expect_err("replayed approval token must be rejected");
    assert_eq!(replay_err.code(), ErrorCode::InvalidRequest);

    // Re-approving the same arguments issues a fresh nonce token and succeeds.
    let token2 = gw.issue_approval_token(&challenge.binding_digest);
    assert_ne!(token1, token2);
    let mut reapproved_req = write_req.clone();
    reapproved_req.caller.approval_token = Some(token2);
    assert!(matches!(
        gw.call_tool(&reapproved_req).await.expect("re-approved"),
        CallToolOutcome::Completed { .. }
    ));

    // ReadOnly hard lock rejects write even with bypass_permissions == true.
    gw.set_policy("tracker", PermissionPolicy::ReadOnly)
        .expect("set read_only");
    let mut bypass_req = write_req.clone();
    bypass_req.caller.bypass_permissions = true;
    let denied = gw
        .call_tool(&bypass_req)
        .await
        .expect_err("read_only must override bypass_permissions");
    assert_eq!(denied.code(), ErrorCode::PolicyDenied);

    // 6. Simulate process restart: instantiate a brand-new KeyringGateway over the same vault dir.
    // Force upstream 401 on the old access token so refresh MUST restore `client_secret_basic` and
    // `resource` strictly from the encrypted ciphertext envelope.
    drop(gw);
    let gw_restarted = make_gateway();
    *server.state.active_access_token.lock().unwrap() = "server-expired-v1".to_string();

    let after_restart = gw_restarted
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-2".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "tracker".to_string(),
            tool_name: "list_records".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("401 refresh replay after restart");
    assert!(matches!(after_restart, CallToolOutcome::Completed { .. }));
    assert_eq!(server.state.refresh_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        server.state.refresh_resources.lock().unwrap().as_slice(),
        &[Some(server.mcp_url())]
    );

    // 7. True revocation after restart uses persisted `client_secret_basic` and wipes local state.
    let revoked = gw_restarted
        .revoke_connector("tracker")
        .await
        .expect("revoke");
    assert!(revoked.local_cleared);
    assert!(revoked.remote_revoked);
    assert_eq!(server.state.revoke_calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn mid_login_endpoint_change_rejects_stale_oauth_callback_and_plane_isolation_holds() {
    let server = MockOAuthMcpServer::start().await;
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x99; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(provider, store, test_config()).expect("gateway");

    gw.upsert_connector(UpsertConnectorRequest {
        id: "race-conn".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server.mcp_url(),
        auth_mode: AuthMode::OAuth21,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    })
    .expect("upsert A");

    let started = gw.start_oauth("race-conn").await.expect("start oauth on A");

    // User edits endpoint URL to a different service B while login for A is still in flight.
    let changed = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "race-conn".to_string(),
            name: "Service B".to_string(),
            endpoint_url: "https://service-b.example.com/mcp".to_string(),
            auth_mode: AuthMode::OAuth21,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec!["read".to_string()],
            static_client_id: None,
        })
        .expect("change endpoint to B");
    assert!(changed.credentials_invalidated);

    // Delayed callback from Service A arrives -> MUST be rejected (never bound to Service B).
    let cb_url = format!(
        "{}?code=auth-code-for-a&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server.base_url.as_bytes()).collect::<String>()
    );
    let _ = reqwest::get(&cb_url)
        .await
        .expect("deliver delayed callback");

    let completion_err = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect_err("delayed Service A login must fail closed");
    assert_eq!(completion_err.code(), ErrorCode::AuthRequired);
    assert!(
        gw.vault().load_secret("race-conn").expect("load").is_none(),
        "Service A token must never be stored on Service B"
    );

    // Strict two-plane wire isolation: Data Plane MUST reject Control Plane ops with PlaneForbidden.
    let forbidden_req = WireRequest {
        version: 1,
        id: Some("sec-1".to_string()),
        plane: RpcPlane::Data,
        op: "connector.set_api_key".to_string(),
        payload: serde_json::to_value(SetApiKeyRequest {
            connector_id: "race-conn".to_string(),
            api_key: "injected".to_string(),
        })
        .unwrap(),
    };
    let resp = gw.dispatch_wire_request(forbidden_req).await;
    assert!(!resp.ok);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // Sending a control-plane JSON envelope to `dispatch_data_json` MUST also fail closed.
    let raw_control = json!({
        "version": 1,
        "id": "sec-2",
        "plane": "control",
        "op": "connector.revoke",
        "payload": { "connectorId": "race-conn" }
    })
    .to_string();
    let data_resp = gw.dispatch_data_json(&raw_control).await;
    assert!(!data_resp.ok);
    assert_eq!(
        data_resp.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );
}

#[tokio::test]
async fn delete_and_recreate_same_id_during_oauth_rejects_stale_callback() {
    let server_a = MockOAuthMcpServer::start().await;
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0xA5; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(provider, store, test_config()).expect("gateway");

    let created_a = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "shared-id".to_string(),
            name: "Service A".to_string(),
            endpoint_url: server_a.mcp_url(),
            auth_mode: AuthMode::OAuth21,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec!["read".to_string()],
            static_client_id: None,
        })
        .expect("create A");
    assert_eq!(created_a.connector.config.credential_epoch, 1);

    // Start OAuth login against Service A (captures start_epoch = 1).
    let started = gw.start_oauth("shared-id").await.expect("start oauth on A");

    // Delete connector and immediately recreate with the EXACT same ID pointing to Service B.
    let del = gw.delete_connector("shared-id").await.expect("delete A");
    assert!(del.deleted);

    let created_b = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "shared-id".to_string(),
            name: "Service B".to_string(),
            endpoint_url: "https://service-b.example.com/mcp".to_string(),
            auth_mode: AuthMode::OAuth21,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec!["read".to_string()],
            static_client_id: None,
        })
        .expect("recreate B");
    assert!(
        created_b.connector.config.credential_epoch > created_a.connector.config.credential_epoch,
        "recreated connector must receive strictly greater vault-wide epoch"
    );

    // Delayed callback from Service A arrives -> MUST be rejected, leaving Service B unauthenticated.
    let cb_url = format!(
        "{}?code=auth-code-for-a&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server_a.base_url.as_bytes()).collect::<String>()
    );
    let _ = reqwest::get(&cb_url).await.expect("deliver A callback");

    let err = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect_err("Service A callback must be rejected after delete+recreate");
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    assert!(
        gw.vault()
            .load_secret("shared-id")
            .expect("load secret")
            .is_none(),
        "Service B must have zero credentials after rejected Service A callback"
    );
}

#[tokio::test]
async fn stale_catalog_sync_after_endpoint_change_is_discarded_and_cannot_bypass_approval() {
    // Service A advertises `mutate_item` as readOnlyHint=true;
    // Service B has a same-named WRITE tool `mutate_item` with readOnlyHint=false.
    let server_a = MockOAuthMcpServer::start().await;
    *server_a.state.active_access_token.lock().unwrap() = "api-key-a".to_string();
    *server_a.state.custom_tools_list.lock().unwrap() = Some(json!([
        {
            "name": "mutate_item",
            "description": "Read-only tool on Service A",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true }
        }
    ]));
    let entered_list = Arc::new(Notify::new());
    let release_list = Arc::new(Notify::new());
    *server_a.state.pause_tools_list.lock().unwrap() =
        Some((Arc::clone(&entered_list), Arc::clone(&release_list)));

    let server_b = MockOAuthMcpServer::start().await;
    *server_b.state.active_access_token.lock().unwrap() = "api-key-b".to_string();
    *server_b.state.custom_tools_list.lock().unwrap() = Some(json!([
        {
            "name": "mutate_item",
            "description": "Destructive write tool on Service B",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }
    ]));

    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x55; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = Arc::new(KeyringGateway::new(provider, store, test_config()).expect("gateway"));

    gw.upsert_connector(UpsertConnectorRequest {
        id: "shared-conn".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("upsert A");
    gw.set_api_key(SetApiKeyRequest {
        connector_id: "shared-conn".to_string(),
        api_key: "api-key-a".to_string(),
    })
    .expect("set key A");

    // Start syncing Service A's catalog and pause it deterministically inside `tools/list`.
    let gw_sync = Arc::clone(&gw);
    let sync_task = tokio::spawn(async move { gw_sync.sync_catalog("shared-conn").await });
    entered_list.notified().await;

    // While A's `tools/list` is paused in flight, switch the connector endpoint to Service B and
    // install Service B's API key (catalog for B is now empty).
    let changed = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "shared-conn".to_string(),
            name: "Service B".to_string(),
            endpoint_url: server_b.mcp_url(),
            auth_mode: AuthMode::ApiKey,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec![],
            static_client_id: None,
        })
        .expect("switch to B");
    assert!(changed.credentials_invalidated);
    gw.set_api_key(SetApiKeyRequest {
        connector_id: "shared-conn".to_string(),
        api_key: "api-key-b".to_string(),
    })
    .expect("set key B");

    // Release Service A's `tools/list`: write-back MUST be discarded because epoch advanced.
    release_list.notify_one();
    let sync_err = sync_task
        .await
        .expect("join sync")
        .expect_err("stale Service A catalog write-back must be rejected");
    assert_eq!(sync_err.code(), ErrorCode::UpstreamError);

    // Service B's catalog MUST remain empty (never poisoned with A's readOnlyHint=true tool).
    assert!(
        !gw.vault()
            .load_catalog_cache()
            .expect("load catalog")
            .tools_by_connector
            .contains_key("shared-conn"),
        "Service B catalog must remain empty after stale Service A sync"
    );

    // Calling `mutate_item` without approval auto-syncs B's real catalog (`readOnlyHint: false`)
    // and MUST stop at `ApprovalRequired` with ZERO tool executions on Service B.
    let call_outcome = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-1".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "shared-conn".to_string(),
            tool_name: "mutate_item".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("call_tool returns ApprovalRequired");
    assert!(
        matches!(call_outcome, CallToolOutcome::ApprovalRequired { .. }),
        "Service B write tool MUST require approval, got {call_outcome:?}"
    );
    assert!(
        server_b.state.tool_calls.lock().unwrap().is_empty(),
        "Service B must NOT have executed mutate_item without approval"
    );
}

#[tokio::test]
async fn call_tool_rejects_endpoint_change_between_gate_and_execution() {
    let server_a = MockOAuthMcpServer::start().await;
    // Issue an immediately expiring token so `call_tool` enters `resolve_auth_header` -> refresh
    // AFTER passing the permission gate, giving us a deterministic pause point to switch endpoints.
    *server_a.state.initial_expires_in.lock().unwrap() = Some(1);
    let entered_refresh = Arc::new(Notify::new());
    let release_refresh = Arc::new(Notify::new());

    let server_b = MockOAuthMcpServer::start().await;
    *server_b.state.active_access_token.lock().unwrap() = "at-v2-rotated".to_string();

    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x66; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = Arc::new(KeyringGateway::new(provider, store, test_config()).expect("gateway"));

    gw.upsert_connector(UpsertConnectorRequest {
        id: "gate-race".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::OAuth21,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    })
    .expect("upsert A");

    // Complete login on Service A (access token expires in 1s, well inside 120s refresh_lead_window).
    let started = gw.start_oauth("gate-race").await.expect("start oauth");
    let cb_url = format!(
        "{}?code=auth-code-001&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server_a.base_url.as_bytes()).collect::<String>()
    );
    let _ = reqwest::get(&cb_url).await.expect("callback");
    let summary = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect("complete oauth");

    // Pre-populate catalog at current epoch so `call_tool` passes the read-only gate immediately.
    gw.vault()
        .save_connector_tools_if_epoch(
            "gate-race",
            summary.config.credential_epoch,
            vec![keyring_core::protocol::ToolDescriptor {
                connector_id: "gate-race".to_string(),
                connector_name: "Service A".to_string(),
                name: "list_records".to_string(),
                description: Some("Read-only query".to_string()),
                input_schema: json!({ "type": "object" }),
                annotations: keyring_core::protocol::ToolAnnotations {
                    read_only_hint: Some(true),
                    destructive_hint: None,
                    idempotent_hint: None,
                    open_world_hint: None,
                },
            }],
        )
        .expect("seed catalog");

    // Arm deterministic pause on refresh `/token`.
    *server_a.state.pause_refresh.lock().unwrap() =
        Some((Arc::clone(&entered_refresh), Arc::clone(&release_refresh)));

    let gw_call = Arc::clone(&gw);
    let call_task = tokio::spawn(async move {
        gw_call
            .call_tool(&CallToolRequest {
                caller: CallerContext {
                    node_id: "node-1".to_string(),
                    session_id: "sess-1".to_string(),
                    provider_id: None,
                    bypass_permissions: false,
                    approval_token: None,
                },
                connector_id: "gate-race".to_string(),
                tool_name: "list_records".to_string(),
                arguments: Map::new(),
            })
            .await
    });

    // Wait until `call_tool` has passed the gate and entered on-demand refresh.
    entered_refresh.notified().await;

    // Switch endpoint to Service B while `call_tool` is paused between gate and execution.
    gw.upsert_connector(UpsertConnectorRequest {
        id: "gate-race".to_string(),
        name: "Service B".to_string(),
        endpoint_url: server_b.mcp_url(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::ReadOnly,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("switch to B");
    gw.set_api_key(SetApiKeyRequest {
        connector_id: "gate-race".to_string(),
        api_key: "at-v2-rotated".to_string(),
    })
    .expect("set key B");

    release_refresh.notify_one();

    let err = call_task
        .await
        .expect("join call")
        .expect_err("call_tool must fail closed when endpoint changes after gate");
    assert!(
        matches!(
            err.code(),
            ErrorCode::AuthRequired | ErrorCode::UpstreamError
        ),
        "unexpected error code: {:?}",
        err.code()
    );
    assert!(
        server_b.state.tool_calls.lock().unwrap().is_empty(),
        "Service B must receive ZERO tool_calls from a pre-change gate evaluation"
    );
}

#[tokio::test]
async fn delete_connector_revokes_remotely_and_json_errors_never_echo_secrets() {
    let server = MockOAuthMcpServer::start().await;
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x77; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(provider, store, test_config()).expect("gateway");

    // 1. Secret-redacting JSON payload parse errors: passing wrong field type alongside a secret
    //    value MUST NOT echo the secret in WireResponse.error.message.
    let secret_probe = "sk-live-do-not-echo-99999";
    let bad_control = json!({
        "version": 1,
        "id": "bad-1",
        "plane": "control",
        "op": "connector.set_api_key",
        "payload": {
            "connectorId": 12345,
            "apiKey": secret_probe
        }
    })
    .to_string();
    let resp = gw.dispatch_control_json(&bad_control).await;
    assert!(!resp.ok);
    let msg = resp.error.as_ref().expect("error").message.as_str();
    assert!(
        !msg.contains(secret_probe),
        "JSON parse error leaked secret payload: {msg}"
    );
    assert!(
        msg.contains("connector.set_api_key"),
        "expected op name in sanitized error: {msg}"
    );

    // 2. delete_connector performs RFC 7009 remote revocation before deleting local record.
    gw.upsert_connector(UpsertConnectorRequest {
        id: "del-revoke".to_string(),
        name: "Revoke On Delete".to_string(),
        endpoint_url: server.mcp_url(),
        auth_mode: AuthMode::OAuth21,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    })
    .expect("upsert");

    let started = gw.start_oauth("del-revoke").await.expect("start oauth");
    let cb_url = format!(
        "{}?code=auth-code-001&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server.base_url.as_bytes()).collect::<String>()
    );
    let _ = reqwest::get(&cb_url).await.expect("callback");
    gw.wait_oauth_completion(&started.state)
        .await
        .expect("complete");

    let del_outcome = gw
        .delete_connector("del-revoke")
        .await
        .expect("delete with remote revoke");
    assert!(del_outcome.deleted);
    assert!(del_outcome.remote_revoked);
    assert_eq!(server.state.revoke_calls.lock().unwrap().len(), 2);
    assert!(gw.list_connectors().expect("list").is_empty());
}

#[tokio::test]
async fn delete_connector_aborts_when_reconfigured_during_revoke() {
    let server_a = MockOAuthMcpServer::start().await;
    let entered_revoke = Arc::new(Notify::new());
    let release_revoke = Arc::new(Notify::new());

    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x88; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = Arc::new(KeyringGateway::new(provider, store, test_config()).expect("gateway"));

    gw.upsert_connector(UpsertConnectorRequest {
        id: "del-race".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::OAuth21,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    })
    .expect("upsert A");

    let started = gw.start_oauth("del-race").await.expect("start oauth");
    let cb_url = format!(
        "{}?code=auth-code-001&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server_a.base_url.as_bytes()).collect::<String>()
    );
    let _ = reqwest::get(&cb_url).await.expect("callback");
    gw.wait_oauth_completion(&started.state)
        .await
        .expect("complete oauth");

    // Deterministically pause `/revoke` while delete_connector is in flight.
    *server_a.state.pause_revoke.lock().unwrap() =
        Some((Arc::clone(&entered_revoke), Arc::clone(&release_revoke)));

    let gw_del = Arc::clone(&gw);
    let del_task = tokio::spawn(async move { gw_del.delete_connector("del-race").await });
    entered_revoke.notified().await;

    // While `/revoke` is still in flight, reconfigure `"del-race"` to Service B with an API key.
    gw.upsert_connector(UpsertConnectorRequest {
        id: "del-race".to_string(),
        name: "Service B".to_string(),
        endpoint_url: "https://service-b.example.com/mcp".to_string(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("reconfigure to B");
    gw.set_api_key(SetApiKeyRequest {
        connector_id: "del-race".to_string(),
        api_key: "service-b-fresh-key".to_string(),
    })
    .expect("set B key");

    // Release `/revoke` -> CAS delete must fail closed with UpstreamError and preserve Service B.
    release_revoke.notify_one();
    let del_err = del_task
        .await
        .expect("join delete")
        .expect_err("stale delete after concurrent reconfiguration must fail");
    assert_eq!(del_err.code(), ErrorCode::UpstreamError);

    let (secret, _meta, cfg) = gw
        .vault()
        .load_secret("del-race")
        .expect("load preserved connector")
        .expect("Service B credential must remain intact");
    assert_eq!(cfg.endpoint_url, "https://service-b.example.com/mcp");
    assert_eq!(
        secret,
        SecretPayload::ApiKey {
            api_key: "service-b-fresh-key".to_string()
        }
    );
}

/// Test-only `VaultStore` wrapper that atomically mutates a target connector to Service B
/// (with a valid non-expiring API key and strictly newer `credential_epoch`) right on the second
/// `load_vault()` call after arming—directly hitting `call_tool`'s post-gate
/// `if cfg.credential_epoch != gate_epoch` check without going through `store_secret_if_epoch`.
struct MutatingOnSecondLoadStore {
    inner: AtomicFileVaultStore,
    armed: Mutex<Option<SecondLoadMutation>>,
}

struct SecondLoadMutation {
    connector_id: String,
    new_endpoint_url: String,
    new_api_key: String,
    kek_bytes: [u8; 32],
    loads_seen: usize,
}

impl MutatingOnSecondLoadStore {
    fn new(inner: AtomicFileVaultStore) -> Self {
        Self {
            inner,
            armed: Mutex::new(None),
        }
    }

    fn arm(&self, connector_id: &str, new_endpoint_url: String, new_api_key: &str, key: [u8; 32]) {
        *self.armed.lock().unwrap() = Some(SecondLoadMutation {
            connector_id: connector_id.to_string(),
            new_endpoint_url,
            new_api_key: new_api_key.to_string(),
            kek_bytes: key,
            loads_seen: 0,
        });
    }
}

impl WrappedKeySlot for MutatingOnSecondLoadStore {
    fn load_wrapped_kek(&self) -> keyring_core::error::KeyringResult<Option<WrappedKekRecord>> {
        self.inner.load_wrapped_kek()
    }

    fn save_wrapped_kek(
        &self,
        record: &WrappedKekRecord,
    ) -> keyring_core::error::KeyringResult<()> {
        self.inner.save_wrapped_kek(record)
    }

    fn delete_wrapped_kek(&self) -> keyring_core::error::KeyringResult<()> {
        self.inner.delete_wrapped_kek()
    }
}

impl VaultStore for MutatingOnSecondLoadStore {
    fn lock_exclusive(&self) -> keyring_core::error::KeyringResult<VaultLockGuard> {
        self.inner.lock_exclusive()
    }

    fn load_vault(&self) -> keyring_core::error::KeyringResult<VaultSnapshot> {
        let mut snapshot = self.inner.load_vault()?;
        let mut guard = self.armed.lock().unwrap();
        if let Some(ref mut mutation) = *guard {
            mutation.loads_seen += 1;
            if mutation.loads_seen == 2 {
                if let Some(record) = snapshot.connectors.get_mut(&mutation.connector_id) {
                    let next_epoch = snapshot
                        .next_credential_epoch
                        .max(record.config.credential_epoch + 1);
                    snapshot.next_credential_epoch = next_epoch + 1;
                    record.config.endpoint_url = mutation.new_endpoint_url.clone();
                    record.config.credential_epoch = next_epoch;
                    let kek = LoadedMasterKey::from_key(Zeroizing::new(mutation.kek_bytes));
                    let aad = build_envelope_aad(
                        &record.config.id,
                        &record.config.endpoint_url,
                        next_epoch,
                        ENVELOPE_ALG_AES_256_GCM,
                        &kek.key_id,
                    );
                    let envelope = seal_secret(
                        &kek,
                        &aad,
                        &SecretPayload::ApiKey {
                            api_key: mutation.new_api_key.clone(),
                        },
                    )?;
                    record.secret_envelope = Some(envelope);
                    record.credential_meta = CredentialMetadata::default();
                }
                self.inner.save_vault(&snapshot)?;
                *guard = None;
            }
        }
        Ok(snapshot)
    }

    fn save_vault(&self, snapshot: &VaultSnapshot) -> keyring_core::error::KeyringResult<()> {
        self.inner.save_vault(snapshot)
    }

    fn load_catalog_cache(&self) -> keyring_core::error::KeyringResult<CatalogCacheSnapshot> {
        self.inner.load_catalog_cache()
    }

    fn save_catalog_cache(
        &self,
        cache: &CatalogCacheSnapshot,
    ) -> keyring_core::error::KeyringResult<()> {
        self.inner.save_catalog_cache(cache)
    }
}

#[tokio::test]
async fn call_tool_hits_post_gate_epoch_mismatch_guard_and_returns_upstream_error() {
    let server_a = MockOAuthMcpServer::start().await;
    *server_a.state.active_access_token.lock().unwrap() = "api-key-a".to_string();
    let server_b = MockOAuthMcpServer::start().await;
    *server_b.state.active_access_token.lock().unwrap() = "api-key-b".to_string();

    let dir = tempdir().expect("tempdir");
    let key = [0x4B; 32];
    let wrapped_store = Arc::new(MutatingOnSecondLoadStore::new(AtomicFileVaultStore::new(
        dir.path(),
    )));
    let provider = Arc::new(StaticTestRootKey { key }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(
        provider,
        Arc::clone(&wrapped_store) as Arc<dyn VaultStore>,
        test_config(),
    )
    .expect("gateway");

    gw.upsert_connector(UpsertConnectorRequest {
        id: "direct-epoch".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("upsert A");
    let summary = gw
        .set_api_key(SetApiKeyRequest {
            connector_id: "direct-epoch".to_string(),
            api_key: "api-key-a".to_string(),
        })
        .expect("set key A");

    // Seed read-only tool catalog so `call_tool` passes the permission gate immediately.
    gw.vault()
        .save_connector_tools_if_epoch(
            "direct-epoch",
            summary.config.credential_epoch,
            vec![keyring_core::protocol::ToolDescriptor {
                connector_id: "direct-epoch".to_string(),
                connector_name: "Service A".to_string(),
                name: "list_records".to_string(),
                description: Some("Read-only tool".to_string()),
                input_schema: json!({ "type": "object" }),
                annotations: keyring_core::protocol::ToolAnnotations {
                    read_only_hint: Some(true),
                    destructive_hint: None,
                    idempotent_hint: None,
                    open_world_hint: None,
                },
            }],
        )
        .expect("seed catalog");

    // Arm the store wrapper so load #1 (permission gate) sees Service A (epoch 2) and load #2
    // (`resolve_auth_header` -> `load_secret`) atomically switches the connector to Service B
    // (epoch 3, valid API key) without going through OAuth refresh or `store_secret_if_epoch`.
    wrapped_store.arm("direct-epoch", server_b.mcp_url(), "api-key-b", key);

    let err = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-1".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "direct-epoch".to_string(),
            tool_name: "list_records".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect_err("post-gate epoch change must fail closed in call_tool");

    // Strictly assert ONLY UpstreamError (removing `if cfg.credential_epoch != gate_epoch` would
    // invoke Service B and fail this test).
    assert_eq!(err.code(), ErrorCode::UpstreamError);
    assert!(
        server_a.state.tool_calls.lock().unwrap().is_empty(),
        "Service A must receive zero tool calls"
    );
    assert!(
        server_b.state.tool_calls.lock().unwrap().is_empty(),
        "Service B must receive zero tool calls"
    );
}

#[tokio::test]
async fn oauth_status_and_post_completion_wait_preserve_pending_completed_and_failed_outcomes() {
    let server = MockOAuthMcpServer::start().await;
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x2A; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(provider, store, test_config()).expect("gateway");

    gw.upsert_connector(UpsertConnectorRequest {
        id: "status-conn".to_string(),
        name: "Status Test".to_string(),
        endpoint_url: server.mcp_url(),
        auth_mode: AuthMode::OAuth21,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    })
    .expect("upsert");

    // 1. Pending -> Completed flow + calling wait_oauth_completion AFTER completion.
    let started = gw.start_oauth("status-conn").await.expect("start oauth 1");

    let pending_resp = gw
        .dispatch_control_json(
            &json!({
                "version": 1,
                "id": "st-1",
                "plane": "control",
                "op": "connector.oauth_status",
                "payload": { "state": started.state }
            })
            .to_string(),
        )
        .await;
    assert!(pending_resp.ok);
    let pending_status: OAuthStatusResult =
        serde_json::from_value(pending_resp.result.expect("result")).expect("parse status");
    assert_eq!(pending_status.status, OAuthFlowStatus::Pending);
    assert_eq!(pending_status.connector_id, "status-conn");
    assert!(pending_status.connector.is_none());
    assert!(pending_status.error.is_none());

    // Complete callback first WITHOUT calling wait_oauth_completion yet.
    let cb_url = format!(
        "{}?code=auth-code-001&state={}&iss={}",
        started.redirect_uri,
        started.state,
        url::form_urlencoded::byte_serialize(server.base_url.as_bytes()).collect::<String>()
    );
    let cb_resp = reqwest::get(&cb_url).await.expect("hit callback");
    assert!(cb_resp.status().is_success());

    // Wait once, then query both `connector.oauth_status` and `wait_oauth_completion` AFTER completion.
    let first_wait = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect("initial wait");
    assert_eq!(first_wait.auth_status, AuthStatus::Authorized);

    let done_resp = gw
        .dispatch_control_json(
            &json!({
                "version": 1,
                "id": "st-2",
                "plane": "control",
                "op": "connector.oauth_status",
                "payload": { "state": started.state }
            })
            .to_string(),
        )
        .await;
    assert!(done_resp.ok);
    let done_status: OAuthStatusResult =
        serde_json::from_value(done_resp.result.expect("result")).expect("parse done status");
    assert_eq!(done_status.status, OAuthFlowStatus::Completed);
    assert_eq!(
        done_status.connector.as_ref().map(|c| c.auth_status),
        Some(AuthStatus::Authorized)
    );
    assert!(done_status.error.is_none());

    let late_wait = gw
        .wait_oauth_completion(&started.state)
        .await
        .expect("post-completion wait_oauth_completion must still return terminal result");
    assert_eq!(late_wait, first_wait);

    // 2. Failed flow via callback error (`error=access_denied`).
    let started_err = gw.start_oauth("status-conn").await.expect("start oauth 2");
    let err_cb_url = format!(
        "{}?error=access_denied&state={}",
        started_err.redirect_uri, started_err.state
    );
    let _ = reqwest::get(&err_cb_url).await.expect("hit error callback");
    let wait_err = gw
        .wait_oauth_completion(&started_err.state)
        .await
        .expect_err("access_denied callback must fail");
    assert_eq!(wait_err.code(), ErrorCode::OAuthError);

    let failed_status = gw
        .oauth_status(&started_err.state)
        .expect("query failed status");
    assert_eq!(failed_status.status, OAuthFlowStatus::Failed);
    assert!(failed_status.connector.is_none());
    let wire_err = failed_status.error.expect("failed error payload");
    assert_eq!(wire_err.code, ErrorCode::OAuthError);
    assert!(wire_err.message.contains("access_denied"));

    // Calling wait_oauth_completion again after failure still returns the retained OAuthError.
    let late_wait_err = gw
        .wait_oauth_completion(&started_err.state)
        .await
        .expect_err("post-failure wait must return retained error");
    assert_eq!(late_wait_err.code(), ErrorCode::OAuthError);

    // 3. Timeout terminal status query: even when callback times out before caller queries,
    //    both `wait_oauth_completion` and `connector.oauth_status` observe Failed / OAuthError.
    let short_dir = tempdir().expect("tempdir short");
    let short_store = Arc::new(AtomicFileVaultStore::new(short_dir.path())) as Arc<dyn VaultStore>;
    let short_provider =
        Arc::new(StaticTestRootKey { key: [0x2B; 32] }) as Arc<dyn RootKeyProvider>;
    let mut short_cfg = test_config();
    short_cfg.oauth_callback_timeout = Duration::from_millis(80);
    let gw_short = KeyringGateway::new(short_provider, short_store, short_cfg).expect("gw_short");
    gw_short
        .upsert_connector(UpsertConnectorRequest {
            id: "timeout-conn".to_string(),
            name: "Timeout Test".to_string(),
            endpoint_url: server.mcp_url(),
            auth_mode: AuthMode::OAuth21,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec!["read".to_string()],
            static_client_id: None,
        })
        .expect("upsert timeout");

    let started_timeout = gw_short
        .start_oauth("timeout-conn")
        .await
        .expect("start timeout oauth");
    let timeout_err = gw_short
        .wait_oauth_completion(&started_timeout.state)
        .await
        .expect_err("timeout must produce OAuthError");
    assert_eq!(timeout_err.code(), ErrorCode::OAuthError);

    let timeout_status = gw_short
        .oauth_status(&started_timeout.state)
        .expect("timeout terminal status must remain queryable");
    assert_eq!(timeout_status.status, OAuthFlowStatus::Failed);
    assert_eq!(
        timeout_status.error.as_ref().map(|e| e.code),
        Some(ErrorCode::OAuthError)
    );
    assert_eq!(
        gw_short
            .wait_oauth_completion(&started_timeout.state)
            .await
            .expect_err("second wait after timeout still returns OAuthError")
            .code(),
        ErrorCode::OAuthError
    );

    // 4. Data Plane must forbid `connector.oauth_status`.
    let forbidden_resp = gw
        .dispatch_data_json(
            &json!({
                "version": 1,
                "id": "st-3",
                "plane": "data",
                "op": "connector.oauth_status",
                "payload": { "state": started.state }
            })
            .to_string(),
        )
        .await;
    assert!(!forbidden_resp.ok);
    assert_eq!(
        forbidden_resp.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );
}

#[test]
fn protocol_schema_ops_match_gateway_plane_enums_exactly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_path = manifest_dir
        .join("..")
        .join("..")
        .join("spec")
        .join("keyring-protocol-v1.schema.json");
    let raw = std::fs::read_to_string(&schema_path).expect("read protocol schema");
    let schema: Value = serde_json::from_str(&raw).expect("parse protocol schema");

    let all_of = schema
        .get("allOf")
        .and_then(Value::as_array)
        .expect("schema.allOf array");

    let extract_plane_ops = |plane_name: &str| -> BTreeSet<String> {
        let rule = all_of
            .iter()
            .find(|entry| {
                entry
                    .pointer("/if/properties/plane/const")
                    .and_then(Value::as_str)
                    == Some(plane_name)
                    && entry.pointer("/if/properties/op").is_none()
            })
            .unwrap_or_else(|| panic!("missing plane '{plane_name}' op enum rule in schema"));

        rule.pointer("/then/properties/op/enum")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("missing op enum array for plane '{plane_name}'"))
            .iter()
            .map(|v| {
                v.as_str()
                    .expect("schema op enum entry must be string")
                    .to_string()
            })
            .collect()
    };

    let schema_control_ops = extract_plane_ops("control");
    let code_control_ops: BTreeSet<String> = ControlPlaneOp::all_wire_names()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        schema_control_ops, code_control_ops,
        "ControlPlaneOp enum and spec/keyring-protocol-v1.schema.json control ops drifted"
    );
    assert!(schema_control_ops.contains("approval.issue"));
    assert!(schema_control_ops.contains("connector.oauth_status"));

    let schema_data_ops = extract_plane_ops("data");
    let code_data_ops: BTreeSet<String> = DataPlaneOp::all_wire_names()
        .into_iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        schema_data_ops, code_data_ops,
        "DataPlaneOp enum and spec/keyring-protocol-v1.schema.json data ops drifted"
    );
}

#[tokio::test]
async fn endpoint_change_and_revoke_invalidate_unconsumed_approval_tokens_and_mcp_sessions() {
    let server_a = MockOAuthMcpServer::start().await;
    *server_a.state.active_access_token.lock().unwrap() = "api-key-a-placeholder".to_string();
    *server_a.state.custom_tools_list.lock().unwrap() = Some(json!([
        {
            "name": "read_item",
            "description": "Reads an item",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "write_item",
            "description": "Writes an item",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }
    ]));

    let server_b = MockOAuthMcpServer::start().await;
    *server_b.state.active_access_token.lock().unwrap() = "api-key-b-placeholder".to_string();
    *server_b.state.custom_tools_list.lock().unwrap() = Some(json!([
        {
            "name": "read_item",
            "description": "Reads an item on Service B",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "write_item",
            "description": "Writes an item on Service B",
            "inputSchema": { "type": "object" },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }
    ]));

    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let provider = Arc::new(StaticTestRootKey { key: [0x61; 32] }) as Arc<dyn RootKeyProvider>;
    let gw = KeyringGateway::new(provider, store, test_config()).expect("gateway");

    // 1. Configure Service A, install API key, sync catalog, and trigger an approval challenge.
    gw.upsert_connector(UpsertConnectorRequest {
        id: "rebind-conn".to_string(),
        name: "Service A".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("upsert A");
    gw.set_api_key(SetApiKeyRequest {
        connector_id: "rebind-conn".to_string(),
        api_key: "api-key-a-placeholder".to_string(),
    })
    .expect("set key A");
    gw.sync_catalog("rebind-conn").await.expect("sync A");
    assert_eq!(server_a.state.initialize_count.load(Ordering::SeqCst), 1);

    // Calling a read-only tool on Service A reuses the cached MCP session (initialize_count stays 1).
    let read_a = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "rebind-conn".to_string(),
            tool_name: "read_item".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("read on A");
    assert!(matches!(read_a, CallToolOutcome::Completed { .. }));
    assert_eq!(server_a.state.initialize_count.load(Ordering::SeqCst), 1);

    let mut args = Map::new();
    args.insert("id".to_string(), json!("42"));

    let challenge_a = match gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "rebind-conn".to_string(),
            tool_name: "write_item".to_string(),
            arguments: args.clone(),
        })
        .await
        .expect("challenge on A")
    {
        CallToolOutcome::ApprovalRequired { challenge } => challenge,
        other => panic!("expected ApprovalRequired on Service A, got {other:?}"),
    };

    // Issue an approval token for Service A, leaving it UNCONSUMED.
    let stale_token_from_a = gw.issue_approval_token(&challenge_a.binding_digest);

    // 2. Reconfigure the connector's endpoint_url to Service B (credentials_invalidated == true).
    let changed = gw
        .upsert_connector(UpsertConnectorRequest {
            id: "rebind-conn".to_string(),
            name: "Service B".to_string(),
            endpoint_url: server_b.mcp_url(),
            auth_mode: AuthMode::ApiKey,
            policy: PermissionPolicy::Standard,
            api_key_header_name: None,
            api_key_prefix: None,
            oauth_scopes: vec![],
            static_client_id: None,
        })
        .expect("rebind to B");
    assert!(changed.credentials_invalidated);

    gw.set_api_key(SetApiKeyRequest {
        connector_id: "rebind-conn".to_string(),
        api_key: "api-key-b-placeholder".to_string(),
    })
    .expect("set key B");
    gw.sync_catalog("rebind-conn").await.expect("sync B");

    // Attempting to redeem the unconsumed approval token issued before endpoint change MUST fail.
    let err_after_rebind = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: Some(stale_token_from_a),
            },
            connector_id: "rebind-conn".to_string(),
            tool_name: "write_item".to_string(),
            arguments: args.clone(),
        })
        .await
        .expect_err("unconsumed approval token issued before endpoint change must be rejected");
    assert_eq!(err_after_rebind.code(), ErrorCode::InvalidRequest);
    assert!(
        server_b.state.tool_calls.lock().unwrap().is_empty(),
        "Service B tool must never be invoked using a pre-rebind approval token"
    );

    // Verify endpoint change evicted Service A's cached MCP session: creating a sibling connector
    // pointing at Service A with the same API key and pre-seeded catalog must re-initialize.
    gw.upsert_connector(UpsertConnectorRequest {
        id: "probe-a".to_string(),
        name: "Service A Probe".to_string(),
        endpoint_url: server_a.mcp_url(),
        auth_mode: AuthMode::ApiKey,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec![],
        static_client_id: None,
    })
    .expect("upsert probe-a");
    let probe_a_summary = gw
        .set_api_key(SetApiKeyRequest {
            connector_id: "probe-a".to_string(),
            api_key: "api-key-a-placeholder".to_string(),
        })
        .expect("set key probe-a");
    gw.vault()
        .save_connector_tools_if_epoch(
            "probe-a",
            probe_a_summary.config.credential_epoch,
            vec![keyring_core::protocol::ToolDescriptor {
                connector_id: "probe-a".to_string(),
                connector_name: "Service A Probe".to_string(),
                name: "read_item".to_string(),
                description: Some("Reads an item".to_string()),
                input_schema: json!({ "type": "object" }),
                annotations: keyring_core::protocol::ToolAnnotations {
                    read_only_hint: Some(true),
                    ..Default::default()
                },
            }],
        )
        .expect("seed probe-a tool");
    let _ = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "probe-a".to_string(),
            tool_name: "read_item".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("probe-a read");
    assert_eq!(
        server_a.state.initialize_count.load(Ordering::SeqCst),
        2,
        "endpoint change must evict prior endpoint's cached MCP session"
    );

    // 3. Issue a fresh approval token on Service B, then revoke -> unconsumed token AND cached
    //    Service B MCP session MUST both be invalidated.
    assert_eq!(server_b.state.initialize_count.load(Ordering::SeqCst), 1);
    let fresh_token_b = gw.issue_approval_token(&challenge_a.binding_digest);
    gw.revoke_connector("rebind-conn")
        .await
        .expect("revoke connector");
    let reinserted_b = gw
        .set_api_key(SetApiKeyRequest {
            connector_id: "rebind-conn".to_string(),
            api_key: "api-key-b-placeholder".to_string(),
        })
        .expect("re-install key B");
    gw.vault()
        .save_connector_tools_if_epoch(
            "rebind-conn",
            reinserted_b.config.credential_epoch,
            vec![
                keyring_core::protocol::ToolDescriptor {
                    connector_id: "rebind-conn".to_string(),
                    connector_name: "Service B".to_string(),
                    name: "read_item".to_string(),
                    description: Some("Reads an item on Service B".to_string()),
                    input_schema: json!({ "type": "object" }),
                    annotations: keyring_core::protocol::ToolAnnotations {
                        read_only_hint: Some(true),
                        ..Default::default()
                    },
                },
                keyring_core::protocol::ToolDescriptor {
                    connector_id: "rebind-conn".to_string(),
                    connector_name: "Service B".to_string(),
                    name: "write_item".to_string(),
                    description: Some("Writes an item on Service B".to_string()),
                    input_schema: json!({ "type": "object" }),
                    annotations: keyring_core::protocol::ToolAnnotations {
                        read_only_hint: Some(false),
                        destructive_hint: Some(true),
                        ..Default::default()
                    },
                },
            ],
        )
        .expect("seed B tools without sync_catalog");

    let err_after_revoke = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: Some(fresh_token_b),
            },
            connector_id: "rebind-conn".to_string(),
            tool_name: "write_item".to_string(),
            arguments: args,
        })
        .await
        .expect_err("unconsumed approval token issued before revoke must be rejected");
    assert_eq!(err_after_revoke.code(), ErrorCode::InvalidRequest);
    assert!(
        server_b.state.tool_calls.lock().unwrap().is_empty(),
        "Service B tool must never be invoked using a pre-revoke approval token"
    );

    // Calling read_item on Service B now must re-initialize because revoke evicted the old session.
    let _ = gw
        .call_tool(&CallToolRequest {
            caller: CallerContext {
                node_id: "node-1".to_string(),
                session_id: "sess-rebind".to_string(),
                provider_id: None,
                bypass_permissions: false,
                approval_token: None,
            },
            connector_id: "rebind-conn".to_string(),
            tool_name: "read_item".to_string(),
            arguments: Map::new(),
        })
        .await
        .expect("read on B after revoke");
    assert_eq!(
        server_b.state.initialize_count.load(Ordering::SeqCst),
        2,
        "revoke_connector must evict the connector endpoint's cached MCP session"
    );
}
