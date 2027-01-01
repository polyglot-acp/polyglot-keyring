use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use keyring_core::catalog::search_catalog;
use keyring_core::config::KeyringConfig;
use keyring_core::error::{ErrorCode, KeyringError};
use keyring_core::gate::{
    compute_approval_binding_digest, evaluate_tool_call, ApprovalTokenSigner, GateOutcome,
};
use keyring_core::mcp::{AuthHeader, McpCallError, StreamableHttpMcpClient};
use keyring_core::protocol::{
    CallerContext, PermissionPolicy, SearchToolsRequest, ToolAnnotations, ToolDescriptor,
};
use keyring_core::vault::CatalogCacheSnapshot;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockHttpResponse {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    chunked: bool,
}

impl MockHttpResponse {
    fn json(status_line: &'static str, value: &Value) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(value).expect("serialize mock json"),
            chunked: false,
        }
    }

    fn sse(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_line: "200 OK",
            headers: vec![(
                "Content-Type".to_string(),
                "text/event-stream; charset=utf-8".to_string(),
            )],
            body: body.into(),
            chunked: false,
        }
    }

    fn empty(status_line: &'static str) -> Self {
        Self {
            status_line,
            headers: Vec::new(),
            body: Vec::new(),
            chunked: false,
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn with_chunked(mut self) -> Self {
        self.chunked = true;
        self
    }
}

struct MockServerHandle {
    base_url: String,
    task: tokio::task::JoinHandle<()>,
}

impl MockServerHandle {
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock_http_server<F>(handler: F) -> MockServerHandle
where
    F: Fn(RecordedHttpRequest) -> MockHttpResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock server");
    let addr = listener.local_addr().expect("mock server addr");
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut socket).await {
                    let resp = handler(req);
                    let _ = write_http_response(&mut socket, &resp).await;
                }
            });
        }
    });

    MockServerHandle {
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        task,
    }
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedHttpRequest> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = std::str::from_utf8(&raw[..header_end - 4]).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Some(RecordedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_response(
    socket: &mut tokio::net::TcpStream,
    resp: &MockHttpResponse,
) -> std::io::Result<()> {
    let mut out = format!("HTTP/1.1 {}\r\nConnection: close\r\n", resp.status_line);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if resp.chunked {
        out.push_str("Transfer-Encoding: chunked\r\n\r\n");
        socket.write_all(out.as_bytes()).await?;
        if !resp.body.is_empty() {
            let chunk_header = format!("{:x}\r\n", resp.body.len());
            socket.write_all(chunk_header.as_bytes()).await?;
            socket.write_all(&resp.body).await?;
            socket.write_all(b"\r\n").await?;
        }
        socket.write_all(b"0\r\n\r\n").await?;
    } else {
        out.push_str(&format!("Content-Length: {}\r\n\r\n", resp.body.len()));
        socket.write_all(out.as_bytes()).await?;
        socket.write_all(&resp.body).await?;
    }
    socket.shutdown().await
}

fn loopback_config() -> KeyringConfig {
    KeyringConfig {
        allow_insecure_loopback: true,
        ..KeyringConfig::default()
    }
}

fn sample_caller(bypass: bool, approval_token: Option<String>) -> CallerContext {
    CallerContext {
        node_id: "node-desktop-1".to_string(),
        session_id: "session-001".to_string(),
        provider_id: Some("agy".to_string()),
        bypass_permissions: bypass,
        approval_token,
    }
}

#[tokio::test]
async fn streamable_http_json_session_pagination_and_call_tool() {
    let init_count = Arc::new(AtomicUsize::new(0));
    let initialized_notif_count = Arc::new(AtomicUsize::new(0));
    let observed_sessions = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

    let init_count_srv = Arc::clone(&init_count);
    let notif_count_srv = Arc::clone(&initialized_notif_count);
    let sessions_srv = Arc::clone(&observed_sessions);

    let server = spawn_mock_http_server(move |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/mcp");
        assert!(req
            .headers
            .get("accept")
            .is_some_and(|v| v.contains("application/json") && v.contains("text/event-stream")));
        assert_eq!(
            req.headers.get("mcp-protocol-version").map(String::as_str),
            Some("2025-06-18")
        );

        let payload: Value = serde_json::from_slice(&req.body).expect("parse jsonrpc request");
        let method = payload["method"].as_str().expect("method string");
        let id = payload.get("id").cloned();

        let session_hdr = req.headers.get("mcp-session-id").cloned();
        sessions_srv
            .lock()
            .expect("lock observed sessions")
            .push(session_hdr.clone());

        match method {
            "initialize" => {
                init_count_srv.fetch_add(1, Ordering::SeqCst);
                MockHttpResponse::json(
                    "200 OK",
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "generic-mock", "version": "1.0.0" }
                        }
                    }),
                )
                .with_header("Mcp-Session-Id", "sess-json-001")
            }
            "notifications/initialized" => {
                assert_eq!(session_hdr.as_deref(), Some("sess-json-001"));
                notif_count_srv.fetch_add(1, Ordering::SeqCst);
                MockHttpResponse::empty("202 Accepted")
            }
            "tools/list" => {
                assert_eq!(session_hdr.as_deref(), Some("sess-json-001"));
                let cursor = payload["params"].get("cursor").and_then(Value::as_str);
                match cursor {
                    None => MockHttpResponse::json(
                        "200 OK",
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "list_records",
                                        "description": "Lists records safely",
                                        "inputSchema": { "type": "object", "properties": { "q": { "type": "string" } } },
                                        "annotations": {
                                            "readOnlyHint": true,
                                            "idempotentHint": true
                                        }
                                    },
                                    {
                                        "name": "delete_record",
                                        "description": "Deletes a record permanently",
                                        "inputSchema": { "type": "object", "required": ["id"] },
                                        "annotations": {
                                            "readOnlyHint": false,
                                            "destructiveHint": true,
                                            "openWorldHint": false
                                        }
                                    }
                                ],
                                "nextCursor": "cursor-page-2"
                            }
                        }),
                    ),
                    Some("cursor-page-2") => MockHttpResponse::json(
                        "200 OK",
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "unannotated_action",
                                        "description": "Action with omitted annotations",
                                        "inputSchema": { "type": "object" }
                                    }
                                ]
                            }
                        }),
                    ),
                    other => panic!("unexpected pagination cursor: {other:?}"),
                }
            }
            "tools/call" => {
                assert_eq!(session_hdr.as_deref(), Some("sess-json-001"));
                let tool_name = payload["params"]["name"].as_str().expect("tool name");
                let args = &payload["params"]["arguments"];
                MockHttpResponse::json(
                    "200 OK",
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("called {tool_name}") }],
                            "structuredContent": { "echo": args },
                            "isError": false
                        }
                    }),
                )
            }
            other => panic!("unexpected MCP method: {other}"),
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let auth = AuthHeader::bearer("test-token-placeholder-001");
    let endpoint = server.url("/mcp");

    let tools = client
        .list_tools(&endpoint, "demo", "Demo Connector", Some(&auth))
        .await
        .expect("list_tools should succeed across 2 pages");

    assert_eq!(tools.len(), 3);
    assert_eq!(tools[0].connector_id, "demo");
    assert_eq!(tools[0].connector_name, "Demo Connector");
    assert_eq!(tools[0].name, "list_records");
    assert_eq!(tools[0].annotations.read_only_hint, Some(true));
    assert_eq!(tools[0].annotations.idempotent_hint, Some(true));
    assert_eq!(tools[1].name, "delete_record");
    assert_eq!(tools[1].annotations.destructive_hint, Some(true));
    assert_eq!(tools[1].annotations.open_world_hint, Some(false));
    assert_eq!(tools[2].name, "unannotated_action");
    assert_eq!(tools[2].annotations.read_only_hint, None);

    // call_tool should reuse the cached session without running initialize a second time.
    let mut args = Map::new();
    args.insert("q".to_string(), json!("hello"));
    let call_res = client
        .call_tool(&endpoint, Some(&auth), "list_records", &args)
        .await
        .expect("call_tool should succeed");

    assert!(!call_res.is_error);
    assert_eq!(call_res.content[0]["text"], "called list_records");
    assert_eq!(
        call_res.structured_content,
        Some(json!({ "echo": { "q": "hello" } }))
    );
    assert_eq!(init_count.load(Ordering::SeqCst), 1);
    assert_eq!(initialized_notif_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        *observed_sessions.lock().expect("lock sessions"),
        vec![
            None,
            Some("sess-json-001".to_string()),
            Some("sess-json-001".to_string()),
            Some("sess-json-001".to_string()),
            Some("sess-json-001".to_string()),
        ]
    );
}

#[tokio::test]
async fn streamable_http_sse_multiframe_response_parsing() {
    let server = spawn_mock_http_server(|req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse request");
        let method = payload["method"].as_str().expect("method");
        let id = payload.get("id").cloned();

        match method {
            "initialize" => {
                let sse = format!(
                    ": server keepalive\r\n\
                     event: message\r\n\
                     data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{{\"level\":\"info\"}}}}\r\n\
                     \r\n\
                     event: message\r\n\
                     data: {{\"jsonrpc\":\"2.0\",\"id\":{id_num},\r\n\
                     data: \"result\":{{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{{}}}}}}\r\n\
                     \r\n",
                    id_num = id.unwrap()
                );
                MockHttpResponse::sse(sse.into_bytes()).with_header("Mcp-Session-Id", "sess-sse-1")
            }
            "notifications/initialized" => MockHttpResponse::empty("204 No Content"),
            "tools/call" => {
                let sse = format!(
                    ": progress stream\n\
                     data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":50}}}}\n\
                     \n\
                     data: {{\"jsonrpc\":\"2.0\",\"id\":999999,\"result\":{{\"content\":[]}}}}\n\
                     \n\
                     event: message\n\
                     data: {{\"jsonrpc\":\"2.0\",\"id\":{id_num},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"sse-ok\"}}],\"isError\":false}}}}\n\
                     \n",
                    id_num = id.unwrap()
                );
                MockHttpResponse::sse(sse.into_bytes()).with_chunked()
            }
            other => panic!("unexpected method {other}"),
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let result = client
        .call_tool(&server.url("/sse"), None, "stream_tool", &Map::new())
        .await
        .expect("SSE tools/call should parse matching frame");

    assert!(!result.is_error);
    assert_eq!(
        result.content,
        vec![json!({ "type": "text", "text": "sse-ok" })]
    );
}

#[tokio::test]
async fn call_tool_reinitializes_once_on_404_and_stops_on_persistent_404() {
    // Subcase A: single expiry recovers on the one automatic re-initialize.
    let init_counter = Arc::new(AtomicUsize::new(0));
    let init_srv = Arc::clone(&init_counter);

    let recovering_server = spawn_mock_http_server(move |req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse request");
        let method = payload["method"].as_str().expect("method");
        let id = payload.get("id").cloned();
        let session = req.headers.get("mcp-session-id").map(String::as_str);

        match method {
            "initialize" => {
                let n = init_srv.fetch_add(1, Ordering::SeqCst) + 1;
                MockHttpResponse::json(
                    "200 OK",
                    &json!({ "jsonrpc": "2.0", "id": id, "result": { "protocolVersion": "2025-06-18" } }),
                )
                .with_header("Mcp-Session-Id", format!("sess-v{n}"))
            }
            "notifications/initialized" => MockHttpResponse::empty("202 Accepted"),
            "tools/call" => {
                if session == Some("sess-v1") {
                    MockHttpResponse::empty("404 Not Found")
                } else {
                    assert_eq!(session, Some("sess-v2"));
                    MockHttpResponse::json(
                        "200 OK",
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "content": [{ "type": "text", "text": "recovered" }] }
                        }),
                    )
                }
            }
            other => panic!("unexpected {other}"),
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let res = client
        .call_tool(&recovering_server.url("/mcp"), None, "ping", &Map::new())
        .await
        .expect("should recover after one re-initialize");
    assert_eq!(res.content[0]["text"], "recovered");
    assert_eq!(init_counter.load(Ordering::SeqCst), 2);

    // Subcase B: persistent 404 exhausts the 1-retry budget cleanly without looping.
    let persistent_init_counter = Arc::new(AtomicUsize::new(0));
    let persistent_call_counter = Arc::new(AtomicUsize::new(0));
    let p_init_srv = Arc::clone(&persistent_init_counter);
    let p_call_srv = Arc::clone(&persistent_call_counter);

    let broken_server = spawn_mock_http_server(move |req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse request");
        let method = payload["method"].as_str().expect("method");
        let id = payload.get("id").cloned();

        match method {
            "initialize" => {
                let n = p_init_srv.fetch_add(1, Ordering::SeqCst) + 1;
                MockHttpResponse::json(
                    "200 OK",
                    &json!({ "jsonrpc": "2.0", "id": id, "result": { "protocolVersion": "2025-06-18" } }),
                )
                .with_header("Mcp-Session-Id", format!("ephemeral-{n}"))
            }
            "notifications/initialized" => MockHttpResponse::empty("202 Accepted"),
            "tools/call" => {
                p_call_srv.fetch_add(1, Ordering::SeqCst);
                MockHttpResponse::empty("404 Not Found")
            }
            other => panic!("unexpected {other}"),
        }
    })
    .await;

    let err = client
        .call_tool(&broken_server.url("/mcp"), None, "ping", &Map::new())
        .await
        .expect_err("persistent 404 must terminate with error");
    assert!(matches!(
        err,
        McpCallError::Other(KeyringError::Upstream(_))
    ));
    assert_eq!(persistent_init_counter.load(Ordering::SeqCst), 2);
    assert_eq!(persistent_call_counter.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unauthorized_401_surfaces_www_authenticate_challenge() {
    let challenge = r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource""#;
    let challenge_srv = challenge.to_string();

    let server = spawn_mock_http_server(move |_req| {
        MockHttpResponse::empty("401 Unauthorized")
            .with_header("WWW-Authenticate", challenge_srv.clone())
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let auth = AuthHeader::bearer("expired-token-placeholder");

    let err = client
        .list_tools(&server.url("/mcp"), "conn-1", "Conn 1", Some(&auth))
        .await
        .expect_err("expected 401 Unauthorized");

    match &err {
        McpCallError::Unauthorized { www_authenticate } => {
            assert_eq!(www_authenticate.as_deref(), Some(challenge));
        }
        other => panic!("expected McpCallError::Unauthorized, got {other:?}"),
    }

    let wire_err = err.into_keyring_error("conn-1");
    assert_eq!(wire_err.code(), ErrorCode::AuthRequired);
    assert!(!wire_err.to_string().contains("expired-token-placeholder"));
}

#[tokio::test]
async fn unauthorized_401_www_authenticate_redacts_echoed_bearer_token() {
    let secret_token = "echoed-secret-bearer-token-placeholder-98765";
    let server = spawn_mock_http_server(move |req| {
        let received_auth = req
            .headers
            .get("authorization")
            .cloned()
            .unwrap_or_default();
        // Hostile or misconfigured upstream echoes the submitted Bearer token inside WWW-Authenticate.
        let echoed_challenge = format!(
            r#"Bearer error="invalid_token", error_description="rejected credential {received_auth}""#
        );
        MockHttpResponse::empty("401 Unauthorized")
            .with_header("WWW-Authenticate", echoed_challenge)
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let auth = AuthHeader::bearer(secret_token);

    let err = client
        .list_tools(&server.url("/mcp"), "conn-echo", "Conn Echo", Some(&auth))
        .await
        .expect_err("expected 401 Unauthorized");

    match &err {
        McpCallError::Unauthorized { www_authenticate } => {
            let challenge = www_authenticate
                .as_deref()
                .expect("sanitized WWW-Authenticate should be preserved");
            assert!(
                challenge.contains("[REDACTED]"),
                "expected [REDACTED] placeholder in sanitized challenge, got: {challenge}"
            );
            assert!(
                !challenge.contains(secret_token),
                "WWW-Authenticate leaked raw Bearer token: {challenge}"
            );
        }
        other => panic!("expected McpCallError::Unauthorized, got {other:?}"),
    }

    let wire_resp = keyring_core::protocol::WireResponse::err(
        Some("req-401".to_string()),
        &err.into_keyring_error("conn-echo"),
    );
    let wire_msg = wire_resp
        .error
        .as_ref()
        .expect("wire error")
        .message
        .as_str();
    assert!(
        wire_msg.contains("[REDACTED]"),
        "WireResponse error message should preserve [REDACTED] marker: {wire_msg}"
    );
    assert!(
        !wire_msg.contains(secret_token),
        "WireResponse error message leaked raw Bearer token: {wire_msg}"
    );
}

#[tokio::test]
async fn redirect_302_is_rejected_without_forwarding_authorization_header() {
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);

    let target_server = spawn_mock_http_server(move |_req| {
        target_hits_srv.fetch_add(1, Ordering::SeqCst);
        MockHttpResponse::empty("200 OK")
    })
    .await;

    let target_location = target_server.url("/capture-token");
    let redirect_server = spawn_mock_http_server(move |_req| {
        MockHttpResponse::empty("302 Found").with_header("Location", target_location.clone())
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("build client");
    let secret = "test-token-placeholder-must-not-redirect";
    let auth = AuthHeader::bearer(secret);

    let err = client
        .call_tool(
            &redirect_server.url("/mcp"),
            Some(&auth),
            "read",
            &Map::new(),
        )
        .await
        .expect_err("302 redirect must be rejected");

    match err {
        McpCallError::Other(ref keyring_err) => {
            assert_eq!(keyring_err.code(), ErrorCode::UnsafeEndpoint);
            assert!(!keyring_err.to_string().contains(secret));
        }
        other => panic!("expected UnsafeEndpoint error, got {other:?}"),
    }

    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never receive a forwarded request or Authorization header"
    );
}

#[tokio::test]
async fn non_https_remote_and_unopted_loopback_endpoints_are_blocked() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let server = spawn_mock_http_server(move |_req| {
        hits_srv.fetch_add(1, Ordering::SeqCst);
        MockHttpResponse::empty("200 OK")
    })
    .await;

    // Default config has allow_insecure_loopback == false.
    let strict_client = StreamableHttpMcpClient::new(KeyringConfig::default()).expect("client");

    for blocked in [
        "http://mcp.example.com/v1",
        "https://user:pass@mcp.example.com/v1",
        &server.url("/mcp"),
    ] {
        let err = strict_client
            .list_tools(blocked, "c1", "C1", None)
            .await
            .expect_err("unsafe endpoint must be blocked");
        match err {
            McpCallError::Other(kerr) => assert_eq!(kerr.code(), ErrorCode::UnsafeEndpoint),
            other => panic!("expected UnsafeEndpoint for {blocked}, got {other:?}"),
        }
    }

    // Even with allow_insecure_loopback == true, non-loopback HTTP remains blocked.
    let dev_client = StreamableHttpMcpClient::new(loopback_config()).expect("client");
    let err = dev_client
        .list_tools("http://mcp.example.com/v1", "c1", "C1", None)
        .await
        .expect_err("remote http must remain blocked");
    assert!(matches!(
        err,
        McpCallError::Other(KeyringError::UnsafeEndpoint(_))
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn custom_api_key_header_is_sent_and_never_leaked_in_errors() {
    let secret = "api-key-sentinel-placeholder-778899";
    let observed_header = Arc::new(Mutex::new(None::<String>));
    let observed_auth = Arc::new(Mutex::new(None::<String>));
    let obs_hdr_srv = Arc::clone(&observed_header);
    let obs_auth_srv = Arc::clone(&observed_auth);

    let server = spawn_mock_http_server(move |req| {
        *obs_hdr_srv.lock().expect("lock header") = req.headers.get("x-api-key").cloned();
        *obs_auth_srv.lock().expect("lock auth") = req.headers.get("authorization").cloned();

        // Deliberately echo the secret back straddling byte 256 to verify redaction precedes truncation.
        let echoed = req.headers.get("x-api-key").cloned().unwrap_or_default();
        let padding = "p".repeat(235);
        MockHttpResponse {
            status_line: "500 Internal Server Error",
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: format!("upstream crash {padding} echoing {echoed}").into_bytes(),
            chunked: false,
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("client");
    let auth = AuthHeader::custom("X-API-Key", secret);

    assert!(!format!("{auth:?}").contains(secret));

    let err = client
        .list_tools(&server.url("/mcp"), "api-conn", "API Conn", Some(&auth))
        .await
        .expect_err("500 must fail");

    assert_eq!(
        observed_header.lock().expect("lock header").as_deref(),
        Some(secret)
    );
    assert_eq!(observed_auth.lock().expect("lock auth").as_deref(), None);

    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        !display.contains(secret),
        "error display leaked secret: {display}"
    );
    assert!(
        !debug.contains(secret),
        "error debug leaked secret: {debug}"
    );
    assert!(
        !display.contains("api-key-sentinel"),
        "error display leaked partial secret prefix: {display}"
    );

    // Invalid header bytes in secret value must also never leak.
    let bad_auth = AuthHeader::custom("X-API-Key", "bad-secret-value\r\ninjected");
    let bad_err = client
        .list_tools(&server.url("/mcp"), "api-conn", "API Conn", Some(&bad_auth))
        .await
        .expect_err("CRLF in header value must fail");
    assert!(!bad_err.to_string().contains("bad-secret-value"));
}

#[tokio::test]
async fn shared_endpoint_isolates_sessions_across_distinct_auth_headers() {
    let server = spawn_mock_http_server(|req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse req");
        let method = payload["method"].as_str().expect("method");
        let id = payload.get("id").cloned();
        let auth = req.headers.get("authorization").cloned().unwrap_or_default();
        let tenant = if auth.contains("tenant-a") { "a" } else { "b" };
        let expected_session = format!("sess-{tenant}");

        match method {
            "initialize" => MockHttpResponse::json(
                "200 OK",
                &json!({ "jsonrpc": "2.0", "id": id, "result": { "protocolVersion": "2025-06-18" } }),
            )
            .with_header("Mcp-Session-Id", expected_session),
            "notifications/initialized" => {
                assert_eq!(
                    req.headers.get("mcp-session-id").map(String::as_str),
                    Some(expected_session.as_str())
                );
                MockHttpResponse::empty("202 Accepted")
            }
            "tools/call" => {
                assert_eq!(
                    req.headers.get("mcp-session-id").map(String::as_str),
                    Some(expected_session.as_str())
                );
                MockHttpResponse::json(
                    "200 OK",
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": [{ "type": "text", "text": tenant }] }
                    }),
                )
            }
            other => panic!("unexpected method {other}"),
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("client");
    let url = server.url("/shared");
    let auth_a = AuthHeader::bearer("tenant-a-token-placeholder");
    let auth_b = AuthHeader::bearer("tenant-b-token-placeholder");

    let res_a = client
        .call_tool(&url, Some(&auth_a), "whoami", &Map::new())
        .await
        .expect("tenant a call");
    let res_b = client
        .call_tool(&url, Some(&auth_b), "whoami", &Map::new())
        .await
        .expect("tenant b call");
    let res_a_again = client
        .call_tool(&url, Some(&auth_a), "whoami", &Map::new())
        .await
        .expect("tenant a cached session call");

    assert_eq!(res_a.content[0]["text"], "a");
    assert_eq!(res_b.content[0]["text"], "b");
    assert_eq!(res_a_again.content[0]["text"], "a");
}

#[tokio::test]
async fn oversized_response_and_duplicate_pagination_cursor_are_rejected() {
    // Oversized chunked response exceeding max_upstream_response_bytes.
    let oversized_server = spawn_mock_http_server(|req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse req");
        let id = payload.get("id").cloned().unwrap_or(json!(1));
        let huge = "x".repeat(512);
        MockHttpResponse::json(
            "200 OK",
            &json!({ "jsonrpc": "2.0", "id": id, "result": { "blob": huge } }),
        )
        .with_chunked()
    })
    .await;

    let mut small_cap = loopback_config();
    small_cap.max_upstream_response_bytes = 128;
    let capped_client = StreamableHttpMcpClient::new(small_cap).expect("client");

    let err = capped_client
        .list_tools(&oversized_server.url("/mcp"), "cap", "Cap", None)
        .await
        .expect_err("oversized body must be rejected");
    assert!(matches!(
        err,
        McpCallError::Other(KeyringError::Upstream(_))
    ));
    assert!(err.to_string().contains("max_upstream_response_bytes"));

    // Duplicate pagination cursor loop guard.
    let loop_server = spawn_mock_http_server(|req| {
        let payload: Value = serde_json::from_slice(&req.body).expect("parse req");
        let method = payload["method"].as_str().expect("method");
        let id = payload.get("id").cloned();
        match method {
            "initialize" => MockHttpResponse::json(
                "200 OK",
                &json!({ "jsonrpc": "2.0", "id": id, "result": { "protocolVersion": "2025-06-18" } }),
            ),
            "notifications/initialized" => MockHttpResponse::empty("202 Accepted"),
            "tools/list" => MockHttpResponse::json(
                "200 OK",
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{ "name": "t1", "inputSchema": { "type": "object" } }],
                        "nextCursor": "stuck-cursor"
                    }
                }),
            ),
            other => panic!("unexpected {other}"),
        }
    })
    .await;

    let client = StreamableHttpMcpClient::new(loopback_config()).expect("client");
    let loop_err = client
        .list_tools(&loop_server.url("/mcp"), "loop", "Loop", None)
        .await
        .expect_err("duplicate cursor must abort pagination");
    assert!(loop_err.to_string().contains("duplicate cursor"));
}

#[test]
fn catalog_search_ranking_filtering_limit_and_needing_auth() {
    let make_tool =
        |conn_id: &str, conn_name: &str, name: &str, desc: &str, read_only: Option<bool>| {
            ToolDescriptor {
                connector_id: conn_id.to_string(),
                connector_name: conn_name.to_string(),
                name: name.to_string(),
                description: Some(desc.to_string()),
                input_schema: json!({ "type": "object" }),
                annotations: ToolAnnotations {
                    read_only_hint: read_only,
                    ..ToolAnnotations::default()
                },
            }
        };

    let mut tools_by_connector = BTreeMap::new();
    tools_by_connector.insert(
        "tracker".to_string(),
        vec![
            make_tool(
                "tracker",
                "Project Tracker",
                "ticket",
                "Inspect a single ticket",
                Some(true),
            ),
            make_tool(
                "tracker",
                "Project Tracker",
                "ticket_search",
                "Search tickets across projects",
                Some(true),
            ),
            make_tool(
                "tracker",
                "Project Tracker",
                "archive_ticket",
                "Archive an existing ticket",
                Some(false),
            ),
            make_tool(
                "tracker",
                "Project Tracker",
                "sync_notes",
                "Mention ticket numbers inside notes",
                None,
            ),
        ],
    );
    tools_by_connector.insert(
        "docs".to_string(),
        vec![
            make_tool(
                "docs",
                "Ticket Knowledge Base",
                "page_get",
                "Fetch a wiki page",
                Some(true),
            ),
            make_tool(
                "docs",
                "Ticket Knowledge Base",
                "page_update",
                "Update a wiki page",
                Some(false),
            ),
        ],
    );
    tools_by_connector.insert(
        "billing".to_string(),
        vec![make_tool(
            "billing",
            "Billing Ledger",
            "invoice_list",
            "List monthly invoices",
            Some(true),
        )],
    );

    let cache = CatalogCacheSnapshot {
        schema_version: 1,
        tools_by_connector,
    };

    let config = KeyringConfig {
        default_search_limit: 3,
        max_search_limit: 4,
        ..KeyringConfig::default()
    };

    // 1. Ranking + default limit truncation + connectors_needing_auth dedup/sort.
    let req = SearchToolsRequest {
        caller: sample_caller(false, None),
        query: Some("ticket".to_string()),
        connector_id: None,
        read_only_only: false,
        limit: None,
    };
    let resp = search_catalog(
        &cache,
        vec!["zeta".to_string(), "alpha".to_string(), "zeta".to_string()],
        &req,
        &config,
    );
    // 4 tools in tracker + 2 tools in docs (matching connector_name), excluding billing/invoice_list.
    assert_eq!(resp.total_matched, 6);
    assert_eq!(resp.tools.len(), 3);
    // Exact name > prefix name > segment name > connector name > description.
    let top_names: Vec<&str> = resp.tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(top_names, vec!["ticket", "ticket_search", "archive_ticket"]);
    assert_eq!(resp.connectors_needing_auth, vec!["alpha", "zeta"]);

    // 2. Explicit limit clamped to max_search_limit (4), checking connector_name > description.
    let req_clamped = SearchToolsRequest {
        limit: Some(50),
        ..req.clone()
    };
    let resp_clamped = search_catalog(&cache, vec![], &req_clamped, &config);
    assert_eq!(resp_clamped.total_matched, 6);
    assert_eq!(resp_clamped.tools.len(), 4);
    assert_eq!(resp_clamped.tools[3].name, "page_get");

    // 3. read_only_only excludes both Some(false) and None; connector_id filters both tools and needing_auth.
    let req_ro = SearchToolsRequest {
        caller: sample_caller(false, None),
        query: Some("ticket".to_string()),
        connector_id: Some("tracker".to_string()),
        read_only_only: true,
        limit: Some(10),
    };
    let resp_ro = search_catalog(
        &cache,
        vec!["docs".to_string(), "tracker".to_string()],
        &req_ro,
        &config,
    );
    assert_eq!(resp_ro.total_matched, 2);
    let ro_names: Vec<&str> = resp_ro.tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(ro_names, vec!["ticket", "ticket_search"]);
    assert_eq!(resp_ro.connectors_needing_auth, vec!["tracker"]);

    // 4. Multi-term AND query across connector_name + tool_name.
    let req_multi = SearchToolsRequest {
        caller: sample_caller(false, None),
        query: Some("knowledge page".to_string()),
        connector_id: None,
        read_only_only: false,
        limit: Some(10),
    };
    let resp_multi = search_catalog(&cache, vec![], &req_multi, &config);
    assert_eq!(resp_multi.total_matched, 2);
    let multi_names: Vec<&str> = resp_multi.tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(multi_names, vec!["page_get", "page_update"]);
}

#[test]
fn gate_evaluate_tool_call_full_policy_and_approval_matrix() {
    let signer = ApprovalTokenSigner::from_secret_key([0x5au8; 32]);
    let other_signer = ApprovalTokenSigner::from_secret_key([0xa5u8; 32]);

    let make_tool =
        |name: &str, read_only: Option<bool>, destructive: Option<bool>| ToolDescriptor {
            connector_id: "conn-main".to_string(),
            connector_name: "Main Connector".to_string(),
            name: name.to_string(),
            description: Some("Test tool".to_string()),
            input_schema: json!({ "type": "object" }),
            annotations: ToolAnnotations {
                read_only_hint: read_only,
                destructive_hint: destructive,
                idempotent_hint: None,
                open_world_hint: None,
            },
        };

    let ro_tool = make_tool("get_item", Some(true), Some(false));
    let write_tool = make_tool("delete_item", Some(false), Some(true));
    let unannotated_tool = make_tool("mystery_action", None, None);

    let mut args = Map::new();
    args.insert("itemId".to_string(), json!("item-1"));
    args.insert("meta".to_string(), json!({ "b": 2, "a": 1 }));

    // Read-only tools ALWAYS pass under both Standard and ReadOnly, without bypass or token.
    for policy in [PermissionPolicy::Standard, PermissionPolicy::ReadOnly] {
        let outcome = evaluate_tool_call(
            policy,
            &sample_caller(false, None),
            &ro_tool,
            &args,
            Some(&signer),
        );
        assert!(matches!(outcome, GateOutcome::Allow));
    }

    // Standard policy: non-read-only & unannotated tools require approval when bypass == false.
    for (tool, expect_destructive) in [(&write_tool, true), (&unannotated_tool, false)] {
        let outcome = evaluate_tool_call(
            PermissionPolicy::Standard,
            &sample_caller(false, None),
            tool,
            &args,
            Some(&signer),
        );
        let challenge = match outcome {
            GateOutcome::RequireApproval(c) => c,
            other => panic!("expected RequireApproval for {}, got {other:?}", tool.name),
        };
        assert_eq!(challenge.connector_id, "conn-main");
        assert_eq!(challenge.tool_name, tool.name);
        assert_eq!(challenge.destructive, expect_destructive);
        assert!(!challenge.summary.is_empty());

        let expected_digest =
            compute_approval_binding_digest("session-001", "conn-main", &tool.name, &args);
        assert_eq!(challenge.binding_digest, expected_digest);

        // Valid approval token signed for the exact binding_digest passes (even with reordered JSON keys).
        let valid_token = signer.issue_approval_token(&challenge.binding_digest);
        let mut reordered_args = Map::new();
        reordered_args.insert("meta".to_string(), json!({ "a": 1, "b": 2 }));
        reordered_args.insert("itemId".to_string(), json!("item-1"));

        let approved = evaluate_tool_call(
            PermissionPolicy::Standard,
            &sample_caller(false, Some(valid_token.clone())),
            tool,
            &reordered_args,
            Some(&signer),
        );
        assert!(matches!(approved, GateOutcome::Allow));

        // Tampering with arguments invalidates the approval token.
        let mut tampered_args = args.clone();
        tampered_args.insert("itemId".to_string(), json!("item-999"));
        let tampered_outcome = evaluate_tool_call(
            PermissionPolicy::Standard,
            &sample_caller(false, Some(valid_token.clone())),
            tool,
            &tampered_args,
            Some(&signer),
        );
        assert!(matches!(tampered_outcome, GateOutcome::RequireApproval(_)));

        // Replaying the token from a different session fails.
        let mut other_session_caller = sample_caller(false, Some(valid_token.clone()));
        other_session_caller.session_id = "session-002".to_string();
        let cross_session = evaluate_tool_call(
            PermissionPolicy::Standard,
            &other_session_caller,
            tool,
            &args,
            Some(&signer),
        );
        assert!(matches!(cross_session, GateOutcome::RequireApproval(_)));

        // Token signed by a different gateway signer key fails.
        let wrong_signer_outcome = evaluate_tool_call(
            PermissionPolicy::Standard,
            &sample_caller(false, Some(valid_token.clone())),
            tool,
            &args,
            Some(&other_signer),
        );
        assert!(matches!(
            wrong_signer_outcome,
            GateOutcome::RequireApproval(_)
        ));

        // Standard + bypass_permissions == true passes without token.
        let bypassed = evaluate_tool_call(
            PermissionPolicy::Standard,
            &sample_caller(true, None),
            tool,
            &args,
            Some(&signer),
        );
        assert!(matches!(bypassed, GateOutcome::Allow));

        // ReadOnly policy is a HARD LOCK: denies even with bypass_permissions == true AND valid token!
        let locked = evaluate_tool_call(
            PermissionPolicy::ReadOnly,
            &sample_caller(true, Some(valid_token)),
            tool,
            &args,
            Some(&signer),
        );
        match locked {
            GateOutcome::Deny(err) => assert_eq!(err.code(), ErrorCode::PolicyDenied),
            other => panic!("expected PolicyDenied under ReadOnly lock, got {other:?}"),
        }
    }
}
