//! High-signal integration tests for `keyring-daemon` (`PLG-7` Wave 2 Track 2A).
//!
//! Verifies:
//! 1. Single-instance `.daemon.lock` exclusivity (second daemon fails closed and never deletes
//!    the active daemon's sockets; lock & files are cleanly released on shutdown).
//! 2. Strict Control vs Data plane isolation over `AF_UNIX` UDS sockets plus NDJSON frame bounds.
//! 3. Loopback HTTP debug listener security: non-loopback rejection, 401 on missing/wrong Bearer
//!    token, 403 on any `Origin` header, strict `/v1/control` vs `/v1/data` plane isolation, and
//!    `loopback.token` cleanup on shutdown.
//! 4. `--check` binary exit code 0, `--exit-on-stdin-eof` clean shutdown, and full CLI subcommand
//!    argument parsing.

use std::fs;
use std::io::BufRead;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use keyring_core::config::KeyringConfig;
use keyring_core::error::ErrorCode;
use keyring_core::gateway::KeyringGateway;
use keyring_core::protocol::{AuthMode, PermissionPolicy, WireResponse};
use keyring_core::vault::{AtomicFileVaultStore, RootKeyProvider, VaultStore};
use keyring_daemon::cli::{Cli, CliCommand, ConnectorAction, OAuthAction};
use keyring_daemon::server::{
    start_daemon, DaemonServeOptions, DAEMON_LOCK_FILE_NAME, DEFAULT_CONTROL_SOCKET_NAME,
    DEFAULT_DATA_SOCKET_NAME,
};
use keyring_daemon::uds::MAX_NDJSON_FRAME_BYTES;
use keyring_platform::EphemeralMemoryProvider;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        // Keep the temp directory name compact so AF_UNIX socket paths stay well below
        // OS `SUN_LEN` limits (104 bytes on macOS, 108 bytes on Linux/Windows).
        let short_id = &Uuid::new_v4().simple().to_string()[..8];
        let path = std::env::temp_dir().join(format!("pk-{prefix}-{short_id}"));
        fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_test_gateway(dir: &Path) -> Arc<KeyringGateway> {
    let provider = Arc::new(EphemeralMemoryProvider::new()) as Arc<dyn RootKeyProvider>;
    let store = Arc::new(AtomicFileVaultStore::new(dir)) as Arc<dyn VaultStore>;
    Arc::new(KeyringGateway::new(provider, store, KeyringConfig::default()).expect("gateway"))
}

async fn send_uds_ndjson(socket_path: &Path, line: &str) -> WireResponse {
    let payload = format!("{line}\n");
    #[cfg(unix)]
    {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .expect("connect unix UDS");
        stream
            .write_all(payload.as_bytes())
            .await
            .expect("write UDS frame");
        stream.flush().await.expect("flush UDS");
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .expect("read UDS response line");
        serde_json::from_str(resp_line.trim()).expect("parse WireResponse")
    }
    #[cfg(windows)]
    {
        let path = socket_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            use std::io::{BufRead, BufReader, Write};
            let mut stream =
                uds_windows::UnixStream::connect(&path).expect("connect windows AF_UNIX");
            stream
                .write_all(payload.as_bytes())
                .expect("write UDS frame");
            stream.flush().expect("flush UDS");
            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader
                .read_line(&mut resp_line)
                .expect("read UDS response line");
            serde_json::from_str(resp_line.trim()).expect("parse WireResponse")
        })
        .await
        .expect("join UDS client task")
    }
}

async fn send_raw_http(addr: SocketAddr, raw_request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect loopback HTTP");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write HTTP request");
    stream.flush().await.expect("flush HTTP request");

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .await
        .expect("read HTTP response");
    let text = String::from_utf8(raw_resp).expect("utf8 HTTP response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("valid HTTP response with header separator");
    let status_line = head.lines().next().expect("status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status code");
    (status_code, body.to_string())
}

#[tokio::test]
async fn second_daemon_instance_is_rejected_by_single_instance_lock() {
    let dir = TestTempDir::new("single-inst");
    let gw1 = build_test_gateway(dir.path());
    let opts1 = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    let daemon1 = start_daemon(gw1, opts1.clone())
        .await
        .expect("first daemon starts cleanly");

    assert!(dir.path().join(DAEMON_LOCK_FILE_NAME).exists());
    let control_sock = daemon1
        .control_socket_path()
        .expect("control socket")
        .to_path_buf();
    assert!(control_sock.exists());

    // Starting a second daemon over the same data directory MUST fail closed immediately.
    let gw2 = build_test_gateway(dir.path());
    let err = match start_daemon(gw2, opts1.clone()).await {
        Ok(_) => panic!("second daemon instance must fail to start"),
        Err(err) => err,
    };
    assert!(
        err.contains(".daemon.lock") || err.contains("already holds"),
        "expected lock contention error, got: {err}"
    );

    // First daemon's UDS socket MUST remain intact and responsive (never deleted by the rejected second instance).
    let status_resp = send_uds_ndjson(
        &control_sock,
        &json!({
            "version": 1,
            "id": "alive-1",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        })
        .to_string(),
    )
    .await;
    assert!(status_resp.ok, "first daemon must remain healthy");

    // Shutting down daemon1 cleans up socket files and releases `.daemon.lock`, allowing restart.
    daemon1.shutdown().await;
    assert!(
        !control_sock.exists(),
        "control socket should be cleaned on shutdown"
    );
    assert!(
        !dir.path().join(DEFAULT_DATA_SOCKET_NAME).exists(),
        "data socket should be cleaned on shutdown"
    );

    let gw3 = build_test_gateway(dir.path());
    let daemon3 = start_daemon(gw3, opts1)
        .await
        .expect("new daemon starts cleanly after prior daemon shutdown");
    daemon3.shutdown().await;
}

#[tokio::test]
async fn uds_control_and_data_sockets_enforce_strict_plane_isolation_and_frame_limits() {
    let dir = TestTempDir::new("uds-planes");
    let gw = build_test_gateway(dir.path());
    let opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    let daemon = start_daemon(gw, opts).await.expect("start daemon");

    let control_sock = daemon
        .control_socket_path()
        .expect("control sock")
        .to_path_buf();
    let data_sock = daemon.data_socket_path().expect("data sock").to_path_buf();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for sock in [&control_sock, &data_sock] {
            let mode = fs::metadata(sock)
                .expect("sock metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "UDS socket must have 0o600 permissions");
        }
    }

    // 1. Control socket accepts Control Plane operations.
    let upsert_resp = send_uds_ndjson(
        &control_sock,
        &json!({
            "version": 1,
            "id": "ctrl-1",
            "plane": "control",
            "op": "connector.upsert",
            "payload": {
                "id": "example-api",
                "name": "Example API",
                "endpointUrl": "https://api.example.com/mcp",
                "authMode": "api_key",
                "policy": "standard"
            }
        })
        .to_string(),
    )
    .await;
    assert!(upsert_resp.ok, "control upsert failed: {upsert_resp:?}");

    // 2. Control socket MUST reject plane="data" with PlaneForbidden.
    let ctrl_reject_data = send_uds_ndjson(
        &control_sock,
        &json!({
            "version": 1,
            "id": "ctrl-deny-1",
            "plane": "data",
            "op": "external_mcp.search",
            "payload": {
                "caller": { "nodeId": "n1", "sessionId": "s1" }
            }
        })
        .to_string(),
    )
    .await;
    assert!(!ctrl_reject_data.ok);
    assert_eq!(
        ctrl_reject_data.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // 3. Data socket MUST reject Control Plane ops even if caller lies and sets plane="data".
    let data_reject_set_key = send_uds_ndjson(
        &data_sock,
        &json!({
            "version": 1,
            "id": "data-deny-1",
            "plane": "data",
            "op": "connector.set_api_key",
            "payload": {
                "connectorId": "example-api",
                "apiKey": "should-be-blocked"
            }
        })
        .to_string(),
    )
    .await;
    assert!(!data_reject_set_key.ok);
    assert_eq!(
        data_reject_set_key.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // 4. Data socket MUST reject plane="control" envelopes with PlaneForbidden.
    let data_reject_ctrl_plane = send_uds_ndjson(
        &data_sock,
        &json!({
            "version": 1,
            "id": "data-deny-2",
            "plane": "control",
            "op": "vault.status",
            "payload": {}
        })
        .to_string(),
    )
    .await;
    assert!(!data_reject_ctrl_plane.ok);
    assert_eq!(
        data_reject_ctrl_plane.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // 5. Data socket accepts legitimate Data Plane search.
    let search_resp = send_uds_ndjson(
        &data_sock,
        &json!({
            "version": 1,
            "id": "data-ok-1",
            "plane": "data",
            "op": "external_mcp.search",
            "payload": {
                "caller": { "nodeId": "n1", "sessionId": "s1" }
            }
        })
        .to_string(),
    )
    .await;
    assert!(search_resp.ok, "data search failed: {search_resp:?}");

    // 6. Oversized NDJSON frame (> MAX_NDJSON_FRAME_BYTES) returns InvalidRequest cleanly.
    let oversized = "x".repeat(MAX_NDJSON_FRAME_BYTES + 128);
    let oversized_resp = send_uds_ndjson(&data_sock, &oversized).await;
    assert!(!oversized_resp.ok);
    assert_eq!(
        oversized_resp.error.as_ref().map(|e| e.code),
        Some(ErrorCode::InvalidRequest)
    );

    // Daemon stays healthy after rejecting oversized frame.
    let still_ok = send_uds_ndjson(
        &control_sock,
        &json!({
            "version": 1,
            "id": "ctrl-2",
            "plane": "control",
            "op": "connector.list",
            "payload": {}
        })
        .to_string(),
    )
    .await;
    assert!(still_ok.ok);

    daemon.shutdown().await;
}

#[tokio::test]
async fn loopback_http_enforces_bearer_token_origin_rejection_and_plane_isolation() {
    let dir = TestTempDir::new("loopback-http");
    let gw = build_test_gateway(dir.path());

    // Non-loopback bind address MUST be refused before binding.
    let mut bad_opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    bad_opts.listen_loopback = Some("0.0.0.0:0".parse().expect("non-loopback addr"));
    let bad_err = match start_daemon(Arc::clone(&gw), bad_opts).await {
        Ok(_) => panic!("non-loopback HTTP bind must fail closed"),
        Err(err) => err,
    };
    assert!(bad_err.contains("non-loopback"));

    let mut opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    opts.listen_loopback = Some("127.0.0.1:0".parse().expect("loopback addr"));
    let daemon = start_daemon(gw, opts).await.expect("start loopback daemon");

    let addr = daemon.loopback_addr().expect("loopback addr");
    let token_path = daemon
        .loopback_token_path()
        .expect("token path")
        .to_path_buf();
    let token = fs::read_to_string(&token_path)
        .expect("read loopback.token")
        .trim()
        .to_string();
    // 256-bit unpadded base64url is 43 characters.
    assert!(
        token.len() >= 43,
        "expected >= 256-bit token, got len {}",
        token.len()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&token_path)
            .expect("token metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "loopback.token must be 0o600 on Unix");
    }

    let control_body = json!({
        "version": 1,
        "id": "http-1",
        "plane": "control",
        "op": "vault.status",
        "payload": {}
    })
    .to_string();

    // 1. Missing Authorization header -> 401 Unauthorized.
    let (status_no_auth, _) = send_raw_http(
        addr,
        &format!(
            "POST /v1/control HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{control_body}",
            control_body.len()
        ),
    )
    .await;
    assert_eq!(status_no_auth, 401);

    // 2. Wrong Bearer token -> 401 Unauthorized.
    let (status_bad_auth, _) = send_raw_http(
        addr,
        &format!(
            "POST /v1/control HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong-token-value\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{control_body}",
            control_body.len()
        ),
    )
    .await;
    assert_eq!(status_bad_auth, 401);

    // 3. Valid Bearer token WITH `Origin` header -> 403 Forbidden (anti-CSRF / DNS rebinding).
    let (status_origin, _) = send_raw_http(
        addr,
        &format!(
            "POST /v1/control HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nOrigin: https://evil.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{control_body}",
            control_body.len()
        ),
    )
    .await;
    assert_eq!(status_origin, 403);

    // 4. Valid Bearer token on POST /v1/control -> 200 OK + ok: true.
    let (status_ok, body_ok) = send_raw_http(
        addr,
        &format!(
            "POST /v1/control HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{control_body}",
            control_body.len()
        ),
    )
    .await;
    assert_eq!(status_ok, 200);
    let parsed_ok: WireResponse = serde_json::from_str(&body_ok).expect("parse wire resp");
    assert!(parsed_ok.ok);

    // 5. Route-to-plane isolation: POST /v1/data rejects control plane envelope with PlaneForbidden.
    let (status_data_deny, body_data_deny) = send_raw_http(
        addr,
        &format!(
            "POST /v1/data HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{control_body}",
            control_body.len()
        ),
    )
    .await;
    assert_eq!(status_data_deny, 200);
    let parsed_data_deny: WireResponse =
        serde_json::from_str(&body_data_deny).expect("parse data deny");
    assert!(!parsed_data_deny.ok);
    assert_eq!(
        parsed_data_deny.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // 6. Route-to-plane isolation: POST /v1/control rejects data plane envelope with PlaneForbidden.
    let data_body = json!({
        "version": 1,
        "id": "http-data-1",
        "plane": "data",
        "op": "external_mcp.search",
        "payload": {
            "caller": { "nodeId": "n1", "sessionId": "s1" }
        }
    })
    .to_string();
    let (status_ctrl_deny, body_ctrl_deny) = send_raw_http(
        addr,
        &format!(
            "POST /v1/control HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data_body}",
            data_body.len()
        ),
    )
    .await;
    assert_eq!(status_ctrl_deny, 200);
    let parsed_ctrl_deny: WireResponse =
        serde_json::from_str(&body_ctrl_deny).expect("parse ctrl deny");
    assert!(!parsed_ctrl_deny.ok);
    assert_eq!(
        parsed_ctrl_deny.error.as_ref().map(|e| e.code),
        Some(ErrorCode::PlaneForbidden)
    );

    // 7. POST /v1/data with valid data plane request succeeds.
    let (status_data_ok, body_data_ok) = send_raw_http(
        addr,
        &format!(
            "POST /v1/data HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data_body}",
            data_body.len()
        ),
    )
    .await;
    assert_eq!(status_data_ok, 200);
    let parsed_data_ok: WireResponse = serde_json::from_str(&body_data_ok).expect("parse data ok");
    assert!(parsed_data_ok.ok);

    // 8. Shutdown removes `loopback.token`.
    daemon.shutdown().await;
    assert!(
        !token_path.exists(),
        "loopback.token must be removed on daemon shutdown"
    );
}

#[test]
fn cli_check_binary_stdin_eof_and_subcommand_parsing() {
    let bin = env!("CARGO_BIN_EXE_polyglot-keyring");

    // 1. `--check` succeeds with exit code 0.
    let check_out = Command::new(bin)
        .arg("--check")
        .output()
        .expect("run polyglot-keyring --check");
    assert!(
        check_out.status.success(),
        "--check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(stdout.contains("polyglot-keyring check OK"));

    // 2. `--exit-on-stdin-eof` exits cleanly and removes sockets when parent closes stdin.
    let dir = TestTempDir::new("stdin-eof");
    let mut child = Command::new(bin)
        .args([
            "--data-dir",
            dir.path().to_str().expect("utf8 path"),
            "serve",
            "--exit-on-stdin-eof",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon with --exit-on-stdin-eof");
    // Drop stdin immediately to deliver EOF to the daemon watchdog.
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("wait for stdin-eof exit");
    assert!(
        output.status.success(),
        "daemon failed to exit cleanly on stdin EOF: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join(DEFAULT_CONTROL_SOCKET_NAME).exists());
    assert!(!dir.path().join(DEFAULT_DATA_SOCKET_NAME).exists());

    // 3. Exhaustive CLI argument parsing checks for all Wave 2 subcommands.
    let serve_cli = Cli::try_parse_from([
        "polyglot-keyring",
        "--data-dir",
        "/tmp/example-vault",
        "--allow-insecure-loopback",
        "serve",
        "--listen-loopback",
        "127.0.0.1:18421",
        "--exit-on-stdin-eof",
    ])
    .expect("parse serve");
    assert!(serve_cli.allow_insecure_loopback);
    assert!(matches!(serve_cli.command, Some(CliCommand::Serve(_))));

    // Custom `--control-socket` / `--data-socket` flags are intentionally removed so sockets
    // stay pinned inside `<data-dir>` under `<data-dir>/.daemon.lock`.
    assert!(
        Cli::try_parse_from([
            "polyglot-keyring",
            "serve",
            "--control-socket",
            "/tmp/other.sock",
        ])
        .is_err(),
        "--control-socket must be rejected"
    );
    assert!(
        Cli::try_parse_from([
            "polyglot-keyring",
            "serve",
            "--data-socket",
            "/tmp/other.sock",
        ])
        .is_err(),
        "--data-socket must be rejected"
    );

    let upsert_cli = Cli::try_parse_from([
        "polyglot-keyring",
        "connector",
        "upsert",
        "--id",
        "example-tracker",
        "--name",
        "Example Tracker",
        "--endpoint-url",
        "https://mcp.example.com/mcp",
        "--auth-mode",
        "oauth21",
        "--policy",
        "read_only",
        "--oauth-scope",
        "read",
    ])
    .expect("parse connector upsert");
    match upsert_cli.command {
        Some(CliCommand::Connector(cmd)) => match cmd.action {
            ConnectorAction::Upsert(args) => {
                assert_eq!(args.id, "example-tracker");
                assert_eq!(AuthMode::from(args.auth_mode), AuthMode::OAuth21);
                assert_eq!(
                    PermissionPolicy::from(args.policy),
                    PermissionPolicy::ReadOnly
                );
                assert_eq!(args.oauth_scopes, vec!["read"]);
            }
            other => panic!("unexpected connector action: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }

    let oauth_cli = Cli::try_parse_from([
        "polyglot-keyring",
        "oauth",
        "login",
        "--connector",
        "example-tracker",
        "--no-open-browser",
    ])
    .expect("parse oauth login");
    match oauth_cli.command {
        Some(CliCommand::Oauth(cmd)) => match cmd.action {
            OAuthAction::Login(args) => {
                assert_eq!(args.connector, "example-tracker");
                assert!(args.no_open_browser);
            }
        },
        other => panic!("unexpected command: {other:?}"),
    }

    let search_cli = Cli::try_parse_from([
        "polyglot-keyring",
        "search",
        "--query",
        "issue",
        "--connector",
        "example-tracker",
        "--read-only-only",
        "--limit",
        "10",
    ])
    .expect("parse search");
    assert!(matches!(search_cli.command, Some(CliCommand::Search(_))));

    let call_cli = Cli::try_parse_from([
        "polyglot-keyring",
        "call",
        "--connector",
        "example-tracker",
        "--tool",
        "list_items",
        "--args",
        "{\"limit\":5}",
        "--bypass-permissions",
        "--approval-token",
        "tok-placeholder",
    ])
    .expect("parse call");
    assert!(matches!(call_cli.command, Some(CliCommand::Call(_))));
}

fn wait_for_child_exit_with_timeout(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll child status") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child process did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test]
async fn daemon_refuses_to_delete_regular_file_at_socket_path() {
    let dir = TestTempDir::new("reg-file");
    let sock_path = dir.path().join(DEFAULT_CONTROL_SOCKET_NAME);
    let sentinel = b"user-owned-regular-file-must-never-be-deleted-sentinel";
    fs::write(&sock_path, sentinel).expect("write regular sentinel file");

    let gw = build_test_gateway(dir.path());
    let opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    let err = match start_daemon(gw, opts).await {
        Ok(_) => panic!("daemon must refuse to unlink a regular file at socket path"),
        Err(err) => err,
    };
    assert!(
        err.contains("non-socket"),
        "expected non-socket safety refusal, got: {err}"
    );

    let preserved = fs::read(&sock_path).expect("regular file must still exist");
    assert_eq!(
        preserved.as_slice(),
        sentinel,
        "regular file contents must remain untouched"
    );

    // Conversely, an actual stale/dead AF_UNIX socket file left behind after a crash IS safely
    // cleaned up once `.daemon.lock` is acquired so the daemon recovers cleanly.
    fs::remove_file(&sock_path).expect("remove sentinel");
    #[cfg(unix)]
    {
        let dead_listener =
            std::os::unix::net::UnixListener::bind(&sock_path).expect("bind stale unix socket");
        drop(dead_listener);
    }
    #[cfg(windows)]
    {
        let dead_listener =
            uds_windows::UnixListener::bind(&sock_path).expect("bind stale windows socket");
        drop(dead_listener);
    }
    assert!(sock_path.exists(), "dead socket file should remain on disk");
    let gw_recover = build_test_gateway(dir.path());
    let daemon = start_daemon(
        gw_recover,
        DaemonServeOptions::for_data_dir(dir.path().to_path_buf()),
    )
    .await
    .expect("daemon must clean up verified stale AF_UNIX socket and start");
    daemon.shutdown().await;
}

#[tokio::test]
async fn mutating_cli_subcommands_fail_closed_while_daemon_holds_lock() {
    let dir = TestTempDir::new("cli-lock");
    let gw = build_test_gateway(dir.path());
    let opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    let daemon = start_daemon(gw, opts).await.expect("start active daemon");

    let vault_path = dir.path().join("vault.json");
    assert!(
        !vault_path.exists(),
        "vault.json should not exist before CLI invocation"
    );

    let bin = env!("CARGO_BIN_EXE_polyglot-keyring");
    let dir_str = dir.path().to_str().expect("utf8 dir");

    let call_out = Command::new(bin)
        .args([
            "--data-dir",
            dir_str,
            "call",
            "--connector",
            "example",
            "--tool",
            "list_items",
        ])
        .output()
        .expect("run CLI call while daemon holds lock");
    assert!(
        !call_out.status.success(),
        "CLI `call` must fail closed when daemon holds .daemon.lock"
    );
    let call_stderr = String::from_utf8_lossy(&call_out.stderr);
    assert!(
        call_stderr.contains(".daemon.lock") || call_stderr.contains("daemon is currently running"),
        "expected daemon lock error on `call`, got: {call_stderr}"
    );

    let sync_out = Command::new(bin)
        .args([
            "--data-dir",
            dir_str,
            "connector",
            "sync-catalog",
            "--connector",
            "example",
        ])
        .output()
        .expect("run CLI sync-catalog while daemon holds lock");
    assert!(
        !sync_out.status.success(),
        "CLI `connector sync-catalog` must fail closed when daemon holds .daemon.lock"
    );
    let sync_stderr = String::from_utf8_lossy(&sync_out.stderr);
    assert!(
        sync_stderr.contains(".daemon.lock") || sync_stderr.contains("daemon is currently running"),
        "expected daemon lock error on `sync-catalog`, got: {sync_stderr}"
    );

    assert!(
        !vault_path.exists(),
        "CLI commands blocked by .daemon.lock must not touch or create vault.json"
    );

    daemon.shutdown().await;
}

#[test]
fn serve_with_idle_uds_client_exits_within_timeout_on_stdin_eof() {
    let bin = env!("CARGO_BIN_EXE_polyglot-keyring");
    let dir = TestTempDir::new("idle-eof");
    let dir_str = dir.path().to_str().expect("utf8 dir");

    let mut child = Command::new(bin)
        .args(["--data-dir", dir_str, "serve", "--exit-on-stdin-eof"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon subprocess");

    // Synchronize deterministically on the daemon's ready line printed to stderr.
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut stderr_reader = std::io::BufReader::new(stderr);
    let mut ready_line = String::new();
    stderr_reader
        .read_line(&mut ready_line)
        .expect("read daemon ready line");
    assert!(
        ready_line.contains("polyglot-keyring daemon ready"),
        "unexpected daemon stderr startup line: {ready_line}"
    );

    // Connect an idle UDS client that sends ZERO bytes and stays open during shutdown.
    let control_sock = dir.path().join(DEFAULT_CONTROL_SOCKET_NAME);
    #[cfg(unix)]
    let _idle_client = std::os::unix::net::UnixStream::connect(&control_sock)
        .expect("connect idle unix UDS client");
    #[cfg(windows)]
    let _idle_client =
        uds_windows::UnixStream::connect(&control_sock).expect("connect idle windows UDS client");

    // Trigger stdin EOF while the idle client remains connected.
    drop(child.stdin.take());

    let status = wait_for_child_exit_with_timeout(&mut child, Duration::from_secs(5));
    assert!(
        status.success(),
        "daemon must exit cleanly with idle UDS client on stdin EOF, got status: {status}"
    );
    assert!(
        !control_sock.exists(),
        "control socket must be removed on exit"
    );
    assert!(
        !dir.path().join(DEFAULT_DATA_SOCKET_NAME).exists(),
        "data socket must be removed on exit"
    );
}

#[test]
fn serve_exits_nonzero_without_hanging_when_loopback_port_is_occupied() {
    let occupied = StdTcpListener::bind("127.0.0.1:0").expect("occupy loopback port");
    let occupied_addr = occupied.local_addr().expect("occupied addr");

    let bin = env!("CARGO_BIN_EXE_polyglot-keyring");
    let dir = TestTempDir::new("port-busy");
    let dir_str = dir.path().to_str().expect("utf8 dir");

    let mut child = Command::new(bin)
        .args([
            "--data-dir",
            dir_str,
            "serve",
            "--listen-loopback",
            &occupied_addr.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon with occupied loopback port");

    let status = wait_for_child_exit_with_timeout(&mut child, Duration::from_secs(5));
    assert!(
        !status.success(),
        "daemon must fail with non-zero exit code when loopback port is already occupied"
    );
    assert!(
        !dir.path().join(DEFAULT_CONTROL_SOCKET_NAME).exists(),
        "partial startup failure must clean up control socket"
    );
    assert!(
        !dir.path().join(DEFAULT_DATA_SOCKET_NAME).exists(),
        "partial startup failure must clean up data socket"
    );

    drop(occupied);
}

#[tokio::test]
async fn loopback_http_enforces_request_read_timeout() {
    let dir = TestTempDir::new("http-timeout");
    let provider = Arc::new(EphemeralMemoryProvider::new()) as Arc<dyn RootKeyProvider>;
    let store = Arc::new(AtomicFileVaultStore::new(dir.path())) as Arc<dyn VaultStore>;
    let config = KeyringConfig {
        http_timeout: Duration::from_millis(80),
        ..KeyringConfig::default()
    };
    let gw = Arc::new(KeyringGateway::new(provider, store, config).expect("gateway"));
    let mut opts = DaemonServeOptions::for_data_dir(dir.path().to_path_buf());
    opts.listen_loopback = Some("127.0.0.1:0".parse().expect("loopback addr"));

    let daemon = start_daemon(gw, opts).await.expect("start daemon");
    let addr = daemon.loopback_addr().expect("loopback addr");

    // Send an incomplete HTTP request header and stall: listener must return 408 Request Timeout.
    let mut stalled = TcpStream::connect(addr)
        .await
        .expect("connect loopback HTTP");
    stalled
        .write_all(b"POST /v1/control HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .expect("write partial headers");
    stalled.flush().await.expect("flush partial headers");

    let mut raw_resp = Vec::new();
    stalled
        .read_to_end(&mut raw_resp)
        .await
        .expect("read timeout response");
    let resp_text = String::from_utf8(raw_resp).expect("utf8 response");
    assert!(
        resp_text.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "expected 408 Request Timeout on stalled request, got: {resp_text}"
    );

    daemon.shutdown().await;
}
