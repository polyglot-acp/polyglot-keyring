//! Optional high-entropy bearer-token loopback HTTP debug listener (`--listen-loopback`).
//!
//! Security invariants:
//! - **Loopback-only bind:** Rejects any non-loopback IP address before binding.
//! - **256-bit OS CSPRNG bearer token:** Generated via `OsRng` and written atomically to
//!   `<data-dir>/loopback.token` with owner-only permissions (Unix `0o600`, Windows protected
//!   current-user-SID DACL). Plaintext token is NEVER logged or printed to stdout/stderr.
//! - **Constant-time token check:** Missing or invalid `Authorization: Bearer <token>` returns
//!   `401 Unauthorized`.
//! - **Browser CSRF & DNS rebinding defense:** Any request containing an `Origin` header is
//!   rejected immediately with `403 Forbidden`.
//! - **Strict route-to-plane isolation:** `POST /v1/control` invokes ONLY
//!   [`KeyringGateway::dispatch_control_json`]; `POST /v1/data` invokes ONLY
//!   [`KeyringGateway::dispatch_data_json`] (never `dispatch_wire_request`).

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use keyring_core::error::{ErrorCode, KeyringError};
use keyring_core::gateway::KeyringGateway;
use keyring_core::protocol::WireResponse;
use keyring_core::vault::manager::{generate_high_entropy_token_b64, write_owner_only_secret_file};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout_at, Instant};
use tracing::warn;

/// Filename inside `<data-dir>` holding the active 256-bit loopback HTTP bearer token.
pub const LOOPBACK_TOKEN_FILE_NAME: &str = "loopback.token";

/// Maximum HTTP request header section size accepted on the loopback HTTP listener (16 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum JSON RPC body size accepted on the loopback HTTP listener (1 MiB).
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Maximum concurrent in-flight connections accepted by the loopback HTTP debug listener.
///
/// Rationale: Bounds per-process memory and socket descriptor usage (`64 * (16 KiB + 1 MiB)`
/// worst-case request buffers) against local connection-flood DoS while comfortably handling
/// desktop debug and operator CLI bursts.
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 64;

/// Running loopback HTTP debug listener handle that cleans up `loopback.token` on shutdown/drop.
pub struct LoopbackHttpHandle {
    local_addr: SocketAddr,
    token_path: PathBuf,
    task: Option<JoinHandle<()>>,
}

impl LoopbackHttpHandle {
    /// Binds a loopback-only HTTP listener at `bind_addr`, writes a fresh 256-bit bearer token to
    /// `<data_dir>/loopback.token`, and spawns the connection handler loop.
    pub async fn start(
        bind_addr: SocketAddr,
        data_dir: &Path,
        gateway: Arc<KeyringGateway>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "refusing to bind loopback HTTP listener to non-loopback address '{bind_addr}'"
            ));
        }

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|err| format!("failed to bind loopback HTTP listener '{bind_addr}': {err}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| format!("failed to query loopback HTTP local address: {err}"))?;

        let bearer_token = Arc::new(generate_high_entropy_token_b64());
        let token_path = data_dir.join(LOOPBACK_TOKEN_FILE_NAME);
        write_owner_only_secret_file(&token_path, bearer_token.as_bytes())
            .map_err(|err| format!("failed to write loopback bearer token file: {err}"))?;

        // Emit only the file path (NEVER the plaintext bearer token) for operator discovery.
        eprintln!(
            "polyglot-keyring loopback HTTP listening on http://{local_addr} (bearer token file: {})",
            token_path.display()
        );

        let task = tokio::spawn(async move {
            let mut connections: JoinSet<()> = JoinSet::new();
            let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
            loop {
                let permit = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                    acquired = Arc::clone(&conn_semaphore).acquire_owned() => {
                        match acquired {
                            Ok(permit) => permit,
                            Err(_) => break,
                        }
                    }
                };

                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        drop(permit);
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {
                        drop(permit);
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let gw = Arc::clone(&gateway);
                                let token = Arc::clone(&bearer_token);
                                connections.spawn(async move {
                                    let _permit = permit;
                                    handle_http_connection(stream, gw, token.as_str()).await;
                                });
                            }
                            Err(err) => {
                                drop(permit);
                                warn!(error = %err, "loopback HTTP accept failed");
                                break;
                            }
                        }
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });

        Ok(Self {
            local_addr,
            token_path,
            task: Some(task),
        })
    }

    /// Returns the actual bound loopback socket address (resolving port `0` if requested).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the path to `<data-dir>/loopback.token`.
    pub fn token_path(&self) -> &Path {
        &self.token_path
    }

    /// Waits for the HTTP accept loop to terminate and removes `<data-dir>/loopback.token`.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = fs::remove_file(&self.token_path);
    }
}

impl Drop for LoopbackHttpHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = fs::remove_file(&self.token_path);
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    gateway: Arc<KeyringGateway>,
    expected_token: &str,
) {
    // Reuse `KeyringConfig::http_timeout` across the entire header + body read to prevent
    // slow-header / slow-body connections from pinning semaphore permits indefinitely.
    let read_deadline = Instant::now() + gateway.config().http_timeout;

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let read_res = match timeout_at(read_deadline, stream.read(&mut tmp)).await {
            Ok(res) => res,
            Err(_) => {
                let _ = write_json_http(
                    &mut stream,
                    "408 Request Timeout",
                    &[],
                    &json_error(
                        ErrorCode::InvalidRequest,
                        "timed out reading HTTP request headers",
                    ),
                )
                .await;
                return;
            }
        };
        match read_res {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    if pos + 4 > MAX_HTTP_HEADER_BYTES {
                        let _ = write_json_http(
                            &mut stream,
                            "431 Request Header Fields Too Large",
                            &[],
                            &json_error(
                                ErrorCode::InvalidRequest,
                                "HTTP headers exceed size limit",
                            ),
                        )
                        .await;
                        return;
                    }
                    break pos + 4;
                }
                if buf.len() > MAX_HTTP_HEADER_BYTES {
                    let _ = write_json_http(
                        &mut stream,
                        "431 Request Header Fields Too Large",
                        &[],
                        &json_error(ErrorCode::InvalidRequest, "HTTP headers exceed size limit"),
                    )
                    .await;
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or("/");

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut has_origin = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            if key == "origin" {
                has_origin = true;
            }
            headers.insert(key, value.trim().to_string());
        }
    }

    // 1. CSRF / DNS rebinding guard: reject ANY request carrying an `Origin` header with 403.
    if has_origin {
        let _ = write_json_http(
            &mut stream,
            "403 Forbidden",
            &[],
            &json_error(
                ErrorCode::PlaneForbidden,
                "Origin header is forbidden on loopback HTTP listener",
            ),
        )
        .await;
        return;
    }

    // 2. High-entropy Bearer token authentication (constant-time comparison).
    let auth_ok = headers
        .get("authorization")
        .and_then(|value| parse_bearer_token(value))
        .is_some_and(|presented| constant_time_eq(presented.as_bytes(), expected_token.as_bytes()));
    if !auth_ok {
        let _ = write_json_http(
            &mut stream,
            "401 Unauthorized",
            &["WWW-Authenticate: Bearer"],
            &json_error(
                ErrorCode::AuthRequired,
                "missing or invalid loopback bearer token",
            ),
        )
        .await;
        return;
    }

    // 3. Enforce method and strict route-to-plane isolation.
    if !method.eq_ignore_ascii_case("POST") {
        let _ = write_json_http(
            &mut stream,
            "405 Method Not Allowed",
            &["Allow: POST"],
            &json_error(ErrorCode::InvalidRequest, "only POST is supported"),
        )
        .await;
        return;
    }

    let is_control_route = match path {
        "/v1/control" => true,
        "/v1/data" => false,
        _ => {
            let _ = write_json_http(
                &mut stream,
                "404 Not Found",
                &[],
                &json_error(ErrorCode::InvalidRequest, "unknown endpoint path"),
            )
            .await;
            return;
        }
    };

    if headers.contains_key("transfer-encoding") {
        let _ = write_json_http(
            &mut stream,
            "400 Bad Request",
            &[],
            &json_error(
                ErrorCode::InvalidRequest,
                "chunked transfer encoding is not supported; send Content-Length",
            ),
        )
        .await;
        return;
    }

    let content_length: usize = match headers.get("content-length").map(|v| v.parse::<usize>()) {
        Some(Ok(len)) => len,
        Some(Err(_)) => {
            let _ = write_json_http(
                &mut stream,
                "400 Bad Request",
                &[],
                &json_error(ErrorCode::InvalidRequest, "invalid Content-Length header"),
            )
            .await;
            return;
        }
        None => {
            let _ = write_json_http(
                &mut stream,
                "411 Length Required",
                &[],
                &json_error(ErrorCode::InvalidRequest, "missing Content-Length header"),
            )
            .await;
            return;
        }
    };

    if content_length > MAX_HTTP_BODY_BYTES {
        let _ = write_json_http(
            &mut stream,
            "413 Payload Too Large",
            &[],
            &json_error(
                ErrorCode::InvalidRequest,
                "HTTP request body exceeds size limit",
            ),
        )
        .await;
        return;
    }

    let total_needed = header_end.saturating_add(content_length);
    while buf.len() < total_needed {
        let read_res = match timeout_at(read_deadline, stream.read(&mut tmp)).await {
            Ok(res) => res,
            Err(_) => {
                let _ = write_json_http(
                    &mut stream,
                    "408 Request Timeout",
                    &[],
                    &json_error(
                        ErrorCode::InvalidRequest,
                        "timed out reading HTTP request body",
                    ),
                )
                .await;
                return;
            }
        };
        match read_res {
            Ok(0) => {
                let _ = write_json_http(
                    &mut stream,
                    "400 Bad Request",
                    &[],
                    &json_error(ErrorCode::InvalidRequest, "truncated HTTP request body"),
                )
                .await;
                return;
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    }

    let body_bytes = &buf[header_end..total_needed];
    let body_str = match std::str::from_utf8(body_bytes) {
        Ok(s) => s,
        Err(_) => {
            let resp = WireResponse::err(
                None,
                &KeyringError::InvalidRequest("request body must be valid UTF-8".to_string()),
            );
            let serialized = serde_json::to_string(&resp).unwrap_or_default();
            let _ = write_json_http(&mut stream, "400 Bad Request", &[], &serialized).await;
            return;
        }
    };

    // Route strictly to the plane-bound gateway dispatcher (never `dispatch_wire_request`).
    let wire_resp = if is_control_route {
        gateway.dispatch_control_json(body_str).await
    } else {
        gateway.dispatch_data_json(body_str).await
    };

    let serialized = serde_json::to_string(&wire_resp).unwrap_or_else(|_| {
        json_error(
            ErrorCode::InvalidRequest,
            "failed to serialize wire response",
        )
    });
    let _ = write_json_http(&mut stream, "200 OK", &[], &serialized).await;
}

fn parse_bearer_token(header_value: &str) -> Option<&str> {
    let mut parts = header_value.splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let rest = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("Bearer") && !rest.is_empty() {
        Some(rest)
    } else {
        None
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}

fn json_error(code: ErrorCode, message: &str) -> String {
    json!({
        "version": keyring_core::KEYRING_PROTOCOL_VERSION,
        "ok": false,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

async fn write_json_http(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[&str],
    body: &str,
) -> std::io::Result<()> {
    let mut response = format!("HTTP/1.1 {status}\r\n");
    response.push_str("Content-Type: application/json\r\n");
    response.push_str("Cache-Control: no-store\r\n");
    for header in extra_headers {
        response.push_str(header);
        response.push_str("\r\n");
    }
    response.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}
