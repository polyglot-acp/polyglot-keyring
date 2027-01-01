//! Plane-isolated `AF_UNIX` UDS NDJSON RPC server for `polyglot-keyring`.
//!
//! Security invariants:
//! - **Strict transport-to-plane binding:** The Control socket invokes ONLY
//!   [`KeyringGateway::dispatch_control_json`]; the Data socket invokes ONLY
//!   [`KeyringGateway::dispatch_data_json`] and NEVER calls `dispatch_wire_request`.
//! - **Host-only caller fields:** On the Data Plane (`external_mcp.call` / `external_mcp.search`),
//!   `CallerContext::bypass_permissions` and `CallerContext::approval_token` MUST be populated
//!   exclusively by the trusted host runtime (`polyglot-acpd`), NEVER forwarded from raw agent
//!   tool inputs.
//! - **Bounded NDJSON frames:** Every incoming line is strictly capped at
//!   [`MAX_NDJSON_FRAME_BYTES`] (1 MiB) before deserialization to prevent local OOM DoS.
//! - **Owner-only socket permissions:** Unix domain sockets are `chmod 0o600` immediately after
//!   bind; stale socket files are removed ONLY by the caller after acquiring `.daemon.lock`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use keyring_core::error::KeyringError;
use keyring_core::gateway::KeyringGateway;
use keyring_core::protocol::WireResponse;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

/// Maximum UTF-8 byte length of a single newline-delimited JSON request frame (1 MiB).
///
/// Rationale: Protects the local daemon against unbounded line buffering / OOM from malformed or
/// hostile local peers while comfortably accommodating MCP tool call JSON arguments.
pub const MAX_NDJSON_FRAME_BYTES: usize = 1024 * 1024;

/// Authoritative RPC plane permanently bound to a UDS listener endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneBinding {
    /// Host Control Plane endpoint (`KeyringGateway::dispatch_control_json` only).
    Control,
    /// Agent Data Plane endpoint (`KeyringGateway::dispatch_data_json` only).
    ///
    /// Security contract: `bypassPermissions` and `approvalToken` in `CallerContext` MUST be
    /// filled solely by the host `polyglot-acpd` runtime, never passed through from untrusted
    /// agent input.
    Data,
}

impl PlaneBinding {
    /// Human-readable plane label for diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

/// Dispatches a single NDJSON request line strictly through the plane-bound gateway entrypoint.
async fn dispatch_bound_line(
    gateway: &KeyringGateway,
    plane: PlaneBinding,
    raw_line: &str,
) -> WireResponse {
    match plane {
        PlaneBinding::Control => gateway.dispatch_control_json(raw_line).await,
        PlaneBinding::Data => gateway.dispatch_data_json(raw_line).await,
    }
}

/// Running `AF_UNIX` UDS listener handle that cleans up its socket file on shutdown or drop.
pub struct UdsServerHandle {
    socket_path: PathBuf,
    plane: PlaneBinding,
    task: Option<JoinHandle<()>>,
    #[cfg(windows)]
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
}

impl UdsServerHandle {
    /// Binds a new `AF_UNIX` listener at `socket_path` permanently bound to `plane`.
    ///
    /// Precondition: The caller MUST already hold `.daemon.lock` and have cleaned any stale socket
    /// file at `socket_path`.
    pub async fn bind(
        socket_path: PathBuf,
        plane: PlaneBinding,
        gateway: Arc<KeyringGateway>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    format!(
                        "failed to create parent directory for {} socket: {err}",
                        plane.label()
                    )
                })?;
            }
        }

        #[cfg(unix)]
        {
            Self::bind_unix(socket_path, plane, gateway, shutdown_rx)
        }
        #[cfg(windows)]
        {
            Self::bind_windows(socket_path, plane, gateway, shutdown_rx)
        }
    }

    /// Returns the filesystem path of the bound UDS endpoint.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the immutable RPC plane bound to this UDS endpoint.
    pub fn plane(&self) -> PlaneBinding {
        self.plane
    }

    /// Waits for the accept loop and active connection handlers to terminate and removes the
    /// socket file from disk.
    pub async fn shutdown(mut self) {
        #[cfg(windows)]
        {
            self.stop_flag
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let wake_path = self.socket_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = uds_windows::UnixStream::connect(&wake_path);
            })
            .await;
        }

        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = fs::remove_file(&self.socket_path);
    }

    #[cfg(unix)]
    fn bind_unix(
        socket_path: PathBuf,
        plane: PlaneBinding,
        gateway: Arc<KeyringGateway>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixListener;
        use tokio::task::JoinSet;

        let listener = UnixListener::bind(&socket_path).map_err(|err| {
            format!(
                "failed to bind {} UDS socket '{}': {err}",
                plane.label(),
                socket_path.display()
            )
        })?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(|err| {
            let _ = fs::remove_file(&socket_path);
            format!(
                "failed to set 0o600 permissions on {} UDS socket '{}': {err}",
                plane.label(),
                socket_path.display()
            )
        })?;

        let task = tokio::spawn(async move {
            let mut connections: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let gw = Arc::clone(&gateway);
                                let conn_shutdown = shutdown_rx.clone();
                                connections.spawn(async move {
                                    handle_unix_stream(stream, gw, plane, conn_shutdown).await;
                                });
                            }
                            Err(err) => {
                                warn!(plane = plane.label(), error = %err, "UDS accept failed");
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
            socket_path,
            plane,
            task: Some(task),
        })
    }

    #[cfg(windows)]
    fn bind_windows(
        socket_path: PathBuf,
        plane: PlaneBinding,
        gateway: Arc<KeyringGateway>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<Self, String> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = uds_windows::UnixListener::bind(&socket_path).map_err(|err| {
            format!(
                "failed to bind {} Windows AF_UNIX socket '{}': {err}",
                plane.label(),
                socket_path.display()
            )
        })?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_accept = Arc::clone(&stop_flag);
        let stop_for_wake = Arc::clone(&stop_flag);
        let wake_path = socket_path.clone();
        let rt_handle = tokio::runtime::Handle::current();

        // Spawn a zero-polling shutdown waker that connects once to unblock `listener.accept()`.
        tokio::spawn(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            stop_for_wake.store(true, Ordering::SeqCst);
            let _ = tokio::task::spawn_blocking(move || {
                let _ = uds_windows::UnixStream::connect(&wake_path);
            })
            .await;
        });

        let task = tokio::task::spawn_blocking(move || {
            for incoming in listener.incoming() {
                if stop_for_accept.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        let gw = Arc::clone(&gateway);
                        let handle = rt_handle.clone();
                        let stop_conn = Arc::clone(&stop_for_accept);
                        rt_handle.spawn_blocking(move || {
                            handle_windows_stream(stream, gw, plane, handle, stop_conn);
                        });
                    }
                    Err(err) => {
                        if !stop_for_accept.load(Ordering::SeqCst) {
                            warn!(plane = plane.label(), error = %err, "Windows UDS accept failed");
                        }
                        break;
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            plane,
            task: Some(task),
            stop_flag,
        })
    }
}

impl Drop for UdsServerHandle {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            self.stop_flag
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
async fn handle_unix_stream(
    stream: tokio::net::UnixStream,
    gateway: Arc<KeyringGateway>,
    plane: PlaneBinding,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use tokio::io::{AsyncWriteExt, BufReader};

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let read_outcome = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_bounded_line_async(&mut reader, &mut line_buf, MAX_NDJSON_FRAME_BYTES) => res,
        };

        match read_outcome {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let err_resp = WireResponse::err(
                    None,
                    &KeyringError::InvalidRequest(format!(
                        "NDJSON request frame exceeds maximum size of {MAX_NDJSON_FRAME_BYTES} bytes"
                    )),
                );
                if let Ok(mut encoded) = serde_json::to_vec(&err_resp) {
                    encoded.push(b'\n');
                    let _ = write_half.write_all(&encoded).await;
                    let _ = write_half.flush().await;
                }
                break;
            }
            Ok(BoundedLine::Line) => {
                let raw = match std::str::from_utf8(&line_buf) {
                    Ok(s) => s.trim(),
                    Err(_) => {
                        let err_resp = WireResponse::err(
                            None,
                            &KeyringError::InvalidRequest(
                                "NDJSON request frame must be valid UTF-8".to_string(),
                            ),
                        );
                        if write_wire_response_async(&mut write_half, &err_resp)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                if raw.is_empty() {
                    continue;
                }

                let response = dispatch_bound_line(&gateway, plane, raw).await;
                if write_wire_response_async(&mut write_half, &response)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let _ = write_half.shutdown().await;
}

#[cfg(unix)]
enum BoundedLine {
    Eof,
    Line,
    TooLong,
}

#[cfg(unix)]
async fn read_bounded_line_async<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    use tokio::io::AsyncBufReadExt;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line)
            };
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(newline_pos) > max_bytes {
                reader.consume(newline_pos + 1);
                return Ok(BoundedLine::TooLong);
            }
            out.extend_from_slice(&available[..newline_pos]);
            reader.consume(newline_pos + 1);
            return Ok(BoundedLine::Line);
        }

        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            reader.consume(len);
            return Ok(BoundedLine::TooLong);
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

#[cfg(unix)]
async fn write_wire_response_async<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &WireResponse,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut encoded = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

#[cfg(windows)]
fn handle_windows_stream(
    stream: uds_windows::UnixStream,
    gateway: Arc<KeyringGateway>,
    plane: PlaneBinding,
    rt_handle: tokio::runtime::Handle,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
) {
    use std::io::{BufReader, Write};
    use std::sync::atomic::Ordering;

    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut line_buf = Vec::new();

    loop {
        if stop_flag.load(Ordering::SeqCst) {
            break;
        }
        line_buf.clear();
        match read_bounded_line_sync(&mut reader, &mut line_buf, MAX_NDJSON_FRAME_BYTES) {
            Ok(SyncBoundedLine::Eof) => break,
            Ok(SyncBoundedLine::TooLong) => {
                let err_resp = WireResponse::err(
                    None,
                    &KeyringError::InvalidRequest(format!(
                        "NDJSON request frame exceeds maximum size of {MAX_NDJSON_FRAME_BYTES} bytes"
                    )),
                );
                if let Ok(mut encoded) = serde_json::to_vec(&err_resp) {
                    encoded.push(b'\n');
                    let _ = writer.write_all(&encoded);
                    let _ = writer.flush();
                }
                break;
            }
            Ok(SyncBoundedLine::Line) => {
                let raw = match std::str::from_utf8(&line_buf) {
                    Ok(s) => s.trim(),
                    Err(_) => {
                        let err_resp = WireResponse::err(
                            None,
                            &KeyringError::InvalidRequest(
                                "NDJSON request frame must be valid UTF-8".to_string(),
                            ),
                        );
                        if write_wire_response_sync(&mut writer, &err_resp).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if raw.is_empty() {
                    continue;
                }

                let response = rt_handle.block_on(dispatch_bound_line(&gateway, plane, raw));
                if write_wire_response_sync(&mut writer, &response).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = reader.into_inner().shutdown(std::net::Shutdown::Both);
}

#[cfg(windows)]
enum SyncBoundedLine {
    Eof,
    Line,
    TooLong,
}

#[cfg(windows)]
fn read_bounded_line_sync<R: std::io::BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<SyncBoundedLine> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(SyncBoundedLine::Eof)
            } else {
                Ok(SyncBoundedLine::Line)
            };
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(newline_pos) > max_bytes {
                reader.consume(newline_pos + 1);
                return Ok(SyncBoundedLine::TooLong);
            }
            out.extend_from_slice(&available[..newline_pos]);
            reader.consume(newline_pos + 1);
            return Ok(SyncBoundedLine::Line);
        }

        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            reader.consume(len);
            return Ok(SyncBoundedLine::TooLong);
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

#[cfg(windows)]
fn write_wire_response_sync<W: std::io::Write>(
    writer: &mut W,
    resp: &WireResponse,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    encoded.push(b'\n');
    writer.write_all(&encoded)?;
    writer.flush()
}
