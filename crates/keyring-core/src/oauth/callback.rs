//! Ephemeral `127.0.0.1:0/callback` one-shot OAuth 2.1 loopback listener with explicit
//! manual callback completion support (for mobile Chrome Custom Tabs fallback).
//!
//! - **Upstream callers:** `crate::gateway` and `oauth` tests.
//! - **Downstream callees:** `tokio::net::TcpListener`, `tokio::sync`, `tokio::task::JoinSet`,
//!   `url`, `zeroize`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{KeyringError, KeyringResult};
use crate::oauth::{constant_time_eq, sanitize_oauth_error_code};

/// Maximum HTTP request header bytes accepted on the local loopback callback socket (16 KiB).
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;

/// Maximum concurrent local loopback TCP connections handled while waiting for the single
/// `/callback` GET (prevents browser speculative preconnects from head-of-line blocking
/// `/callback` while capping local socket fan-out).
const MAX_CONCURRENT_LOOPBACK_CONNECTIONS: usize = 8;

const HTML_SUCCESS: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Authorization Complete</title></head><body><h1>Authorization complete</h1><p>You may close this tab and return to the application.</p></body></html>";
const HTML_ERROR: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Authorization Failed</title></head><body><h1>Authorization failed</h1><p>The authorization flow did not complete. You may close this tab and return to the application.</p></body></html>";

/// Parsed authorization callback parameters delivered via loopback HTTP or manual submission.
///
/// Automatically zeroizes `code` on drop and redacts it in [`std::fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OAuthCallbackResult {
    /// Echoed CSRF `state` token (verified against expected state before delivery).
    #[zeroize(skip)]
    pub state: String,
    /// Single-use authorization `code`.
    pub code: String,
    /// Optional RFC 9207 `iss` issuer identifier returned by the authorization server.
    #[zeroize(skip)]
    pub iss: Option<String>,
}

impl std::fmt::Debug for OAuthCallbackResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCallbackResult")
            .field("state", &self.state)
            .field("code", &"[REDACTED]")
            .field("iss", &self.iss)
            .finish()
    }
}

struct SharedCallbackState {
    expected_state: String,
    result_tx: Mutex<Option<oneshot::Sender<KeyringResult<OAuthCallbackResult>>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl SharedCallbackState {
    /// Atomically delivers the first terminal callback result and signals listener shutdown.
    /// Returns `true` if this caller won the race, `false` if already completed.
    fn complete(&self, outcome: KeyringResult<OAuthCallbackResult>) -> bool {
        let sender = self
            .result_tx
            .lock()
            .expect("callback state mutex poisoned")
            .take();
        if let Some(tx) = sender {
            let _ = tx.send(outcome);
            let _ = self.shutdown_tx.send(true);
            true
        } else {
            false
        }
    }

    fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Cloneable handle allowing external Control Plane callers (e.g., mobile Chrome Custom Tabs
/// `connector.complete_oauth_callback`) to complete an in-flight OAuth transaction while
/// [`LoopbackCallbackHandle::wait`] is awaiting completion.
#[derive(Clone)]
pub struct ManualCallbackSubmitter {
    shared: Arc<SharedCallbackState>,
}

impl ManualCallbackSubmitter {
    /// Submits a manual callback `(state, code, iss)`.
    ///
    /// Whichever side completes first (local loopback HTTP or manual submission) wins atomically
    /// and immediately cancels/closes the loopback listener.
    pub fn submit(&self, state: &str, code: String, iss: Option<String>) -> KeyringResult<()> {
        if self.shared.expected_state.is_empty()
            || !constant_time_eq(self.shared.expected_state.as_bytes(), state.as_bytes())
        {
            return Err(KeyringError::OAuth(
                "OAuth callback state mismatch".to_string(),
            ));
        }
        if code.trim().is_empty() {
            return Err(KeyringError::OAuth(
                "OAuth callback missing authorization code".to_string(),
            ));
        }

        let won = self.shared.complete(Ok(OAuthCallbackResult {
            state: state.to_string(),
            code,
            iss: iss.filter(|v| !v.trim().is_empty()),
        }));
        if won {
            Ok(())
        } else {
            Err(KeyringError::OAuth(
                "OAuth callback transaction already completed".to_string(),
            ))
        }
    }
}

/// Ephemeral one-shot `127.0.0.1:0/callback` listener handle.
///
/// The underlying TCP socket and any open local connections are closed immediately upon:
/// 1. Receiving a single `/callback` GET request,
/// 2. Receiving a manual completion via [`Self::submit_manual_callback`] or [`ManualCallbackSubmitter`],
/// 3. Elapsing the configured `timeout`, or
/// 4. Dropping this handle.
pub struct LoopbackCallbackHandle {
    redirect_uri: String,
    port: u16,
    shared: Arc<SharedCallbackState>,
    result_rx: Option<oneshot::Receiver<KeyringResult<OAuthCallbackResult>>>,
    task: Option<JoinHandle<()>>,
}

impl LoopbackCallbackHandle {
    /// Binds an ephemeral `127.0.0.1:0` listener and begins accepting a single `/callback` GET.
    pub async fn bind(expected_state: String, timeout: Duration) -> KeyringResult<Self> {
        if expected_state.trim().is_empty() {
            return Err(KeyringError::InvalidRequest(
                "expected OAuth state must not be empty".to_string(),
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            KeyringError::OAuth(format!(
                "failed to bind local OAuth callback listener: {err}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|err| {
                KeyringError::OAuth(format!("failed to read local OAuth callback port: {err}"))
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let (tx, rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(SharedCallbackState {
            expected_state,
            result_tx: Mutex::new(Some(tx)),
            shutdown_tx,
        });

        let task_shared = Arc::clone(&shared);
        let task = tokio::spawn(async move {
            run_loopback_listener(listener, task_shared, shutdown_rx, timeout).await;
        });

        Ok(Self {
            redirect_uri,
            port,
            shared,
            result_rx: Some(rx),
            task: Some(task),
        })
    }

    /// Returns the ephemeral loopback redirect URI (`http://127.0.0.1:<port>/callback`).
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Returns the bound ephemeral TCP port on `127.0.0.1`.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns a cloneable [`ManualCallbackSubmitter`] for out-of-band / mobile completion.
    pub fn submitter(&self) -> ManualCallbackSubmitter {
        ManualCallbackSubmitter {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Directly submits a manual callback `(state, code, iss)` and immediately shuts down
    /// the local loopback listener.
    pub fn submit_manual_callback(
        &self,
        state: &str,
        code: String,
        iss: Option<String>,
    ) -> KeyringResult<()> {
        self.submitter().submit(state, code, iss)
    }

    /// Awaits the callback outcome and joins the listener task so the TCP port and all accepted
    /// connections are guaranteed closed before this method returns.
    pub async fn wait(mut self) -> KeyringResult<OAuthCallbackResult> {
        let rx = self.result_rx.take().ok_or_else(|| {
            KeyringError::OAuth("OAuth callback handle already consumed".to_string())
        })?;

        let outcome = match rx.await {
            Ok(res) => res,
            Err(_) => Err(KeyringError::OAuth(
                "OAuth callback listener closed before delivering a response".to_string(),
            )),
        };

        self.shared.signal_shutdown();
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
        outcome
    }
}

impl Drop for LoopbackCallbackHandle {
    fn drop(&mut self) {
        self.shared.signal_shutdown();
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_loopback_listener(
    listener: TcpListener,
    shared: Arc<SharedCallbackState>,
    mut shutdown_rx: watch::Receiver<bool>,
    timeout: Duration,
) {
    if *shutdown_rx.borrow() {
        return;
    }

    let deadline_at = Instant::now() + timeout;
    let deadline = tokio::time::sleep_until(deadline_at);
    tokio::pin!(deadline);

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_LOOPBACK_CONNECTIONS));
    let mut active_conns: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut deadline => {
                shared.complete(Err(KeyringError::OAuth(
                    "OAuth callback listener timed out waiting for browser redirect".to_string(),
                )));
                break;
            }
            Some(_) = active_conns.join_next(), if !active_conns.is_empty() => {}
            accept_res = listener.accept() => {
                let (mut stream, _) = match accept_res {
                    Ok(pair) => pair,
                    Err(_) => break,
                };

                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    let _ = write_http_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        "Too Many Concurrent Connections",
                    )
                    .await;
                    continue;
                };

                let conn_shared = Arc::clone(&shared);
                let conn_shutdown = shutdown_rx.clone();
                active_conns.spawn(async move {
                    let _permit = permit;
                    if let Some(outcome) = handle_connection(
                        &mut stream,
                        &conn_shared.expected_state,
                        conn_shutdown,
                        deadline_at,
                    )
                    .await
                    {
                        conn_shared.complete(outcome);
                    }
                });
            }
        }
    }

    // Abort and drain all in-flight connection tasks and drop `listener` before returning.
    active_conns.abort_all();
    while active_conns.join_next().await.is_some() {}
}

/// Processes a single incoming TCP connection, racing reads against `shutdown_rx` and `deadline_at`.
///
/// Returns `Some(outcome)` if the connection hit `GET /callback` (closing the listener afterward),
/// or `None` for ancillary browser requests (e.g. `GET /favicon.ico`) or cancelled idle sockets.
async fn handle_connection(
    stream: &mut TcpStream,
    expected_state: &str,
    shutdown_rx: watch::Receiver<bool>,
    deadline_at: Instant,
) -> Option<KeyringResult<OAuthCallbackResult>> {
    let raw_request = match read_http_request_head(stream, shutdown_rx, deadline_at).await {
        Some(Ok(req)) => req,
        Some(Err(_)) => {
            let _ = write_http_response(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "Bad Request",
            )
            .await;
            return None;
        }
        None => return None,
    };

    let request_line = raw_request.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();

    if !method.eq_ignore_ascii_case("GET") {
        let _ = write_http_response(
            stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "Method Not Allowed",
        )
        .await;
        return None;
    }

    let parsed = match Url::parse(&format!("http://127.0.0.1{target}")) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_http_response(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "Invalid Request Target",
            )
            .await;
            return None;
        }
    };

    if parsed.path() != "/callback" {
        let _ = write_http_response(
            stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            "Not Found",
        )
        .await;
        return None;
    }

    let mut state: Option<String> = None;
    let mut code: Option<String> = None;
    let mut iss: Option<String> = None;
    let mut error_param: Option<String> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "state" => state = Some(v.into_owned()),
            "code" => code = Some(v.into_owned()),
            "iss" => iss = Some(v.into_owned()),
            "error" => error_param = Some(v.into_owned()),
            _ => {}
        }
    }

    // Require matching CSRF `state` BEFORE treating any `/callback` hit as terminal.
    // Local noise or stray probes with missing/wrong `state` receive 400 Bad Request while
    // keeping the listener alive for the legitimate browser redirect (or timeout).
    let received_state = match state {
        Some(s) if constant_time_eq(expected_state.as_bytes(), s.as_bytes()) => s,
        _ => {
            let _ = write_http_response(
                stream,
                "400 Bad Request",
                "text/html; charset=utf-8",
                HTML_ERROR,
            )
            .await;
            return None;
        }
    };

    if let Some(err_code) = error_param {
        let _ = write_http_response(
            stream,
            "400 Bad Request",
            "text/html; charset=utf-8",
            HTML_ERROR,
        )
        .await;
        let detail =
            sanitize_oauth_error_code(&err_code).unwrap_or_else(|| "unknown_error".to_string());
        return Some(Err(KeyringError::OAuth(format!(
            "authorization server returned callback error ({detail})"
        ))));
    }

    let received_code = match code.filter(|c| !c.trim().is_empty()) {
        Some(c) => c,
        None => {
            let _ = write_http_response(
                stream,
                "400 Bad Request",
                "text/html; charset=utf-8",
                HTML_ERROR,
            )
            .await;
            return Some(Err(KeyringError::OAuth(
                "OAuth callback missing authorization code".to_string(),
            )));
        }
    };

    let _ = write_http_response(stream, "200 OK", "text/html; charset=utf-8", HTML_SUCCESS).await;

    Some(Ok(OAuthCallbackResult {
        state: received_state,
        code: received_code,
        iss: iss.filter(|v| !v.trim().is_empty()),
    }))
}

/// Reads an HTTP request head up to `\r\n\r\n`, capped by `MAX_CALLBACK_REQUEST_BYTES` and
/// cancelled immediately on `shutdown_rx` or `deadline_at`. Returns `None` on cancellation/EOF.
async fn read_http_request_head(
    stream: &mut TcpStream,
    mut shutdown_rx: watch::Receiver<bool>,
    deadline_at: Instant,
) -> Option<std::io::Result<String>> {
    if *shutdown_rx.borrow() {
        return None;
    }

    let mut buf = Vec::with_capacity(1024);
    let mut temp = [0u8; 1024];
    let deadline = tokio::time::sleep_until(deadline_at);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return None;
                }
            }
            _ = &mut deadline => {
                return None;
            }
            read_res = stream.read(&mut temp) => {
                match read_res {
                    Ok(0) => {
                        if buf.is_empty() {
                            return None;
                        }
                        break;
                    }
                    Ok(n) => {
                        if buf.len() + n > MAX_CALLBACK_REQUEST_BYTES {
                            return Some(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "callback HTTP request exceeds size limit",
                            )));
                        }
                        buf.extend_from_slice(&temp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(err) => return Some(Err(err)),
                }
            }
        }
    }

    Some(Ok(String::from_utf8_lossy(&buf).into_owned()))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}
