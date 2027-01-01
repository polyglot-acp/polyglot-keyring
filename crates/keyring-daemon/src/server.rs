//! Single-instance daemon lifecycle coordinator assembling `.daemon.lock`, dual-plane UDS
//! listeners, optional loopback HTTP debug listener, and `--exit-on-stdin-eof` watchdog.

use std::fs;
use std::io::{ErrorKind, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use keyring_core::gateway::KeyringGateway;
use keyring_core::vault::manager::ExclusiveFileLock;
use tokio::sync::{oneshot, watch};

use crate::http::LoopbackHttpHandle;
use crate::uds::{PlaneBinding, UdsServerHandle};

/// Exclusive single-instance daemon lockfile inside the vault/data directory.
pub const DAEMON_LOCK_FILE_NAME: &str = ".daemon.lock";

/// Default Control Plane UDS socket filename inside `<data-dir>`.
pub const DEFAULT_CONTROL_SOCKET_NAME: &str = "keyring-control.sock";

/// Default Data Plane UDS socket filename inside `<data-dir>`.
pub const DEFAULT_DATA_SOCKET_NAME: &str = "keyring-data.sock";

/// Runtime options for [`start_daemon`].
#[derive(Debug, Clone)]
pub struct DaemonServeOptions {
    /// Vault & runtime data directory holding `.daemon.lock`, `vault.json`, and optional `loopback.token`.
    pub data_dir: PathBuf,
    /// `AF_UNIX` socket path bound strictly to Host Control Plane RPCs.
    pub control_socket: PathBuf,
    /// `AF_UNIX` socket path bound strictly to Agent Data Plane RPCs.
    pub data_socket: PathBuf,
    /// Optional loopback-only HTTP debug listener address (e.g. `127.0.0.1:0`).
    pub listen_loopback: Option<SocketAddr>,
    /// When `true`, cleanly shuts down the daemon when `stdin` reaches EOF.
    pub exit_on_stdin_eof: bool,
}

impl DaemonServeOptions {
    /// Builds default options rooted at `data_dir`.
    pub fn for_data_dir(data_dir: PathBuf) -> Self {
        let control_socket = data_dir.join(DEFAULT_CONTROL_SOCKET_NAME);
        let data_socket = data_dir.join(DEFAULT_DATA_SOCKET_NAME);
        Self {
            data_dir,
            control_socket,
            data_socket,
            listen_loopback: None,
            exit_on_stdin_eof: false,
        }
    }
}

/// Active daemon server holding the exclusive `.daemon.lock`, UDS listeners, and optional HTTP
/// loopback listener until [`Self::shutdown`] or drop.
pub struct RunningDaemon {
    _daemon_lock: ExclusiveFileLock,
    control_uds: Option<UdsServerHandle>,
    data_uds: Option<UdsServerHandle>,
    http: Option<LoopbackHttpHandle>,
    shutdown_tx: watch::Sender<bool>,
}

impl RunningDaemon {
    /// Returns the bound Control Plane UDS socket path.
    pub fn control_socket_path(&self) -> Option<&Path> {
        self.control_uds.as_ref().map(UdsServerHandle::socket_path)
    }

    /// Returns the bound Data Plane UDS socket path.
    pub fn data_socket_path(&self) -> Option<&Path> {
        self.data_uds.as_ref().map(UdsServerHandle::socket_path)
    }

    /// Returns the bound loopback HTTP socket address if `--listen-loopback` was enabled.
    pub fn loopback_addr(&self) -> Option<SocketAddr> {
        self.http.as_ref().map(LoopbackHttpHandle::local_addr)
    }

    /// Returns the path to `<data-dir>/loopback.token` if `--listen-loopback` was enabled.
    pub fn loopback_token_path(&self) -> Option<&Path> {
        self.http.as_ref().map(LoopbackHttpHandle::token_path)
    }

    /// Signals all daemon listeners to begin graceful shutdown.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Gracefully shuts down HTTP and UDS listeners, removes socket/token files, and releases
    /// `.daemon.lock`.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(http) = self.http.take() {
            http.shutdown().await;
        }
        if let Some(control) = self.control_uds.take() {
            control.shutdown().await;
        }
        if let Some(data) = self.data_uds.take() {
            data.shutdown().await;
        }
    }
}

/// Starts a single-instance `polyglot-keyring` daemon over `gateway`.
///
/// Enforces fail-closed single-instance exclusivity by acquiring `.daemon.lock` via
/// `fs2::FileExt::try_lock_exclusive` BEFORE removing any stale socket files or binding listeners.
pub async fn start_daemon(
    gateway: Arc<KeyringGateway>,
    opts: DaemonServeOptions,
) -> Result<RunningDaemon, String> {
    if opts.control_socket == opts.data_socket {
        return Err(
            "control-socket and data-socket MUST be distinct paths to enforce plane isolation"
                .to_string(),
        );
    }
    if let Some(addr) = opts.listen_loopback {
        if !addr.ip().is_loopback() {
            return Err(format!(
                "refusing to bind loopback HTTP listener to non-loopback address '{addr}'"
            ));
        }
    }

    fs::create_dir_all(&opts.data_dir).map_err(|err| {
        format!(
            "failed to create daemon data directory '{}': {err}",
            opts.data_dir.display()
        )
    })?;

    // 1. Acquire exclusive single-instance `.daemon.lock` FIRST (fail-closed if contended).
    let lock_path = opts.data_dir.join(DAEMON_LOCK_FILE_NAME);
    let daemon_lock = ExclusiveFileLock::try_acquire(&lock_path)
        .map_err(|err| format!("failed to acquire daemon lock '{}': {err}", lock_path.display()))?
        .ok_or_else(|| {
            format!(
                "another polyglot-keyring daemon instance already holds '{}'; refusing to start duplicate instance",
                lock_path.display()
            )
        })?;

    // 2. Only AFTER holding `.daemon.lock` may we remove stale socket files left by a prior crash.
    remove_stale_socket(&opts.control_socket)?;
    remove_stale_socket(&opts.data_socket)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 3. Bind strictly separated Control and Data UDS listeners.
    let control_uds = UdsServerHandle::bind(
        opts.control_socket.clone(),
        PlaneBinding::Control,
        Arc::clone(&gateway),
        shutdown_rx.clone(),
    )
    .await?;

    let data_uds = UdsServerHandle::bind(
        opts.data_socket.clone(),
        PlaneBinding::Data,
        Arc::clone(&gateway),
        shutdown_rx.clone(),
    )
    .await?;

    // 4. Bind optional high-entropy bearer-token loopback HTTP listener.
    let http = match opts.listen_loopback {
        Some(addr) => Some(
            LoopbackHttpHandle::start(
                addr,
                &opts.data_dir,
                Arc::clone(&gateway),
                shutdown_rx.clone(),
            )
            .await?,
        ),
        None => None,
    };

    Ok(RunningDaemon {
        _daemon_lock: daemon_lock,
        control_uds: Some(control_uds),
        data_uds: Some(data_uds),
        http,
        shutdown_tx,
    })
}

/// Runs `daemon` until an OS termination signal arrives or (if `exit_on_stdin_eof` is set) `stdin`
/// closes, then shuts down cleanly.
pub async fn run_daemon_until_shutdown(
    daemon: RunningDaemon,
    exit_on_stdin_eof: bool,
) -> Result<(), String> {
    let stdin_eof_rx = if exit_on_stdin_eof {
        Some(spawn_stdin_eof_watcher())
    } else {
        None
    };

    wait_for_shutdown_trigger(stdin_eof_rx).await;
    daemon.shutdown().await;
    Ok(())
}

fn spawn_stdin_eof_watcher() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("keyring-stdin-eof-watchdog".to_string())
        .spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 256];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            let _ = tx.send(());
        })
        .ok();
    rx
}

async fn wait_for_shutdown_trigger(stdin_eof_rx: Option<oneshot::Receiver<()>>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    match stdin_eof_rx {
        Some(rx) => {
            tokio::select! {
                _ = ctrl_c => {}
                _ = terminate => {}
                _ = rx => {}
            }
        }
        None => {
            tokio::select! {
                _ = ctrl_c => {}
                _ = terminate => {}
            }
        }
    }
}

fn remove_stale_socket(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to remove stale socket '{}': {err}",
            path.display()
        )),
    }
}
