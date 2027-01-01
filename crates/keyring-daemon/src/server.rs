//! Single-instance daemon lifecycle coordinator assembling `.daemon.lock`, dual-plane UDS
//! listeners, optional loopback HTTP debug listener, and `--exit-on-stdin-eof` watchdog.

use std::fs;
use std::io::{ErrorKind, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use keyring_core::gateway::KeyringGateway;
use keyring_core::vault::{
    enforce_owner_only_dir_permissions, ExclusiveFileLock, VAULT_OWNER_LOCK_FILE_NAME,
};
use tokio::sync::{oneshot, watch};

use crate::http::LoopbackHttpHandle;
use crate::uds::{PlaneBinding, UdsServerHandle};

/// Exclusive single-owner vault lockfile inside the vault/data directory (defined in `keyring-core`).
pub const DAEMON_LOCK_FILE_NAME: &str = VAULT_OWNER_LOCK_FILE_NAME;

/// Fixed Control Plane UDS socket filename inside `<data-dir>`.
pub const DEFAULT_CONTROL_SOCKET_NAME: &str = "keyring-control.sock";

/// Fixed Data Plane UDS socket filename inside `<data-dir>`.
pub const DEFAULT_DATA_SOCKET_NAME: &str = "keyring-data.sock";

/// Runtime options for [`start_daemon`].
///
/// Control and Data `AF_UNIX` sockets are permanently pinned inside `data_dir` (protected by
/// `<data-dir>/.daemon.lock`) so another daemon instance with a different `data_dir` can never
/// hijack or unlink sockets belonging to an active daemon.
#[derive(Debug, Clone)]
pub struct DaemonServeOptions {
    /// Vault & runtime data directory holding `.daemon.lock`, `vault.json`, UDS sockets, and
    /// optional `loopback.token`.
    pub data_dir: PathBuf,
    /// Optional loopback-only HTTP debug listener address (e.g. `127.0.0.1:0`).
    pub listen_loopback: Option<SocketAddr>,
    /// When `true`, cleanly shuts down the daemon when `stdin` reaches EOF.
    pub exit_on_stdin_eof: bool,
}

impl DaemonServeOptions {
    /// Builds default options rooted at `data_dir`.
    pub fn for_data_dir(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            listen_loopback: None,
            exit_on_stdin_eof: false,
        }
    }

    /// Returns the fixed Control Plane UDS socket path inside `data_dir`.
    pub fn control_socket_path(&self) -> PathBuf {
        self.data_dir.join(DEFAULT_CONTROL_SOCKET_NAME)
    }

    /// Returns the fixed Data Plane UDS socket path inside `data_dir`.
    pub fn data_socket_path(&self) -> PathBuf {
        self.data_dir.join(DEFAULT_DATA_SOCKET_NAME)
    }
}

/// Active daemon server holding UDS listeners, optional HTTP loopback listener, and the exclusive
/// `.daemon.lock` until [`Self::shutdown`] or drop.
///
/// Field declaration order is load-bearing: Rust drops fields in declaration order, so declaring
/// `_daemon_lock` **last** guarantees that even on abnormal Drop/unwind, HTTP and UDS listeners
/// are torn down and their socket/token files removed BEFORE `.daemon.lock` is released.
pub struct RunningDaemon {
    control_uds: Option<UdsServerHandle>,
    data_uds: Option<UdsServerHandle>,
    http: Option<LoopbackHttpHandle>,
    shutdown_tx: watch::Sender<bool>,
    _daemon_lock: ExclusiveFileLock,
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
/// `fs2::FileExt::try_lock_exclusive` BEFORE validating and cleaning stale socket files inside
/// `opts.data_dir`. Any partial startup failure explicitly shuts down already-bound listeners
/// before returning an error so no accept thread or socket file is leaked.
pub async fn start_daemon(
    gateway: Arc<KeyringGateway>,
    opts: DaemonServeOptions,
) -> Result<RunningDaemon, String> {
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
    enforce_owner_only_dir_permissions(&opts.data_dir).map_err(|err| {
        format!(
            "failed to enforce owner-only permissions on daemon data directory '{}': {err}",
            opts.data_dir.display()
        )
    })?;

    // 1. Acquire exclusive single-owner vault lock FIRST (fail-closed if contended).
    let lock_path = opts.data_dir.join(VAULT_OWNER_LOCK_FILE_NAME);
    let daemon_lock = ExclusiveFileLock::try_acquire_vault_owner(&opts.data_dir)
        .map_err(|err| format!("failed to acquire daemon lock '{}': {err}", lock_path.display()))?
        .ok_or_else(|| {
            format!(
                "another polyglot-keyring owner already holds '{}'; refusing to start duplicate instance",
                lock_path.display()
            )
        })?;

    // 2. Only AFTER holding `.daemon.lock` may we remove verified stale socket files inside
    //    `data_dir` (refusing to delete any regular file, directory, or symlink; on Unix, holding
    //    `.daemon.lock` excludes live daemon listeners without an extra connect probe, while
    //    Windows additionally probes `AF_UNIX` connect).
    let control_socket = opts.control_socket_path();
    let data_socket = opts.data_socket_path();
    remove_stale_socket(&control_socket)?;
    remove_stale_socket(&data_socket)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 3. Bind strictly separated Control and Data UDS listeners, tearing down cleanly on partial error.
    let control_uds = UdsServerHandle::bind(
        control_socket,
        PlaneBinding::Control,
        Arc::clone(&gateway),
        shutdown_rx.clone(),
    )
    .await?;

    let data_uds = match UdsServerHandle::bind(
        data_socket,
        PlaneBinding::Data,
        Arc::clone(&gateway),
        shutdown_rx.clone(),
    )
    .await
    {
        Ok(handle) => handle,
        Err(err) => {
            let _ = shutdown_tx.send(true);
            control_uds.shutdown().await;
            return Err(err);
        }
    };

    // 4. Bind optional high-entropy bearer-token loopback HTTP listener.
    let http = match opts.listen_loopback {
        Some(addr) => match LoopbackHttpHandle::start(
            addr,
            &opts.data_dir,
            Arc::clone(&gateway),
            shutdown_rx.clone(),
        )
        .await
        {
            Ok(handle) => Some(handle),
            Err(err) => {
                let _ = shutdown_tx.send(true);
                data_uds.shutdown().await;
                control_uds.shutdown().await;
                return Err(err);
            }
        },
        None => None,
    };

    Ok(RunningDaemon {
        control_uds: Some(control_uds),
        data_uds: Some(data_uds),
        http,
        shutdown_tx,
        _daemon_lock: daemon_lock,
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

/// Safely removes a stale `AF_UNIX` socket file ONLY after verifying the existing entry is a
/// socket (never a regular file, directory, or symlink).
///
/// On Unix, the caller already holds `<data-dir>/.daemon.lock`, which excludes any active daemon
/// listener on these pinned socket paths without an additional connect probe. On Windows, this
/// verifies the entry is an `AF_UNIX` reparse point (not a symlink) and also refuses removal if a
/// live listener answers a connect probe.
fn remove_stale_socket(path: &Path) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "failed to inspect existing socket path '{}': {err}",
                path.display()
            ));
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to remove non-socket path '{}' (expected stale AF_UNIX socket)",
                path.display()
            ));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

        let attrs = meta.file_attributes();
        let is_af_unix_reparse = (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            && !meta.file_type().is_symlink();
        if !is_af_unix_reparse {
            return Err(format!(
                "refusing to remove non-socket path '{}' (expected stale Windows AF_UNIX socket)",
                path.display()
            ));
        }

        // Refuse to unlink if an active listener responds on this socket path.
        if uds_windows::UnixStream::connect(path).is_ok() {
            return Err(format!(
                "refusing to remove active AF_UNIX socket '{}' (listener still accepting connections)",
                path.display()
            ));
        }
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to remove stale socket '{}': {err}",
            path.display()
        )),
    }
}
