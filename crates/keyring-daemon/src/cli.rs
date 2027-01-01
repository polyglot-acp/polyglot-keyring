//! Full `polyglot-keyring` daemon and operator verification CLI (`clap`).
//!
//! All CLI subcommands reuse [`KeyringGateway`] + [`default_platform_provider`] +
//! [`AtomicFileVaultStore`] (serialized under `.vault.lock`) and NEVER print plaintext API keys,
//! access tokens, refresh tokens, or client secrets.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use keyring_core::config::KeyringConfig;
use keyring_core::gateway::{validate_config, KeyringGateway};
use keyring_core::protocol::{
    AuthMode, CallToolRequest, CallerContext, PermissionPolicy, SearchToolsRequest,
    SetApiKeyRequest, UpsertConnectorRequest,
};
use keyring_core::vault::{
    AtomicFileVaultStore, ExclusiveFileLock, VaultStore, VAULT_OWNER_LOCK_FILE_NAME,
};
use keyring_core::KEYRING_PROTOCOL_VERSION;
use keyring_platform::{default_platform_provider, DEFAULT_SERVICE_NAMESPACE};
use serde::Serialize;
use serde_json::{Map, Value};
use tracing::warn;

use crate::server::{run_daemon_until_shutdown, start_daemon, DaemonServeOptions};

/// Top-level `polyglot-keyring` CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "polyglot-keyring",
    version,
    about = "Local-first external MCP connector and credential isolation gateway"
)]
pub struct Cli {
    /// Validate workspace configuration and protocol invariants, then exit with code 0.
    #[arg(long)]
    pub check: bool,

    /// Override the default OS-standard vault/runtime data directory.
    #[arg(long, global = true, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Permit `http://127.0.0.1` / `http://[::1]` connector endpoints (testing / local dev only).
    #[arg(long, global = true)]
    pub allow_insecure_loopback: bool,

    /// Daemon or operator verification subcommand.
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

/// Top-level subcommands supported by `polyglot-keyring`.
#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Run the single-instance plane-isolated UDS sidecar daemon (and optional loopback HTTP debug listener).
    Serve(ServeArgs),
    /// Show fail-closed root key backend status, security tier, KEK fingerprint, and connector count.
    Status,
    /// Manage external MCP connectors on the Host Control Plane.
    Connector(ConnectorCommand),
    /// Perform interactive OAuth 2.1 browser authorization flows.
    Oauth(OAuthCommand),
    /// Search cached external MCP tool descriptors.
    Search(SearchArgs),
    /// Invoke an external MCP tool through the two-tier permission gate.
    Call(CallArgs),
}

/// Arguments for `polyglot-keyring serve`.
///
/// Control and Data `AF_UNIX` sockets are fixed inside `<data-dir>` (`keyring-control.sock` and
/// `keyring-data.sock`) so both endpoints remain strictly bound to `<data-dir>/.daemon.lock`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Optional loopback-only HTTP debug listener (e.g., `127.0.0.1:18421`; non-loopback rejected).
    #[arg(long, value_name = "ADDR")]
    pub listen_loopback: Option<SocketAddr>,

    /// Exit gracefully and clean up sockets/tokens/locks when `stdin` reaches EOF.
    #[arg(long)]
    pub exit_on_stdin_eof: bool,
}

/// Arguments for `polyglot-keyring connector <action>`.
#[derive(Debug, Args)]
pub struct ConnectorCommand {
    #[command(subcommand)]
    pub action: ConnectorAction,
}

/// Subcommands under `polyglot-keyring connector`.
#[derive(Debug, Subcommand)]
pub enum ConnectorAction {
    /// List configured connectors (secret-free summaries).
    List,
    /// Create or update a connector definition.
    Upsert(UpsertConnectorArgs),
    /// Revoke remote/local credentials (best-effort RFC 7009) and delete a connector.
    Delete(ConnectorIdArgs),
    /// Update a connector's two-tier permission policy (`standard` or `read_only`).
    SetPolicy(SetPolicyArgs),
    /// Encrypt and store a static API key for an `api_key` connector (never echoed).
    SetApiKey(SetApiKeyArgs),
    /// Atomically destroy local credentials and execute RFC 7009 remote revocation.
    Revoke(ConnectorIdArgs),
    /// Synchronize a connector's tool catalog from upstream `tools/list`.
    SyncCatalog(ConnectorIdArgs),
}

/// CLI value enum mapping to [`AuthMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliAuthMode {
    #[value(name = "oauth21")]
    OAuth21,
    #[value(name = "api_key")]
    ApiKey,
}

impl From<CliAuthMode> for AuthMode {
    fn from(value: CliAuthMode) -> Self {
        match value {
            CliAuthMode::OAuth21 => AuthMode::OAuth21,
            CliAuthMode::ApiKey => AuthMode::ApiKey,
        }
    }
}

/// CLI value enum mapping to [`PermissionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPermissionPolicy {
    #[value(name = "standard")]
    Standard,
    #[value(name = "read_only")]
    ReadOnly,
}

impl From<CliPermissionPolicy> for PermissionPolicy {
    fn from(value: CliPermissionPolicy) -> Self {
        match value {
            CliPermissionPolicy::Standard => PermissionPolicy::Standard,
            CliPermissionPolicy::ReadOnly => PermissionPolicy::ReadOnly,
        }
    }
}

/// Arguments for `polyglot-keyring connector upsert`.
#[derive(Debug, Args)]
pub struct UpsertConnectorArgs {
    /// Stable connector slug/identifier.
    #[arg(long)]
    pub id: String,
    /// Human-readable display name.
    #[arg(long)]
    pub name: String,
    /// Remote MCP Streamable HTTP endpoint URL.
    #[arg(long)]
    pub endpoint_url: String,
    /// Authentication mode (`oauth21` or `api_key`).
    #[arg(long, value_enum)]
    pub auth_mode: CliAuthMode,
    /// Permission policy (`standard` or `read_only`).
    #[arg(long, value_enum, default_value = "standard")]
    pub policy: CliPermissionPolicy,
    /// Optional custom HTTP header name when `auth_mode == api_key`.
    #[arg(long)]
    pub api_key_header_name: Option<String>,
    /// Optional header value prefix when `auth_mode == api_key`.
    #[arg(long)]
    pub api_key_prefix: Option<String>,
    /// Optional OAuth scopes (repeatable).
    #[arg(long = "oauth-scope")]
    pub oauth_scopes: Vec<String>,
    /// Optional static OAuth `client_id` for servers without RFC 7591 DCR.
    #[arg(long)]
    pub static_client_id: Option<String>,
}

/// Shared connector selector argument (`--connector <id>` / `--id <id>`).
#[derive(Debug, Args)]
pub struct ConnectorIdArgs {
    /// Target connector identifier.
    #[arg(long = "connector", visible_alias = "id")]
    pub connector: String,
}

/// Arguments for `polyglot-keyring connector set-policy`.
#[derive(Debug, Args)]
pub struct SetPolicyArgs {
    /// Target connector identifier.
    #[arg(long = "connector", visible_alias = "id")]
    pub connector: String,
    /// Target permission policy (`standard` or `read_only`).
    #[arg(long, value_enum)]
    pub policy: CliPermissionPolicy,
}

/// Arguments for `polyglot-keyring connector set-api-key`.
#[derive(Debug, Args)]
pub struct SetApiKeyArgs {
    /// Target connector identifier.
    #[arg(long = "connector", visible_alias = "id")]
    pub connector: String,
    /// Plaintext API key (prefer `--api-key-stdin` in shared shell environments).
    #[arg(long, conflicts_with = "api_key_stdin")]
    pub api_key: Option<String>,
    /// Read the API key from `stdin` (trimmed of trailing newline).
    #[arg(long)]
    pub api_key_stdin: bool,
}

/// Arguments for `polyglot-keyring oauth <action>`.
#[derive(Debug, Args)]
pub struct OAuthCommand {
    #[command(subcommand)]
    pub action: OAuthAction,
}

/// Subcommands under `polyglot-keyring oauth`.
#[derive(Debug, Subcommand)]
pub enum OAuthAction {
    /// Start an interactive OAuth 2.1 browser authorization flow and await completion.
    Login(OAuthLoginArgs),
}

/// Arguments for `polyglot-keyring oauth login`.
#[derive(Debug, Args)]
pub struct OAuthLoginArgs {
    /// Target OAuth 2.1 connector identifier.
    #[arg(long = "connector", visible_alias = "id")]
    pub connector: String,
    /// Print the authorization URL without attempting to launch the system browser.
    #[arg(long)]
    pub no_open_browser: bool,
}

/// Arguments for `polyglot-keyring search`.
#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Optional free-text search query.
    #[arg(long)]
    pub query: Option<String>,
    /// Optional connector identifier filter.
    #[arg(long = "connector", visible_alias = "connector-id")]
    pub connector: Option<String>,
    /// Restrict results to tools declaring `readOnlyHint == true`.
    #[arg(long)]
    pub read_only_only: bool,
    /// Maximum number of results to return.
    #[arg(long)]
    pub limit: Option<usize>,
}

/// Arguments for `polyglot-keyring call`.
#[derive(Debug, Args)]
pub struct CallArgs {
    /// Target connector identifier.
    #[arg(long = "connector", visible_alias = "connector-id")]
    pub connector: String,
    /// Target upstream MCP tool name.
    #[arg(long)]
    pub tool: String,
    /// Tool arguments encoded as a JSON object (defaults to `{}`).
    #[arg(long, default_value = "{}")]
    pub args: String,
    /// Caller bypass-permissions flag (still overridden by connector `read_only` lock).
    #[arg(long)]
    pub bypass_permissions: bool,
    /// One-time approval token issued by the Host Control Plane.
    #[arg(long)]
    pub approval_token: Option<String>,
    /// Optional audit session ID for `CallerContext`.
    #[arg(long, default_value = "local-cli")]
    pub session_id: String,
    /// Optional audit node ID for `CallerContext`.
    #[arg(long, default_value = "local-cli")]
    pub node_id: String,
}

/// Resolves the default OS-standard data directory for `polyglot-keyring`.
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
            if !dir.is_empty() {
                return PathBuf::from(dir).join("polyglot-keyring");
            }
        }
        if let Some(dir) = std::env::var_os("APPDATA") {
            if !dir.is_empty() {
                return PathBuf::from(dir).join("polyglot-keyring");
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE") {
            if !home.is_empty() {
                return PathBuf::from(home).join(".polyglot-keyring");
            }
        }
        PathBuf::from(".polyglot-keyring")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("polyglot-keyring");
            }
        }
        PathBuf::from(".polyglot-keyring")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("polyglot-keyring");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("polyglot-keyring");
            }
        }
        PathBuf::from(".polyglot-keyring")
    }
}

/// Executes a parsed [`Cli`] command.
pub async fn execute_cli(cli: Cli) -> Result<(), String> {
    let config = KeyringConfig {
        allow_insecure_loopback: cli.allow_insecure_loopback,
        ..KeyringConfig::default()
    };

    if cli.check {
        validate_config(&config).map_err(|err| format!("config check failed: {err}"))?;
        println!("polyglot-keyring check OK (protocol v{KEYRING_PROTOCOL_VERSION})");
        return Ok(());
    }

    let Some(command) = cli.command else {
        return Err(
            "no subcommand supplied; run `polyglot-keyring --help` or `polyglot-keyring --check`"
                .to_string(),
        );
    };

    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);

    // Mutating / credential-refreshing CLI commands MUST acquire `<data-dir>/.daemon.lock`
    // BEFORE constructing `KeyringGateway` or touching the vault, preventing concurrent refresh
    // token races against an active daemon (which would cause `invalid_grant` -> `needs_reauth`).
    let _cli_daemon_lock = if command_requires_daemon_lock(&command) {
        Some(acquire_cli_daemon_lock(&data_dir)?)
    } else {
        None
    };

    let gateway = build_platform_gateway(&data_dir, config)?;

    match command {
        CliCommand::Serve(args) => {
            let opts = DaemonServeOptions {
                data_dir,
                listen_loopback: args.listen_loopback,
                exit_on_stdin_eof: args.exit_on_stdin_eof,
            };
            let control_socket = opts.control_socket_path();
            let data_socket = opts.data_socket_path();
            let daemon = start_daemon(gateway, opts).await?;
            eprintln!(
                "polyglot-keyring daemon ready (control: {}, data: {})",
                control_socket.display(),
                data_socket.display()
            );
            run_daemon_until_shutdown(daemon, args.exit_on_stdin_eof).await
        }
        CliCommand::Status => {
            let status = gateway
                .vault_status()
                .map_err(|err| format!("vault status failed: {err}"))?;
            print_json(&status)
        }
        CliCommand::Connector(cmd) => execute_connector_command(&gateway, cmd.action).await,
        CliCommand::Oauth(cmd) => execute_oauth_command(&gateway, cmd.action).await,
        CliCommand::Search(args) => {
            let req = SearchToolsRequest {
                caller: CallerContext {
                    node_id: "local-cli".to_string(),
                    session_id: "local-cli".to_string(),
                    provider_id: Some("polyglot-keyring-cli".to_string()),
                    bypass_permissions: false,
                    approval_token: None,
                },
                query: args.query,
                connector_id: args.connector,
                read_only_only: args.read_only_only,
                limit: args.limit,
            };
            let resp = gateway
                .search_tools(&req)
                .map_err(|err| format!("search failed: {err}"))?;
            print_json(&resp)
        }
        CliCommand::Call(args) => {
            let parsed_value: Value = serde_json::from_str(&args.args)
                .map_err(|err| format!("--args must be valid JSON: {err}"))?;
            let arguments: Map<String, Value> = match parsed_value {
                Value::Object(map) => map,
                _ => return Err("--args must be a JSON object (e.g. '{\"limit\":5}')".to_string()),
            };
            let req = CallToolRequest {
                caller: CallerContext {
                    node_id: args.node_id,
                    session_id: args.session_id,
                    provider_id: Some("polyglot-keyring-cli".to_string()),
                    bypass_permissions: args.bypass_permissions,
                    approval_token: args.approval_token,
                },
                connector_id: args.connector,
                tool_name: args.tool,
                arguments,
            };
            let outcome = gateway
                .call_tool(&req)
                .await
                .map_err(|err| format!("tool call failed: {err}"))?;
            print_json(&outcome)
        }
    }
}

fn command_requires_daemon_lock(command: &CliCommand) -> bool {
    match command {
        // `serve` acquires `.daemon.lock` inside `start_daemon`. `search` and `connector list`
        // are read-only; `status` may initialize the KEK for an empty vault inside `.vault.lock`
        // (failing closed if encrypted credentials already exist), but never triggers OAuth
        // refreshes or modifies connector credentials.
        CliCommand::Serve(_) | CliCommand::Status | CliCommand::Search(_) => false,
        CliCommand::Call(_) | CliCommand::Oauth(_) => true,
        CliCommand::Connector(cmd) => !matches!(cmd.action, ConnectorAction::List),
    }
}

fn acquire_cli_daemon_lock(data_dir: &Path) -> Result<ExclusiveFileLock, String> {
    let lock_path = data_dir.join(VAULT_OWNER_LOCK_FILE_NAME);
    ExclusiveFileLock::try_acquire_vault_owner(data_dir)
        .map_err(|err| format!("failed to acquire vault owner lock '{}': {err}", lock_path.display()))?
        .ok_or_else(|| {
            format!(
                "another polyglot-keyring owner (daemon or embedded handle) currently holds '{}' for '{}'; stop it or route requests through its UDS socket instead of mutating or refreshing credentials directly",
                VAULT_OWNER_LOCK_FILE_NAME,
                data_dir.display(),
            )
        })
}

fn build_platform_gateway(
    data_dir: &Path,
    config: KeyringConfig,
) -> Result<Arc<KeyringGateway>, String> {
    let provider = default_platform_provider(DEFAULT_SERVICE_NAMESPACE)
        .map_err(|err| format!("failed to initialize OS root key provider: {err}"))?;
    let store = Arc::new(AtomicFileVaultStore::new(data_dir)) as Arc<dyn VaultStore>;
    let gateway = KeyringGateway::new(provider, store, config)
        .map_err(|err| format!("failed to initialize KeyringGateway: {err}"))?;
    Ok(Arc::new(gateway))
}

async fn execute_connector_command(
    gateway: &KeyringGateway,
    action: ConnectorAction,
) -> Result<(), String> {
    match action {
        ConnectorAction::List => {
            let connectors = gateway
                .list_connectors()
                .map_err(|err| format!("connector list failed: {err}"))?;
            print_json(&connectors)
        }
        ConnectorAction::Upsert(args) => {
            let req = UpsertConnectorRequest {
                id: args.id,
                name: args.name,
                endpoint_url: args.endpoint_url,
                auth_mode: args.auth_mode.into(),
                policy: args.policy.into(),
                api_key_header_name: args.api_key_header_name,
                api_key_prefix: args.api_key_prefix,
                oauth_scopes: args.oauth_scopes,
                static_client_id: args.static_client_id,
            };
            let res = gateway
                .upsert_connector(req)
                .map_err(|err| format!("connector upsert failed: {err}"))?;
            print_json(&res)
        }
        ConnectorAction::Delete(args) => {
            let res = gateway
                .delete_connector(&args.connector)
                .await
                .map_err(|err| format!("connector delete failed: {err}"))?;
            print_json(&res)
        }
        ConnectorAction::SetPolicy(args) => {
            let res = gateway
                .set_policy(&args.connector, args.policy.into())
                .map_err(|err| format!("connector set-policy failed: {err}"))?;
            print_json(&res)
        }
        ConnectorAction::SetApiKey(args) => {
            let api_key = resolve_api_key_input(args.api_key, args.api_key_stdin)?;
            let summary = gateway
                .set_api_key(SetApiKeyRequest {
                    connector_id: args.connector,
                    api_key,
                })
                .map_err(|err| format!("connector set-api-key failed: {err}"))?;
            print_json(&summary)
        }
        ConnectorAction::Revoke(args) => {
            let outcome = gateway
                .revoke_connector(&args.connector)
                .await
                .map_err(|err| format!("connector revoke failed: {err}"))?;
            print_json(&outcome)
        }
        ConnectorAction::SyncCatalog(args) => {
            let tools = gateway
                .sync_catalog(&args.connector)
                .await
                .map_err(|err| format!("connector sync-catalog failed: {err}"))?;
            print_json(&serde_json::json!({
                "connectorId": args.connector,
                "toolCount": tools.len(),
                "tools": tools,
            }))
        }
    }
}

async fn execute_oauth_command(
    gateway: &KeyringGateway,
    action: OAuthAction,
) -> Result<(), String> {
    match action {
        OAuthAction::Login(args) => {
            let started = gateway
                .start_oauth(&args.connector)
                .await
                .map_err(|err| format!("failed to start OAuth flow: {err}"))?;

            eprintln!("Open this URL to authorize connector '{}':", args.connector);
            eprintln!("{}", started.authorize_url);

            if !args.no_open_browser {
                if let Err(err) = open_system_browser(&started.authorize_url) {
                    warn!(error = %err, "failed to launch system browser automatically");
                    eprintln!("(Could not open browser automatically: {err}; please open the URL above manually.)");
                }
            }

            let summary = gateway
                .wait_oauth_completion(&started.state)
                .await
                .map_err(|err| format!("OAuth authorization failed: {err}"))?;
            print_json(&summary)
        }
    }
}

fn resolve_api_key_input(cli_api_key: Option<String>, from_stdin: bool) -> Result<String, String> {
    if let Some(key) = cli_api_key {
        let trimmed = key.trim().to_string();
        if trimmed.is_empty() {
            return Err("api_key must not be empty".to_string());
        }
        return Ok(trimmed);
    }

    if from_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|err| format!("failed to read API key from stdin: {err}"))?;
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            return Err("API key read from stdin was empty".to_string());
        }
        return Ok(trimmed);
    }

    Err("provide either --api-key <KEY> or --api-key-stdin".to_string())
}

fn open_system_browser(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("refusing to open non-http(s) authorization URL".to_string());
    }

    #[cfg(windows)]
    {
        // Invoke `rundll32 url.dll,FileProtocolHandler <url>` directly without a shell so URL
        // query separators (`&`) cannot be interpreted by `cmd.exe`.
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .map_err(|err| format!("rundll32 failed: {err}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|err| format!("open failed: {err}"))?;
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|err| format!("xdg-open failed: {err}"))?;
        Ok(())
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to serialize CLI output: {err}"))?;
    println!("{rendered}");
    Ok(())
}
