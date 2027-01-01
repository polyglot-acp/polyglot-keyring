//! Standalone `polyglot-keyring` sidecar daemon and verification CLI entrypoint (`ADR 0001`).

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use keyring_daemon::cli::{execute_cli, Cli};
use tracing_subscriber::EnvFilter;

/// Hard upper bound on Tokio runtime teardown during process exit so no stray blocking worker
/// (e.g., an abandoned stdin reader or slow peer disconnect) can hang process termination.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let cli = Cli::parse();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .try_init();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let exit_code = match runtime.block_on(execute_cli(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    };

    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    exit_code
}
