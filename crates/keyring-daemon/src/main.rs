//! Standalone `polyglot-keyring` sidecar daemon and CLI entrypoint (`ADR 0001`).
//!
//! Full UDS/loopback server and verification CLI subcommands land in Wave 2 Track 2A.

use std::process::ExitCode;

use clap::Parser;
use keyring_core::config::KeyringConfig;
use keyring_core::gateway::validate_config;
use keyring_core::KEYRING_PROTOCOL_VERSION;

#[derive(Debug, Parser)]
#[command(
    name = "polyglot-keyring",
    version,
    about = "Local-first external MCP connector and credential isolation gateway"
)]
struct Cli {
    /// Validate workspace configuration and protocol invariants, then exit.
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.check {
        let cfg = KeyringConfig::default();
        if let Err(err) = validate_config(&cfg) {
            eprintln!("config check failed: {err}");
            return ExitCode::FAILURE;
        }
        println!("polyglot-keyring check OK (protocol v{KEYRING_PROTOCOL_VERSION})");
        return ExitCode::SUCCESS;
    }

    println!(
        "polyglot-keyring daemon v{} (Wave 0 scaffold; run with --check)",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::SUCCESS
}
