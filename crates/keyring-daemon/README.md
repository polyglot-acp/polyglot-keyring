# `keyring-daemon` — Desktop UDS Sidecar Daemon & Verification CLI

## Domain Scope & Admission Boundary

Owns the standalone `polyglot-keyring` binary (Track 2A):
- Single-instance `.daemon.lock` protection (`fs2::FileExt::try_lock_exclusive`) enforced by both `serve` and all mutating/refresh-capable CLI subcommands (`call`, `oauth login`, `connector upsert/delete/set-policy/set-api-key/revoke/sync-catalog`), preventing concurrent processes from racing on rotating OAuth refresh tokens.
- Local `AF_UNIX` UDS server pinned inside `<data-dir>` (`keyring-control.sock` and `keyring-data.sock`, protected by `<data-dir>/.daemon.lock` and owner-only `<data-dir>` permissions: Unix `0o700`, Windows protected current-user DACL) for Windows 10/11 (`uds_windows` with protected current-user socket DACL) and native Unix (`0o600` socket permissions), enforcing strict Control (`dispatch_control_json`) vs Data (`dispatch_data_json`) plane routing and bounded 1 MiB NDJSON framing.
- Optional high-entropy 256-bit bearer-token loopback HTTP debug listener (`127.0.0.1` / `[::1]` only, owner-only `loopback.token`, constant-time Bearer validation, `Origin` header rejected with `403` to prevent CSRF/DNS rebinding, bounded request read timeout & concurrent connection cap, strict `/v1/control` vs `/v1/data` routes).
- `--exit-on-stdin-eof` parent-process lifecycle watchdog (aligned with `acpd-daemon`), bounded Tokio runtime teardown (`shutdown_timeout`), and `--check` self-validation flag used by CI.
- Full operator CLI subcommands (`serve`, `status`, `connector`, `oauth`, `search`, `call`) reusing `KeyringGateway` + `default_platform_provider` + `AtomicFileVaultStore` with zero plaintext secret output.

## Trust Boundary (Same OS User)

Control Plane vs Data Plane separation constrains **trusted host forwarding paths** (such as `polyglot-acpd` exposing only the Data Plane socket to agent tool-call adapters while keeping Host UI management on the Control Plane).

It **cannot stop another process running under the same OS user account that can execute arbitrary shell commands** from connecting directly to `keyring-control.sock`, reading the current-user-readable `loopback.token`, or invoking `polyglot-keyring call --bypass-permissions`. Strong isolation against arbitrary local shell processes requires OS-level sandboxing (e.g., containers, VMs, AppContainer/Seatbelt) or a dedicated OS user account.

## File Index

- `src/lib.rs`: Public library facade re-exporting `cli`, `http`, `server`, and `uds` modules for binary and integration test reuse.
- `src/main.rs`: Thin binary entrypoint initializing stderr `tracing` subscriber, explicit Tokio multi-thread runtime with bounded `shutdown_timeout`, and `cli::execute_cli`.
- `src/cli.rs`: `clap` argument definitions, OS-standard default data directory resolution, fail-closed `.daemon.lock` guard for mutating/refreshing subcommands, safe system browser launcher, and subcommand execution (`--check`, `serve`, `status`, `connector`, `oauth login`, `search`, `call`).
- `src/server.rs`: Single-instance daemon lifecycle coordinator hardening `<data-dir>` permissions (Unix `0o700`, Windows protected current-user DACL), acquiring `.daemon.lock` (held last on `RunningDaemon` so Drop/unwind tears down listeners before unlocking), validating stale socket files before cleanup (refusing regular files, directories, or symlinks; Unix relies on `.daemon.lock` to guarantee no active listener without an extra connect probe, while Windows additionally probes connect), pinning dual UDS endpoints inside `<data-dir>`, cleaning up cleanly on partial startup errors, and orchestrating graceful shutdown (`SIGINT`/`SIGTERM`/`--exit-on-stdin-eof`).
- `src/uds.rs`: Cross-platform (`tokio::net::UnixListener` on Unix, `uds_windows::UnixListener` on Windows) plane-bound `AF_UNIX` NDJSON server with strict 1 MiB frame ceiling, owner-only socket permissions (Unix `0o600`, Windows protected current-user DACL), Windows active-connection shutdown tracking, ownership-bound socket cleanup, and explicit host-only `CallerContext` contract docs.
- `src/http.rs`: Optional loopback-only HTTP/1.1 debug listener writing owner-only 256-bit `loopback.token`, enforcing constant-time Bearer auth, rejecting any `Origin` header with `403`, bounding concurrent connections and request read timeouts (`KeyringConfig::http_timeout`), and strictly isolating `POST /v1/control` and `POST /v1/data`.
- `tests/daemon_tests.rs`: Integration tests covering `.daemon.lock` single-instance rejection, stale regular-file protection, CLI lock enforcement against an active daemon, UDS plane isolation & frame limits, idle-client `--exit-on-stdin-eof` shutdown, occupied loopback port fail-fast exit, loopback HTTP auth/Origin/plane isolation, `--check`, and CLI parsing.

## Upstream / Downstream Map

- **Upstream callers:** `polyglot-client` Desktop, `polyglot-acpd` (`PLG-8`), local operator CLI.
- **Downstream callees:** `keyring-core`, `keyring-platform`.
