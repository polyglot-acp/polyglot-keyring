# `keyring-daemon` — Desktop UDS Sidecar Daemon & Verification CLI

## Domain Scope & Admission Boundary

Owns the standalone `polyglot-keyring` binary (Track 2A):
- Single-instance `.daemon.lock` protection (`fs2::FileExt::try_lock_exclusive`) preventing concurrent daemon processes from racing on rotating OAuth refresh tokens.
- Local `AF_UNIX` UDS server (Windows 10/11 via `uds_windows` and native Unix with `0o600` socket permissions) enforcing strict Control (`dispatch_control_json`) vs Data (`dispatch_data_json`) plane routing and bounded NDJSON framing.
- Optional high-entropy 256-bit bearer-token loopback HTTP debug listener (`127.0.0.1` / `[::1]` only, owner-only `loopback.token`, constant-time Bearer validation, `Origin` header rejected with `403` to prevent CSRF/DNS rebinding, strict `/v1/control` vs `/v1/data` routes).
- `--exit-on-stdin-eof` parent-process lifecycle watchdog (aligned with `acpd-daemon`) and `--check` self-validation flag used by CI.
- Full operator CLI subcommands (`serve`, `status`, `connector`, `oauth`, `search`, `call`) reusing `KeyringGateway` + `default_platform_provider` + `AtomicFileVaultStore` with zero plaintext secret output.

## File Index

- `src/lib.rs`: Public library facade re-exporting `cli`, `http`, `server`, and `uds` modules for binary and integration test reuse.
- `src/main.rs`: Thin binary entrypoint initializing stderr `tracing` subscriber, Tokio multi-thread runtime, and `cli::execute_cli`.
- `src/cli.rs`: `clap` argument definitions, OS-standard default data directory resolution, safe system browser launcher, and subcommand execution (`--check`, `serve`, `status`, `connector`, `oauth login`, `search`, `call`).
- `src/server.rs`: Single-instance daemon lifecycle coordinator acquiring `.daemon.lock` before cleaning stale sockets, binding dual UDS endpoints + optional loopback HTTP listener, and orchestrating graceful shutdown (`SIGINT`/`SIGTERM`/`--exit-on-stdin-eof`).
- `src/uds.rs`: Cross-platform (`tokio::net::UnixListener` on Unix, `uds_windows::UnixListener` on Windows) plane-bound `AF_UNIX` NDJSON server with strict 1 MiB frame ceiling and explicit host-only `CallerContext` contract docs.
- `src/http.rs`: Optional loopback-only HTTP/1.1 debug listener writing owner-only 256-bit `loopback.token`, enforcing constant-time Bearer auth, rejecting any `Origin` header with `403`, and strictly isolating `POST /v1/control` and `POST /v1/data`.
- `tests/daemon_tests.rs`: Integration tests covering `.daemon.lock` single-instance rejection, UDS plane isolation & frame limits, loopback HTTP auth/Origin/plane isolation, `--check`, `--exit-on-stdin-eof`, and CLI parsing.

## Upstream / Downstream Map

- **Upstream callers:** `polyglot-client` Desktop, `polyglot-acpd` (`PLG-8`), local operator CLI.
- **Downstream callees:** `keyring-core`, `keyring-platform`.
