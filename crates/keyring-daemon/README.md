# `keyring-daemon` — Desktop UDS Sidecar Daemon & Verification CLI

## Domain Scope & Admission Boundary

Owns the standalone `polyglot-keyring` binary (Track 2A):
- Local `AF_UNIX` UDS server (Windows 10/11 via `uds_windows` and native Unix) enforcing strict Control vs Data plane routing.
- Optional high-entropy bearer-token loopback HTTP debug listener (`127.0.0.1` only, `Origin` rejected to prevent CSRF/DNS rebinding).
- `--exit-on-stdin-eof` parent-process lifecycle watchdog (aligned with `acpd-daemon`).
- `--check` self-validation flag used by CI.
- Lightweight CLI subcommands (`serve`, `connector`, `oauth`, `search`, `call`) for live end-to-end verification against any standard remote MCP server.

## Upstream / Downstream Map

- **Upstream callers:** `polyglot-client` Desktop, `polyglot-acpd` (`PLG-8`), local operator CLI.
- **Downstream callees:** `keyring-core`, `keyring-platform`.
