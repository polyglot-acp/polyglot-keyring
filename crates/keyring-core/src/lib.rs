//! Pure Rust local-first external MCP connector and credential isolation engine.
//!
//! All OS-specific root key backends live in `keyring-platform`; all C-ABI exports live in
//! `keyring-ffi`; all desktop UDS/HTTP daemon listeners and CLI entrypoints live in
//! `keyring-daemon`.

pub mod catalog;
pub mod config;
pub mod error;
pub mod gate;
pub mod gateway;
pub mod mcp;
pub mod oauth;
pub mod protocol;
pub mod vault;

/// Wire protocol version implemented by `keyring-core`.
pub const KEYRING_PROTOCOL_VERSION: u32 = 1;
