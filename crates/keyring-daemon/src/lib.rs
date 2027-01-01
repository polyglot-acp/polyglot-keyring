//! Library facade for `keyring-daemon` exposing the plane-isolated UDS server, optional
//! loopback HTTP debug listener, single-instance daemon coordinator, and CLI parser.

pub mod cli;
pub mod http;
pub mod server;
pub mod uds;
