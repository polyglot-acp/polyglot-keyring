//! Vendor-neutral remote MCP Streamable HTTP client (JSON + SSE, safe redirects, last-hop auth).
//!
//! Implements the MCP 2025-06-18 Streamable HTTP transport (`initialize`,
//! `notifications/initialized`, paginated `tools/list`, and `tools/call`) while enforcing
//! HTTPS-only remote endpoints, redirect refusal, incremental response size caps, and strict
//! credential redaction.

mod client;
mod sse;

pub use client::{
    validate_mcp_endpoint_url, AuthHeader, McpCallError, StreamableHttpMcpClient, ToolCallResult,
};
