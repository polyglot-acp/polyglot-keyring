//! Server-Sent Events (`text/event-stream`) and JSON-RPC 2.0 response extraction for MCP
//! Streamable HTTP transport.
//!
//! Pure, allocation-bounded parsing over already size-capped UTF-8 response payloads.

use serde_json::Value;

use crate::error::{KeyringError, KeyringResult};

/// Extracts the JSON-RPC 2.0 `result` matching `expected_id` from a JSON payload.
pub(crate) fn extract_jsonrpc_result_from_json(
    body: &[u8],
    expected_id: u64,
) -> KeyringResult<Value> {
    let payload: Value = serde_json::from_slice(body).map_err(|e| {
        KeyringError::Upstream(format!(
            "invalid JSON-RPC response payload from MCP server: {e}"
        ))
    })?;

    match find_matching_response(&payload, expected_id)? {
        Some(result) => Ok(result),
        None => Err(KeyringError::Upstream(format!(
            "MCP JSON-RPC response did not contain a matching result for request id {expected_id}"
        ))),
    }
}

/// Inspects a single completed SSE event's `data:` payload and returns `Some(result)` if it
/// carries the JSON-RPC 2.0 response matching `expected_id`.
pub(crate) fn extract_jsonrpc_result_from_sse_event(
    event_data: &str,
    expected_id: u64,
) -> KeyringResult<Option<Value>> {
    let trimmed = event_data.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let payload: Value = serde_json::from_str(trimmed).map_err(|e| {
        KeyringError::Upstream(format!(
            "invalid JSON payload inside MCP SSE data frame: {e}"
        ))
    })?;
    find_matching_response(&payload, expected_id)
}

/// Incremental WHATWG `text/event-stream` decoder that yields completed `data:` event payloads
/// as soon as an empty line terminates an event, allowing callers to return immediately without
/// waiting for the server to close an open SSE stream.
#[derive(Debug, Default)]
pub(crate) struct IncrementalSseParser {
    saw_first_chunk: bool,
    pending_line: String,
    pending_cr: bool,
    data_lines: Vec<String>,
}

impl IncrementalSseParser {
    /// Feeds raw UTF-8 text into the parser and returns any newly completed SSE event payloads.
    pub(crate) fn push_str(&mut self, mut chunk: &str) -> Vec<String> {
        if !self.saw_first_chunk {
            self.saw_first_chunk = true;
            chunk = chunk.strip_prefix('\u{feff}').unwrap_or(chunk);
        }
        if self.pending_cr {
            self.pending_cr = false;
            chunk = chunk.strip_prefix('\n').unwrap_or(chunk);
        }

        let mut events = Vec::new();
        let bytes = chunk.as_bytes();
        let mut start = 0;
        let mut i = 0;

        while i < bytes.len() {
            match bytes[i] {
                b'\n' => {
                    self.pending_line.push_str(&chunk[start..i]);
                    self.process_line(&mut events);
                    i += 1;
                    start = i;
                }
                b'\r' => {
                    self.pending_line.push_str(&chunk[start..i]);
                    self.process_line(&mut events);
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] == b'\n' {
                            i += 1;
                        }
                    } else {
                        self.pending_cr = true;
                    }
                    start = i;
                }
                _ => {
                    i += 1;
                }
            }
        }

        if start < bytes.len() {
            self.pending_line.push_str(&chunk[start..]);
        }

        events
    }

    /// Flushes any remaining buffered line/event when the underlying HTTP stream reaches EOF.
    pub(crate) fn finish(mut self) -> Vec<String> {
        let mut events = Vec::new();
        if !self.pending_line.is_empty() {
            self.process_line(&mut events);
        }
        if !self.data_lines.is_empty() {
            events.push(self.data_lines.join("\n"));
            self.data_lines.clear();
        }
        events
    }

    fn process_line(&mut self, events: &mut Vec<String>) {
        let line = std::mem::take(&mut self.pending_line);
        if line.is_empty() {
            if !self.data_lines.is_empty() {
                events.push(self.data_lines.join("\n"));
                self.data_lines.clear();
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        if field == "data" {
            self.data_lines.push(value.to_string());
        }
    }
}

/// Parses a `text/event-stream` payload according to WHATWG SSE framing rules and extracts the
/// JSON-RPC 2.0 `result` matching `expected_id`.
///
/// Server-initiated notifications (e.g., `notifications/progress` or `notifications/message`) and
/// comment keep-alive frames are skipped until the matching response arrives.
#[cfg(test)]
pub(crate) fn extract_jsonrpc_result_from_sse(
    body: &[u8],
    expected_id: u64,
) -> KeyringResult<Value> {
    let text = std::str::from_utf8(body).map_err(|_| {
        KeyringError::Upstream("MCP SSE response body was not valid UTF-8".to_string())
    })?;

    for event_data in parse_sse_data_events(text) {
        if let Some(result) = extract_jsonrpc_result_from_sse_event(&event_data, expected_id)? {
            return Ok(result);
        }
    }

    Err(KeyringError::Upstream(format!(
        "MCP SSE stream ended without a JSON-RPC response for request id {expected_id}"
    )))
}

/// Extracts all non-empty `data:` event payloads from an SSE stream.
#[cfg(test)]
pub(crate) fn parse_sse_data_events(input: &str) -> Vec<String> {
    let mut parser = IncrementalSseParser::default();
    let mut events = parser.push_str(input);
    events.extend(parser.finish());
    events
}

fn find_matching_response(payload: &Value, expected_id: u64) -> KeyringResult<Option<Value>> {
    match payload {
        Value::Object(_) => inspect_single_message(payload, expected_id),
        Value::Array(items) => {
            for item in items {
                if let Some(res) = inspect_single_message(item, expected_id)? {
                    return Ok(Some(res));
                }
            }
            Ok(None)
        }
        _ => Err(KeyringError::Upstream(
            "MCP JSON-RPC payload must be a JSON object or batch array".to_string(),
        )),
    }
}

fn inspect_single_message(message: &Value, expected_id: u64) -> KeyringResult<Option<Value>> {
    let Some(obj) = message.as_object() else {
        return Ok(None);
    };

    let Some(id_val) = obj.get("id") else {
        // Server-initiated JSON-RPC notification (no id); ignore while waiting for response.
        return Ok(None);
    };

    if !id_matches(id_val, expected_id) {
        return Ok(None);
    }

    // Distinguish server-initiated requests (which have "method" and neither "result" nor "error").
    if obj.contains_key("method") && !obj.contains_key("result") && !obj.contains_key("error") {
        return Ok(None);
    }

    if let Some(err) = obj.get("error") {
        let code = err
            .get("code")
            .and_then(Value::as_i64)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("upstream JSON-RPC error");
        return Err(KeyringError::Upstream(format!(
            "MCP JSON-RPC error (code {code}): {msg}"
        )));
    }

    if let Some(result) = obj.get("result") {
        return Ok(Some(result.clone()));
    }

    Err(KeyringError::Upstream(format!(
        "MCP JSON-RPC response for id {expected_id} contained neither 'result' nor 'error'"
    )))
}

fn id_matches(id_val: &Value, expected_id: u64) -> bool {
    if let Some(n) = id_val.as_u64() {
        return n == expected_id;
    }
    if let Some(s) = id_val.as_str() {
        return s.parse::<u64>().ok() == Some(expected_id);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_multiline_sse_events_with_crlf_and_comments() {
        let stream = "\u{feff}: keepalive\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":7,\"result\":{\"ok\":true}}\r\n\r\n";
        let events = parse_sse_data_events(stream);
        assert_eq!(events.len(), 2);

        let result = extract_jsonrpc_result_from_sse(stream.as_bytes(), 7).expect("extract result");
        assert_eq!(result, json!({ "ok": true }));
    }

    #[test]
    fn returns_upstream_error_for_jsonrpc_error_frame() {
        let body = br#"{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"bad params"}}"#;
        let err = extract_jsonrpc_result_from_json(body, 3).expect_err("expected error");
        assert!(err.to_string().contains("-32602"));
        assert!(err.to_string().contains("bad params"));
    }
}
