use std::path::PathBuf;

use keyring_core::config::KeyringConfig;
use keyring_core::gateway::{validate_config, validate_wire_version};
use keyring_core::protocol::{
    CallToolRequest, RpcPlane, SearchToolsRequest, SetApiKeyRequest, UpsertConnectorRequest,
    WireRequest,
};
use keyring_core::vault::SecretPayload;
use serde_json::Value;

#[test]
fn golden_protocol_v1_cases_deserialize_cleanly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let golden_path = manifest_dir
        .join("..")
        .join("..")
        .join("spec")
        .join("fixtures")
        .join("keyring_protocol_v1_golden.json");
    let raw = std::fs::read_to_string(&golden_path).expect("read golden fixture");
    let doc: Value = serde_json::from_str(&raw).expect("parse golden json");
    let cases = doc
        .get("cases")
        .and_then(Value::as_object)
        .expect("cases object");
    assert!(!cases.is_empty());

    for (name, value) in cases {
        let req: WireRequest =
            serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        validate_wire_version(&req).unwrap_or_else(|e| panic!("{name}: {e}"));
        match (req.plane, req.op.as_str()) {
            (RpcPlane::Control, "connector.upsert") => {
                let _: UpsertConnectorRequest = serde_json::from_value(req.payload)
                    .unwrap_or_else(|e| panic!("{name} payload: {e}"));
            }
            (RpcPlane::Data, "external_mcp.search") => {
                let _: SearchToolsRequest = serde_json::from_value(req.payload)
                    .unwrap_or_else(|e| panic!("{name} payload: {e}"));
            }
            (RpcPlane::Data, "external_mcp.call") => {
                let _: CallToolRequest = serde_json::from_value(req.payload)
                    .unwrap_or_else(|e| panic!("{name} payload: {e}"));
            }
            _ => {}
        }
    }
}

#[test]
fn debug_formatting_never_leaks_secret_values() {
    let api_req = SetApiKeyRequest {
        connector_id: "example".to_string(),
        api_key: "secret-api-key-sentinel-0001".to_string(),
    };
    let rendered = format!("{api_req:?}");
    assert!(!rendered.contains("secret-api-key-sentinel-0001"));

    let payload = SecretPayload::OAuthTokens {
        access_token: "access-token-sentinel-0002".to_string(),
        refresh_token: Some("refresh-token-sentinel-0003".to_string()),
        client_secret: Some("client-secret-sentinel-0004".to_string()),
        token_type: Some("Bearer".to_string()),
        token_endpoint: Some("https://auth.example.com/token".to_string()),
        revocation_endpoint: Some("https://auth.example.com/revoke".to_string()),
        issuer: Some("https://auth.example.com".to_string()),
        client_id: Some("client-sentinel-0005".to_string()),
        token_endpoint_auth_method: Some("client_secret_basic".to_string()),
        resource: Some("https://mcp.example.com/mcp".to_string()),
    };
    let rendered_payload = format!("{payload:?}");
    assert!(!rendered_payload.contains("access-token-sentinel-0002"));
    assert!(!rendered_payload.contains("refresh-token-sentinel-0003"));
    assert!(!rendered_payload.contains("client-secret-sentinel-0004"));
    assert!(!rendered_payload.contains("https://auth.example.com/token"));
    assert!(!rendered_payload.contains("client-sentinel-0005"));
}

#[test]
fn default_config_is_valid_and_forbids_insecure_loopback() {
    let cfg = KeyringConfig::default();
    validate_config(&cfg).expect("default config valid");
    assert!(!cfg.allow_insecure_loopback);
}
