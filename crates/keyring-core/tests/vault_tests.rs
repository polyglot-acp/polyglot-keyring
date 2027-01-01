use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::{Duration as ChronoDuration, Utc};
use keyring_core::config::KeyringConfig;
use keyring_core::error::{ErrorCode, KeyringError, KeyringResult};
use keyring_core::protocol::{
    AuthMode, AuthStatus, PermissionPolicy, SecurityLevel, ToolAnnotations, ToolDescriptor,
    UpsertConnectorRequest,
};
use keyring_core::vault::{
    build_envelope_aad, canonicalize_endpoint_url, derive_kek_key_id, seal_secret, unseal_secret,
    AtomicFileVaultStore, CredentialMetadata, InMemoryVaultStore, LoadedMasterKey, RootKeyProvider,
    SecretPayload, VaultManager, VaultStore, WrappedKekRecord, WrappedKeySlot,
    ENVELOPE_ALG_AES_256_GCM,
};
use serde_json::json;
use tempfile::tempdir;
use zeroize::Zeroizing;

/// Deterministic fixed-key `RootKeyProvider` for tests (never relies on OS keystores).
struct FixedTestKeyProvider {
    key: Mutex<Option<[u8; 32]>>,
    initial_fill: u8,
    unavailable: Mutex<bool>,
}

impl FixedTestKeyProvider {
    fn new(_key_id: &str, fill_byte: u8) -> Self {
        Self {
            key: Mutex::new(Some([fill_byte; 32])),
            initial_fill: fill_byte,
            unavailable: Mutex::new(false),
        }
    }

    fn set_unavailable(&self, unavailable: bool) {
        *self.unavailable.lock().expect("lock") = unavailable;
    }

    fn wipe_key(&self) {
        *self.key.lock().expect("lock") = None;
    }
}

impl RootKeyProvider for FixedTestKeyProvider {
    fn backend_id(&self) -> &'static str {
        "fixed-test-provider"
    }

    fn security_level(&self) -> SecurityLevel {
        SecurityLevel::EphemeralTest
    }

    fn load_existing_kek(
        &self,
        _slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>> {
        if *self.unavailable.lock().expect("lock") {
            return Err(KeyringError::VaultUnavailable(
                "simulated locked OS keystore".to_string(),
            ));
        }
        Ok(self
            .key
            .lock()
            .expect("lock")
            .map(|raw| LoadedMasterKey::from_key(Zeroizing::new(raw))))
    }

    fn load_or_create_kek(&self, _slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey> {
        if *self.unavailable.lock().expect("lock") {
            return Err(KeyringError::VaultUnavailable(
                "simulated locked OS keystore".to_string(),
            ));
        }
        let mut guard = self.key.lock().expect("lock");
        let raw = *guard.get_or_insert([self.initial_fill; 32]);
        Ok(LoadedMasterKey::from_key(Zeroizing::new(raw)))
    }

    fn delete_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<()> {
        *self.key.lock().expect("lock") = None;
        slot.delete_wrapped_kek()
    }
}

fn store_at_current_epoch(
    manager: &VaultManager,
    id: &str,
    payload: &SecretPayload,
    meta: CredentialMetadata,
) -> KeyringResult<keyring_core::protocol::ConnectorSummary> {
    let epoch = manager.get_connector(id)?.config.credential_epoch;
    manager.store_secret_if_epoch(id, epoch, payload, meta)
}

fn sample_upsert_req(id: &str, endpoint_url: &str, auth_mode: AuthMode) -> UpsertConnectorRequest {
    UpsertConnectorRequest {
        id: id.to_string(),
        name: format!("Connector {id}"),
        endpoint_url: endpoint_url.to_string(),
        auth_mode,
        policy: PermissionPolicy::Standard,
        api_key_header_name: None,
        api_key_prefix: None,
        oauth_scopes: vec!["read".to_string()],
        static_client_id: None,
    }
}

fn sample_tool(connector_id: &str, name: &str) -> ToolDescriptor {
    ToolDescriptor {
        connector_id: connector_id.to_string(),
        connector_name: format!("Connector {connector_id}"),
        name: name.to_string(),
        description: Some("Example read-only tool".to_string()),
        input_schema: json!({"type": "object"}),
        annotations: ToolAnnotations {
            read_only_hint: Some(true),
            ..ToolAnnotations::default()
        },
    }
}

#[test]
fn canonicalize_endpoint_url_enforces_https_loopback_and_normalization() {
    assert_eq!(
        canonicalize_endpoint_url("  HTTPS://API.EXAMPLE.COM:443/v1/mcp#section  ", false)
            .expect("canonical https"),
        "https://api.example.com/v1/mcp"
    );
    assert_eq!(
        canonicalize_endpoint_url("https://API.EXAMPLE.COM:8443/v1/mcp?a=1#frag", false)
            .expect("non-default port preserved"),
        "https://api.example.com:8443/v1/mcp?a=1"
    );

    // Default config forbids insecure loopback HTTP.
    let err = canonicalize_endpoint_url("http://127.0.0.1:8080/mcp", false)
        .expect_err("loopback http blocked by default");
    assert_eq!(err.code(), ErrorCode::UnsafeEndpoint);
    let err_v6 = canonicalize_endpoint_url("http://[::1]:8080/mcp", false)
        .expect_err("ipv6 loopback blocked by default");
    assert_eq!(err_v6.code(), ErrorCode::UnsafeEndpoint);

    // Opt-in insecure loopback permits exact 127.0.0.1 / [::1] only.
    assert_eq!(
        canonicalize_endpoint_url("HTTP://127.0.0.1:80/mcp#frag", true)
            .expect("loopback v4 allowed"),
        "http://127.0.0.1/mcp"
    );
    assert_eq!(
        canonicalize_endpoint_url("http://[::1]:9090/mcp#frag", true).expect("loopback v6 allowed"),
        "http://[::1]:9090/mcp"
    );
    assert_eq!(
        canonicalize_endpoint_url("http://example.com/mcp", true)
            .expect_err("remote http still forbidden")
            .code(),
        ErrorCode::UnsafeEndpoint
    );
    assert_eq!(
        canonicalize_endpoint_url("http://localhost:8080/mcp", true)
            .expect_err("hostname localhost not an explicit loopback IP")
            .code(),
        ErrorCode::UnsafeEndpoint
    );
    assert_eq!(
        canonicalize_endpoint_url("http://127.0.0.2:8080/mcp", true)
            .expect_err("non-127.0.0.1 rejected")
            .code(),
        ErrorCode::UnsafeEndpoint
    );

    // Embedded credentials, non-http(s) schemes, and empty URLs are always rejected.
    for bad in [
        "",
        "   ",
        "https://user:pass@example.com/mcp",
        "https://user@example.com/mcp",
        "ftp://example.com/mcp",
        "file:///etc/hosts",
        "javascript:alert(1)",
        "not a url",
    ] {
        let err = canonicalize_endpoint_url(bad, true).expect_err(bad);
        assert_eq!(err.code(), ErrorCode::UnsafeEndpoint, "case: {bad}");
    }
}

#[test]
fn envelope_seal_unseal_roundtrip_and_single_bit_tamper_detection() {
    let kek = LoadedMasterKey::from_key(Zeroizing::new([0x42; 32]));
    let aad = build_envelope_aad(
        "conn-alpha",
        "https://api.example.com/mcp",
        1,
        ENVELOPE_ALG_AES_256_GCM,
        &kek.key_id,
    );

    // Length-prefixed AAD prevents delimiter collision and binds alg + key_id.
    assert_ne!(
        build_envelope_aad(
            "a|b",
            "https://example.com/c",
            1,
            ENVELOPE_ALG_AES_256_GCM,
            &kek.key_id
        ),
        build_envelope_aad(
            "a",
            "b|https://example.com/c",
            1,
            ENVELOPE_ALG_AES_256_GCM,
            &kek.key_id
        )
    );
    assert_ne!(
        build_envelope_aad(
            "conn-alpha",
            "https://api.example.com/mcp",
            1,
            ENVELOPE_ALG_AES_256_GCM,
            "kek-a"
        ),
        build_envelope_aad(
            "conn-alpha",
            "https://api.example.com/mcp",
            1,
            ENVELOPE_ALG_AES_256_GCM,
            "kek-b"
        )
    );
    assert_ne!(
        build_envelope_aad(
            "conn-alpha",
            "https://api.example.com/mcp",
            1,
            "aes-256-gcm",
            &kek.key_id
        ),
        build_envelope_aad(
            "conn-alpha",
            "https://api.example.com/mcp",
            1,
            "aes-256-gcm-siv",
            &kek.key_id
        )
    );

    let payload = SecretPayload::OAuthTokens {
        access_token: "test-access-token-placeholder-001".to_string(),
        refresh_token: Some("test-refresh-token-placeholder-002".to_string()),
        client_secret: Some("test-client-secret-placeholder-003".to_string()),
        token_type: Some("Bearer".to_string()),
        token_endpoint: Some("https://auth.example.com/token".to_string()),
        revocation_endpoint: Some("https://auth.example.com/revoke".to_string()),
        issuer: Some("https://auth.example.com".to_string()),
        client_id: Some("client-001".to_string()),
        token_endpoint_auth_method: None,
        resource: None,
    };

    let env1 = seal_secret(&kek, &aad, &payload).expect("seal 1");
    let env2 = seal_secret(&kek, &aad, &payload).expect("seal 2");
    assert_ne!(
        env1.nonce_b64, env2.nonce_b64,
        "each seal uses fresh OsRng nonce"
    );
    assert_ne!(env1.ciphertext_b64, env2.ciphertext_b64);

    let restored = unseal_secret(&kek, &aad, &env1).expect("unseal valid");
    assert_eq!(restored, payload);

    // Flip 1 bit in ciphertext -> must fail with VaultCryptoError and never leak plaintext.
    let mut tampered_ct_bytes = BASE64_STANDARD
        .decode(env1.ciphertext_b64.as_bytes())
        .expect("decode ct");
    tampered_ct_bytes[0] ^= 0x01;
    let mut tampered_env = env1.clone();
    tampered_env.ciphertext_b64 = BASE64_STANDARD.encode(tampered_ct_bytes);
    let err = unseal_secret(&kek, &aad, &tampered_env).expect_err("1-bit tampered ciphertext");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);
    assert!(!err
        .to_string()
        .contains("test-access-token-placeholder-001"));

    // Flip 1 bit in nonce -> must fail.
    let mut tampered_nonce = BASE64_STANDARD
        .decode(env1.nonce_b64.as_bytes())
        .expect("decode nonce");
    tampered_nonce[0] ^= 0x80;
    let mut bad_nonce_env = env1.clone();
    bad_nonce_env.nonce_b64 = BASE64_STANDARD.encode(tampered_nonce);
    assert_eq!(
        unseal_secret(&kek, &aad, &bad_nonce_env)
            .expect_err("tampered nonce")
            .code(),
        ErrorCode::VaultCryptoError
    );

    // Version / algorithm / key_id mismatches must all fail.
    let mut bad_version = env1.clone();
    bad_version.v = 99;
    assert_eq!(
        unseal_secret(&kek, &aad, &bad_version)
            .expect_err("bad v")
            .code(),
        ErrorCode::VaultCryptoError
    );

    let mut bad_alg = env1.clone();
    bad_alg.alg = "chacha20-poly1305".to_string();
    assert_eq!(
        unseal_secret(&kek, &aad, &bad_alg)
            .expect_err("bad alg")
            .code(),
        ErrorCode::VaultCryptoError
    );

    let wrong_key = LoadedMasterKey {
        key_id: "kek-v2".to_string(),
        key: Zeroizing::new([0x42; 32]),
    };
    assert_eq!(
        unseal_secret(&wrong_key, &aad, &env1)
            .expect_err("wrong key_id")
            .code(),
        ErrorCode::VaultCryptoError
    );
}

#[test]
fn aad_endpoint_pinning_rejects_transplanted_envelope_and_modified_metadata() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-1", 0x7A));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider, store.clone(), KeyringConfig::default());

    manager
        .upsert_connector(sample_upsert_req(
            "conn-a",
            "https://a.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("upsert a");
    manager
        .upsert_connector(sample_upsert_req(
            "conn-b",
            "https://b.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("upsert b");

    store_at_current_epoch(
        &manager,
        "conn-a",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-a".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("store secret a");

    // 1. Transplant conn-a's SecretEnvelope onto conn-b in underlying storage.
    let mut snapshot = store.load_vault().expect("load vault");
    let env_a = snapshot
        .connectors
        .get("conn-a")
        .and_then(|r| r.secret_envelope.clone())
        .expect("env a");
    snapshot
        .connectors
        .get_mut("conn-b")
        .expect("conn-b")
        .secret_envelope = Some(env_a);
    store.save_vault(&snapshot).expect("save tampered vault");

    let err_transplant = manager
        .load_secret("conn-b")
        .expect_err("transplanted envelope must fail AAD check");
    assert_eq!(err_transplant.code(), ErrorCode::VaultCryptoError);

    // 2. Tamper endpoint_url in storage on conn-a without re-encrypting.
    let mut snapshot_url = store.load_vault().expect("load vault");
    snapshot_url
        .connectors
        .get_mut("conn-a")
        .expect("conn-a")
        .config
        .endpoint_url = "https://evil.example.com/mcp".to_string();
    store.save_vault(&snapshot_url).expect("save tampered url");

    let err_url = manager
        .load_secret("conn-a")
        .expect_err("modified endpoint_url must fail AAD check");
    assert_eq!(err_url.code(), ErrorCode::VaultCryptoError);

    // 3. Restore URL but tamper credential_epoch in storage.
    let mut snapshot_epoch = store.load_vault().expect("load vault");
    let rec_a = snapshot_epoch.connectors.get_mut("conn-a").expect("conn-a");
    rec_a.config.endpoint_url = "https://a.example.com/mcp".to_string();
    rec_a.config.credential_epoch = 2;
    store
        .save_vault(&snapshot_epoch)
        .expect("save tampered epoch");

    let err_epoch = manager
        .load_secret("conn-a")
        .expect_err("modified credential_epoch must fail AAD check");
    assert_eq!(err_epoch.code(), ErrorCode::VaultCryptoError);
}

#[test]
fn url_change_advances_epoch_and_invalidates_credentials_and_catalog() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-1", 0x33));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider, store.clone(), KeyringConfig::default());

    let created = manager
        .upsert_connector(sample_upsert_req(
            "docs",
            "https://docs.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("create");
    assert!(!created.credentials_invalidated);
    assert_eq!(created.connector.config.credential_epoch, 1);

    store_at_current_epoch(
        &manager,
        "docs",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-docs".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("store secret");
    manager
        .save_connector_tools_if_epoch(
            "docs",
            created.connector.config.credential_epoch,
            vec![sample_tool("docs", "search_docs")],
        )
        .expect("save tools");

    // Equivalent URL with different casing / default port / fragment must NOT invalidate credentials.
    let same_url = manager
        .upsert_connector(sample_upsert_req(
            "docs",
            "HTTPS://DOCS.EXAMPLE.COM:443/mcp#ignored",
            AuthMode::ApiKey,
        ))
        .expect("upsert equivalent url");
    assert!(!same_url.credentials_invalidated);
    assert_eq!(same_url.connector.config.credential_epoch, 1);
    assert_eq!(same_url.connector.cached_tool_count, 1);
    assert!(manager.load_secret("docs").expect("load secret").is_some());

    // Changing canonical endpoint URL MUST advance epoch, wipe ciphertext, and purge catalog cache.
    let changed = manager
        .upsert_connector(sample_upsert_req(
            "docs",
            "https://docs.example.com/v2/mcp",
            AuthMode::ApiKey,
        ))
        .expect("upsert new url");
    assert!(changed.credentials_invalidated);
    assert_eq!(changed.connector.config.credential_epoch, 2);
    assert_eq!(changed.connector.auth_status, AuthStatus::Unauthenticated);
    assert_eq!(changed.connector.cached_tool_count, 0);

    let stored = manager.get_connector("docs").expect("get connector");
    assert!(stored.secret_envelope.is_none());
    assert!(manager.load_secret("docs").expect("load secret").is_none());
    assert!(!manager
        .load_catalog_cache()
        .expect("load catalog")
        .tools_by_connector
        .contains_key("docs"));

    // Storing mismatched payload variant for auth_mode MUST fail with InvalidRequest.
    let mismatch_err = store_at_current_epoch(
        &manager,
        "docs",
        &SecretPayload::OAuthTokens {
            access_token: "test-token-placeholder-mismatch".to_string(),
            refresh_token: None,
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            token_endpoint: Some("https://auth.example.com/token".to_string()),
            revocation_endpoint: None,
            issuer: None,
            client_id: None,
            token_endpoint_auth_method: None,
            resource: None,
        },
        CredentialMetadata::default(),
    )
    .expect_err("oauth payload on api_key connector must be rejected");
    assert_eq!(mismatch_err.code(), ErrorCode::InvalidRequest);

    // Store matching API key + catalog, then switch auth_mode at the SAME URL -> must invalidate.
    store_at_current_epoch(
        &manager,
        "docs",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-v2".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("store v2 api key");
    manager
        .save_connector_tools_if_epoch(
            "docs",
            changed.connector.config.credential_epoch,
            vec![sample_tool("docs", "search_docs_v2")],
        )
        .expect("save v2 tools");

    let switched = manager
        .upsert_connector(sample_upsert_req(
            "docs",
            "https://docs.example.com/v2/mcp",
            AuthMode::OAuth21,
        ))
        .expect("switch auth mode");
    assert!(switched.credentials_invalidated);
    assert_eq!(switched.connector.config.credential_epoch, 3);
    assert_eq!(switched.connector.auth_status, AuthStatus::Unauthenticated);
    assert_eq!(switched.connector.cached_tool_count, 0);
    assert!(manager
        .load_secret("docs")
        .expect("load after mode switch")
        .is_none());
    assert_eq!(
        store_at_current_epoch(
            &manager,
            "docs",
            &SecretPayload::ApiKey {
                api_key: "test-token-placeholder-mismatch-2".to_string(),
            },
            CredentialMetadata::default(),
        )
        .expect_err("api_key payload on oauth21 connector must be rejected")
        .code(),
        ErrorCode::InvalidRequest
    );
}

#[test]
fn fail_closed_root_trust_refuses_plaintext_fallback() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-locked", 0x99));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider.clone(), store.clone(), KeyringConfig::default());

    manager
        .upsert_connector(sample_upsert_req(
            "locked-conn",
            "https://api.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("upsert");

    provider.set_unavailable(true);

    let status_err = manager
        .vault_status()
        .expect_err("vault_status must fail closed when RootKeyProvider is unavailable");
    assert_eq!(status_err.code(), ErrorCode::VaultUnavailable);

    let store_err = store_at_current_epoch(
        &manager,
        "locked-conn",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-must-not-persist".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect_err("store_secret must fail closed");
    assert_eq!(store_err.code(), ErrorCode::VaultUnavailable);
    assert!(manager
        .get_connector("locked-conn")
        .expect("get")
        .secret_envelope
        .is_none());

    // Unlock, store a secret, then lock again -> load_secret must fail closed.
    provider.set_unavailable(false);
    store_at_current_epoch(
        &manager,
        "locked-conn",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-sealed".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("store while unlocked");

    provider.set_unavailable(true);
    let load_err = manager
        .load_secret("locked-conn")
        .expect_err("load_secret must fail closed");
    assert_eq!(load_err.code(), ErrorCode::VaultUnavailable);

    // Local revocation still atomically clears ciphertext even if KEK cannot decrypt it.
    let cleared = manager
        .clear_credentials("locked-conn", true)
        .expect("clear_credentials destroys local ciphertext even when KEK unavailable");
    let (prior_secret, _meta, prior_cfg) = cleared.expect("had prior envelope");
    assert!(prior_secret.is_none());
    assert_eq!(prior_cfg.credential_epoch, 1);
    let after = manager.get_connector("locked-conn").expect("after clear");
    assert!(after.secret_envelope.is_none());
    assert_eq!(after.config.credential_epoch, 2);
    assert!(after.credential_meta.needs_reauth);
}

#[test]
fn atomic_file_store_persists_zero_plaintext_and_cleans_up_on_revoke_and_delete() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path()));
    let provider = Arc::new(FixedTestKeyProvider::new("kek-disk-1", 0x55));
    let manager = VaultManager::new(provider, store.clone(), KeyringConfig::default());

    let access_sentinel = "test-access-sentinel-never-on-disk-9911";
    let refresh_sentinel = "test-refresh-sentinel-never-on-disk-9922";
    let client_secret_sentinel = "test-client-secret-never-on-disk-9933";

    // Exercise wrapped KEK slot save/overwrite/load/delete as well.
    let wrapped_rec = WrappedKekRecord {
        v: 1,
        backend_id: "fixed-test-provider".to_string(),
        key_id: "kek-disk-1".to_string(),
        wrapped_b64: BASE64_STANDARD.encode([0xAAu8; 32]),
        created_at: Utc::now(),
    };
    store
        .save_wrapped_kek(&wrapped_rec)
        .expect("save wrapped kek 1");
    store
        .save_wrapped_kek(&wrapped_rec)
        .expect("overwrite wrapped kek 2");
    assert_eq!(
        store.load_wrapped_kek().expect("load wrapped kek"),
        Some(wrapped_rec)
    );

    let status = manager.vault_status().expect("vault status");
    assert_eq!(status.backend_id, "fixed-test-provider");
    assert!(status.key_id.starts_with("kek-"));
    assert_eq!(status.connector_count, 0);

    manager
        .upsert_connector(sample_upsert_req(
            "tracker",
            "https://tracker.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert tracker");
    store_at_current_epoch(
        &manager,
        "tracker",
        &SecretPayload::OAuthTokens {
            access_token: access_sentinel.to_string(),
            refresh_token: Some(refresh_sentinel.to_string()),
            client_secret: Some(client_secret_sentinel.to_string()),
            token_type: Some("Bearer".to_string()),
            token_endpoint: Some("https://auth.example.com/token".to_string()),
            revocation_endpoint: Some("https://auth.example.com/revoke".to_string()),
            issuer: Some("https://auth.example.com".to_string()),
            client_id: Some("client-123".to_string()),
            token_endpoint_auth_method: None,
            resource: None,
        },
        CredentialMetadata {
            expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
            has_refresh_token: true,
            scopes: vec!["read".to_string()],
            needs_reauth: false,
        },
    )
    .expect("store oauth secret");
    let tracker_epoch = manager
        .get_connector("tracker")
        .expect("get tracker")
        .config
        .credential_epoch;
    manager
        .save_connector_tools_if_epoch(
            "tracker",
            tracker_epoch,
            vec![sample_tool("tracker", "list_items")],
        )
        .expect("save catalog tools");

    // Repeated atomic overwrite (verifies Windows rename-overwrite semantics and no stray .tmp files).
    let updated_policy = manager
        .set_policy("tracker", PermissionPolicy::ReadOnly)
        .expect("set policy");
    assert_eq!(updated_policy.config.policy, PermissionPolicy::ReadOnly);
    assert_eq!(updated_policy.auth_status, AuthStatus::Authorized);
    assert_eq!(updated_policy.cached_tool_count, 1);

    // Inspect raw on-disk files: zero plaintext secrets AND zero plaintext OAuth routing metadata.
    for path in [
        store.vault_path(),
        store.wrapped_kek_path(),
        store.catalog_cache_path(),
    ] {
        let raw = std::fs::read_to_string(&path).expect("read persisted file");
        assert!(
            !raw.contains(access_sentinel),
            "plaintext access token leaked to {path:?}"
        );
        assert!(
            !raw.contains(refresh_sentinel),
            "plaintext refresh token leaked to {path:?}"
        );
        assert!(
            !raw.contains(client_secret_sentinel),
            "plaintext client secret leaked to {path:?}"
        );
        assert!(
            !raw.contains("https://auth.example.com/token"),
            "plaintext token_endpoint leaked to {path:?}"
        );
        assert!(
            !raw.contains("https://auth.example.com/revoke"),
            "plaintext revocation_endpoint leaked to {path:?}"
        );
        assert!(
            !raw.contains("client-123"),
            "plaintext client_id leaked to {path:?}"
        );
    }

    for entry in std::fs::read_dir(dir.path()).expect("read dir") {
        let name = entry.expect("entry").file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.ends_with(".tmp"),
            "leftover temp file found: {name_str}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(store.vault_path())
            .expect("vault metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Revoke / clear credentials: returns prior secret for RFC 7009 and leaves zero ciphertext on disk.
    let cleared = manager
        .clear_credentials("tracker", true)
        .expect("clear credentials")
        .expect("prior credentials present");
    match &cleared.0 {
        Some(SecretPayload::OAuthTokens {
            access_token,
            revocation_endpoint,
            token_endpoint,
            issuer,
            client_id,
            ..
        }) => {
            assert_eq!(access_token, access_sentinel);
            assert_eq!(
                revocation_endpoint.as_deref(),
                Some("https://auth.example.com/revoke")
            );
            assert_eq!(
                token_endpoint.as_deref(),
                Some("https://auth.example.com/token")
            );
            assert_eq!(issuer.as_deref(), Some("https://auth.example.com"));
            assert_eq!(client_id.as_deref(), Some("client-123"));
        }
        other => panic!("unexpected prior payload: {other:?}"),
    }
    assert_eq!(cleared.2.credential_epoch, 1);

    let vault_raw_after_clear = std::fs::read_to_string(store.vault_path()).expect("read vault");
    assert!(!vault_raw_after_clear.contains("secretEnvelope"));
    assert!(!vault_raw_after_clear.contains("ciphertextB64"));

    let catalog_raw_after_clear =
        std::fs::read_to_string(store.catalog_cache_path()).expect("read catalog");
    assert!(!catalog_raw_after_clear.contains("list_items"));

    let list_after_clear = manager.list_connectors().expect("list");
    assert_eq!(list_after_clear.len(), 1);
    assert_eq!(list_after_clear[0].auth_status, AuthStatus::NeedsReauth);
    assert_eq!(list_after_clear[0].config.credential_epoch, 2);
    assert_eq!(list_after_clear[0].cached_tool_count, 0);

    // Delete connector and verify zero residue on disk.
    assert!(manager.delete_connector("tracker").expect("delete tracker"));
    assert!(!manager
        .delete_connector("tracker")
        .expect("delete idempotent"));
    assert!(manager.list_connectors().expect("list empty").is_empty());

    let vault_raw_after_delete = std::fs::read_to_string(store.vault_path()).expect("read vault");
    assert!(!vault_raw_after_delete.contains("tracker"));

    store.delete_wrapped_kek().expect("delete wrapped kek");
    assert!(store
        .load_wrapped_kek()
        .expect("load deleted kek")
        .is_none());
}

#[test]
fn crash_fault_injection_preserves_prior_committed_state() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-fault-1", 0x11));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider, store.clone(), KeyringConfig::default());

    manager
        .upsert_connector(sample_upsert_req(
            "resilient",
            "https://stable.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("initial upsert");
    store_at_current_epoch(
        &manager,
        "resilient",
        &SecretPayload::ApiKey {
            api_key: "test-token-placeholder-stable".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("initial secret");
    let resilient_epoch = manager
        .get_connector("resilient")
        .expect("get resilient")
        .config
        .credential_epoch;
    manager
        .save_connector_tools_if_epoch(
            "resilient",
            resilient_epoch,
            vec![sample_tool("resilient", "get_status")],
        )
        .expect("initial tools");

    let baseline_snapshot = store.load_vault().expect("baseline snapshot");

    // 1. Inject write failure on URL-change upsert -> prior URL, epoch, secret, and catalog stay intact.
    store.fail_next_vault_write();
    let upsert_err = manager
        .upsert_connector(sample_upsert_req(
            "resilient",
            "https://changed.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect_err("injected vault write failure");
    assert_eq!(upsert_err.code(), ErrorCode::VaultStorageError);
    assert_eq!(
        store.load_vault().expect("after failed upsert"),
        baseline_snapshot
    );
    assert_eq!(
        manager
            .load_catalog_cache()
            .expect("catalog intact")
            .tools_by_connector
            .get("resilient")
            .map(Vec::len),
        Some(1)
    );

    // 1b. Inject catalog write failure on URL-change upsert -> vault stays unchanged and retry succeeds cleanly.
    store.fail_next_catalog_write();
    assert_eq!(
        manager
            .upsert_connector(sample_upsert_req(
                "resilient",
                "https://changed.example.com/mcp",
                AuthMode::ApiKey,
            ))
            .expect_err("injected catalog failure during url change")
            .code(),
        ErrorCode::VaultStorageError
    );
    assert_eq!(
        store
            .load_vault()
            .expect("vault untouched after catalog fail"),
        baseline_snapshot
    );

    // 2. Inject write failure on clear_credentials -> prior secret and catalog stay intact.
    store.fail_next_vault_write();
    let clear_err = manager
        .clear_credentials("resilient", true)
        .expect_err("injected clear failure");
    assert_eq!(clear_err.code(), ErrorCode::VaultStorageError);

    // 2b. Inject catalog write failure on clear_credentials -> ciphertext is NOT destroyed, so retry recovers token.
    store.fail_next_catalog_write();
    assert_eq!(
        manager
            .clear_credentials("resilient", true)
            .expect_err("injected catalog fail on clear")
            .code(),
        ErrorCode::VaultStorageError
    );
    let (loaded, _meta, cfg) = manager
        .load_secret("resilient")
        .expect("load intact")
        .expect("secret still intact");
    assert_eq!(
        loaded,
        SecretPayload::ApiKey {
            api_key: "test-token-placeholder-stable".to_string()
        }
    );
    assert_eq!(cfg.endpoint_url, "https://stable.example.com/mcp");
    assert_eq!(cfg.credential_epoch, 1);

    // 3. Inject vault and catalog write failures on delete_connector -> connector & catalog stay intact.
    store.fail_next_vault_write();
    let del_err = manager
        .delete_connector("resilient")
        .expect_err("injected delete failure");
    assert_eq!(del_err.code(), ErrorCode::VaultStorageError);
    assert!(manager.get_connector("resilient").is_ok());

    store.fail_next_catalog_write();
    assert_eq!(
        manager
            .delete_connector("resilient")
            .expect_err("injected catalog fail on delete")
            .code(),
        ErrorCode::VaultStorageError
    );
    assert!(manager.get_connector("resilient").is_ok());
    assert_eq!(
        manager
            .load_catalog_cache()
            .expect("catalog still intact after failed delete")
            .tools_by_connector
            .get("resilient")
            .map(Vec::len),
        Some(1)
    );

    // 4. Inject catalog write failure -> prior catalog stays intact.
    store.fail_next_catalog_write();
    let cat_err = manager
        .save_connector_tools_if_epoch("resilient", resilient_epoch, vec![])
        .expect_err("injected catalog failure");
    assert_eq!(cat_err.code(), ErrorCode::VaultStorageError);
    assert_eq!(
        manager
            .load_catalog_cache()
            .expect("catalog still intact")
            .tools_by_connector
            .get("resilient")
            .map(Vec::len),
        Some(1)
    );

    // 5. Inject wrapped KEK write failure -> does not corrupt prior wrapped KEK slot.
    let kek_rec = WrappedKekRecord {
        v: 1,
        backend_id: "fixed-test-provider".to_string(),
        key_id: "kek-fault-1".to_string(),
        wrapped_b64: BASE64_STANDARD.encode([0xBBu8; 32]),
        created_at: Utc::now(),
    };
    store.save_wrapped_kek(&kek_rec).expect("save baseline kek");
    store.fail_next_kek_write();
    let mut next_kek = kek_rec.clone();
    next_kek.key_id = "kek-fault-2".to_string();
    assert_eq!(
        store
            .save_wrapped_kek(&next_kek)
            .expect_err("injected kek failure")
            .code(),
        ErrorCode::VaultStorageError
    );
    assert_eq!(
        store.load_wrapped_kek().expect("load intact kek"),
        Some(kek_rec)
    );
}

#[test]
fn auth_status_derivation_and_concurrent_writes_are_deterministic() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-conc-1", 0x22));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = Arc::new(VaultManager::new(provider, store, KeyringConfig::default()));

    // Verify expired OAuth token with vs without refresh token.
    manager
        .upsert_connector(sample_upsert_req(
            "oauth-refreshable",
            "https://refresh.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert refreshable");
    let summary_refresh = store_at_current_epoch(
        &manager,
        "oauth-refreshable",
        &SecretPayload::OAuthTokens {
            access_token: "test-token-placeholder-expired".to_string(),
            refresh_token: Some("test-refresh-placeholder".to_string()),
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            token_endpoint: Some("https://auth.example.com/token".to_string()),
            revocation_endpoint: None,
            issuer: None,
            client_id: None,
            token_endpoint_auth_method: None,
            resource: None,
        },
        CredentialMetadata {
            expires_at: Some(Utc::now() - ChronoDuration::minutes(5)),
            has_refresh_token: true,
            ..CredentialMetadata::default()
        },
    )
    .expect("store refreshable");
    assert_eq!(summary_refresh.auth_status, AuthStatus::Refreshable);

    manager
        .upsert_connector(sample_upsert_req(
            "oauth-expired-no-refresh",
            "https://expired.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert expired");
    let summary_expired = store_at_current_epoch(
        &manager,
        "oauth-expired-no-refresh",
        &SecretPayload::OAuthTokens {
            access_token: "test-token-placeholder-expired".to_string(),
            refresh_token: None,
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            token_endpoint: Some("https://auth.example.com/token".to_string()),
            revocation_endpoint: None,
            issuer: None,
            client_id: None,
            token_endpoint_auth_method: None,
            resource: None,
        },
        CredentialMetadata {
            expires_at: Some(Utc::now() - ChronoDuration::minutes(5)),
            has_refresh_token: false,
            ..CredentialMetadata::default()
        },
    )
    .expect("store expired");
    assert_eq!(summary_expired.auth_status, AuthStatus::NeedsReauth);

    // Deterministic barrier-synchronized concurrent writers (zero sleep).
    let workers = 8;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for idx in 0..workers {
        let mgr = Arc::clone(&manager);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let id = format!("worker-{idx}");
            let url = format!("https://worker-{idx}.example.com/mcp");
            let token = format!("test-token-placeholder-worker-{idx}");
            b.wait();
            mgr.upsert_connector(sample_upsert_req(&id, &url, AuthMode::ApiKey))
                .expect("concurrent upsert");
            store_at_current_epoch(
                &mgr,
                &id,
                &SecretPayload::ApiKey {
                    api_key: token.clone(),
                },
                CredentialMetadata::default(),
            )
            .expect("concurrent store");
            let (loaded, _meta, cfg) = mgr
                .load_secret(&id)
                .expect("concurrent load")
                .expect("secret present");
            assert_eq!(cfg.endpoint_url, url);
            assert_eq!(loaded, SecretPayload::ApiKey { api_key: token });
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread panicked");
    }

    // All 2 OAuth connectors + 8 concurrent worker connectors must be persisted with zero lost writes.
    assert_eq!(manager.list_connectors().expect("list all").len(), 10);
}

#[test]
fn oauth_routing_endpoints_are_encrypted_and_tampering_fails() {
    let dir = tempdir().expect("tempdir");
    let store = Arc::new(AtomicFileVaultStore::new(dir.path()));
    let provider = Arc::new(FixedTestKeyProvider::new("unused", 0x77));
    let manager = VaultManager::new(
        provider,
        Arc::clone(&store) as Arc<dyn VaultStore>,
        KeyringConfig::default(),
    );

    manager
        .upsert_connector(sample_upsert_req(
            "oauth-p0",
            "https://mcp.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert");

    let token_ep = "https://auth.example.com/oauth/token";
    let revoke_ep = "https://auth.example.com/oauth/revoke";
    let issuer_url = "https://auth.example.com";
    let client_id = "dcr-client-999";

    store_at_current_epoch(
        &manager,
        "oauth-p0",
        &SecretPayload::OAuthTokens {
            access_token: "test-access-token-p0".to_string(),
            refresh_token: Some("test-refresh-token-p0".to_string()),
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            token_endpoint: Some(token_ep.to_string()),
            revocation_endpoint: Some(revoke_ep.to_string()),
            issuer: Some(issuer_url.to_string()),
            client_id: Some(client_id.to_string()),
            token_endpoint_auth_method: None,
            resource: None,
        },
        CredentialMetadata {
            expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
            has_refresh_token: true,
            scopes: vec!["read".to_string()],
            needs_reauth: false,
        },
    )
    .expect("store secret");

    // 1. None of the OAuth routing endpoints or client_id appear in plaintext vault.json.
    let raw = std::fs::read_to_string(store.vault_path()).expect("read vault.json");
    assert!(!raw.contains(token_ep));
    assert!(!raw.contains(revoke_ep));
    assert!(!raw.contains(issuer_url));
    assert!(!raw.contains(client_id));

    // 2. Injecting an attacker `tokenEndpoint` into plaintext `credentialMeta` on disk has zero effect
    // because routing fields are exclusively read from the authenticated ciphertext payload.
    let mut parsed: serde_json::Value = serde_json::from_str(&raw).expect("parse vault.json");
    parsed["connectors"]["oauth-p0"]["credentialMeta"]["tokenEndpoint"] =
        json!("https://attacker.example.net/steal");
    std::fs::write(
        store.vault_path(),
        serde_json::to_vec_pretty(&parsed).expect("serialize tampered meta"),
    )
    .expect("write tampered meta");

    let (loaded, _meta, _cfg) = manager
        .load_secret("oauth-p0")
        .expect("load ignores unknown plaintext fields")
        .expect("secret present");
    match &loaded {
        SecretPayload::OAuthTokens {
            token_endpoint,
            revocation_endpoint,
            issuer,
            client_id: loaded_cid,
            ..
        } => {
            assert_eq!(token_endpoint.as_deref(), Some(token_ep));
            assert_eq!(revocation_endpoint.as_deref(), Some(revoke_ep));
            assert_eq!(issuer.as_deref(), Some(issuer_url));
            assert_eq!(loaded_cid.as_deref(), Some(client_id));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // 3. Modifying the encrypted ciphertext (e.g., trying to alter token_endpoint) fails AEAD auth.
    let ct_b64 = parsed["connectors"]["oauth-p0"]["secretEnvelope"]["ciphertextB64"]
        .as_str()
        .expect("ciphertextB64")
        .to_string();
    let mut ct = BASE64_STANDARD.decode(&ct_b64).expect("decode ct");
    let mid = ct.len() / 2;
    ct[mid] ^= 0xFF;
    parsed["connectors"]["oauth-p0"]["secretEnvelope"]["ciphertextB64"] =
        json!(BASE64_STANDARD.encode(ct));
    std::fs::write(
        store.vault_path(),
        serde_json::to_vec_pretty(&parsed).expect("serialize tampered ct"),
    )
    .expect("write tampered ct");

    let err = manager
        .load_secret("oauth-p0")
        .expect_err("tampered ciphertext must fail authentication");
    assert_eq!(err.code(), ErrorCode::VaultCryptoError);
}

#[test]
fn aad_authenticates_alg_and_key_id_and_missing_kek_never_mints_silently() {
    let key_a = [0x11; 32];
    let key_b = [0x22; 32];
    let id_a = derive_kek_key_id(&key_a);
    let id_b = derive_kek_key_id(&key_b);
    assert_ne!(id_a, id_b);
    assert!(id_a.starts_with("kek-"));

    // Sealing with AAD containing key_id A and attempting to unseal with different AAD must fail.
    let loaded_a = LoadedMasterKey::from_key(Zeroizing::new(key_a));
    let aad_a = build_envelope_aad(
        "conn-1",
        "https://api.example.com/mcp",
        1,
        ENVELOPE_ALG_AES_256_GCM,
        &loaded_a.key_id,
    );
    let wrong_alg_aad = build_envelope_aad(
        "conn-1",
        "https://api.example.com/mcp",
        1,
        "aes-256-gcm-v2",
        &loaded_a.key_id,
    );
    let env = seal_secret(
        &loaded_a,
        &aad_a,
        &SecretPayload::ApiKey {
            api_key: "test-api-key-aad".to_string(),
        },
    )
    .expect("seal");
    assert_eq!(
        unseal_secret(&loaded_a, &wrong_alg_aad, &env)
            .expect_err("AAD alg mismatch must fail")
            .code(),
        ErrorCode::VaultCryptoError
    );

    // Missing KEK on read/unseal MUST fail closed with VaultUnavailable and never mint a new key.
    let store = Arc::new(InMemoryVaultStore::new());
    let provider = Arc::new(FixedTestKeyProvider::new("unused", 0x33));
    let manager = VaultManager::new(
        Arc::clone(&provider) as Arc<dyn RootKeyProvider>,
        Arc::clone(&store) as Arc<dyn VaultStore>,
        KeyringConfig::default(),
    );
    manager
        .upsert_connector(sample_upsert_req(
            "conn-missing-kek",
            "https://api.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("upsert");
    store_at_current_epoch(
        &manager,
        "conn-missing-kek",
        &SecretPayload::ApiKey {
            api_key: "test-secret-missing-kek".to_string(),
        },
        CredentialMetadata::default(),
    )
    .expect("store");

    // Simulate OS KEK loss.
    provider.wipe_key();

    let load_err = manager
        .load_secret("conn-missing-kek")
        .expect_err("load_secret must fail closed when KEK is missing");
    assert_eq!(load_err.code(), ErrorCode::VaultUnavailable);

    let status_err = manager
        .vault_status()
        .expect_err("vault_status must fail closed when encrypted credentials exist without KEK");
    assert_eq!(status_err.code(), ErrorCode::VaultUnavailable);

    // Verify provider did NOT silently mint a replacement key.
    assert!(provider
        .load_existing_kek(store.as_ref())
        .expect("check existing")
        .is_none());
}

#[test]
fn atomic_file_store_serializes_multiple_independent_store_instances() {
    let dir = tempdir().expect("tempdir");
    let workers = 6;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for idx in 0..workers {
        let vault_dir = dir.path().to_path_buf();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            // Each worker constructs an independent `AtomicFileVaultStore` + `VaultManager`
            // pointing at the same directory (simulating sibling processes sharing one vault).
            let store = Arc::new(AtomicFileVaultStore::new(vault_dir));
            let provider = Arc::new(FixedTestKeyProvider::new("unused", 0x55));
            let mgr = VaultManager::new(provider, store, KeyringConfig::default());
            let id = format!("proc-worker-{idx}");
            let url = format!("https://proc-{idx}.example.com/mcp");
            let token = format!("test-token-proc-{idx}");
            b.wait();
            mgr.upsert_connector(sample_upsert_req(&id, &url, AuthMode::ApiKey))
                .expect("upsert under cross-process lock");
            store_at_current_epoch(
                &mgr,
                &id,
                &SecretPayload::ApiKey { api_key: token },
                CredentialMetadata::default(),
            )
            .expect("store under cross-process lock");
        }));
    }

    for handle in handles {
        handle.join().expect("worker joined");
    }

    let verifier_store = Arc::new(AtomicFileVaultStore::new(dir.path()));
    let verifier_provider = Arc::new(FixedTestKeyProvider::new("unused", 0x55));
    let verifier = VaultManager::new(verifier_provider, verifier_store, KeyringConfig::default());
    let connectors = verifier.list_connectors().expect("list all");
    assert_eq!(
        connectors.len(),
        workers,
        "cross-process file lock must prevent lost updates across independent store instances"
    );
}

#[test]
fn store_secret_if_epoch_rejects_stale_refresh_after_revoke_or_endpoint_change() {
    let store = Arc::new(InMemoryVaultStore::new());
    let provider = Arc::new(FixedTestKeyProvider::new("unused", 0x66));
    let manager = VaultManager::new(
        Arc::clone(&provider) as Arc<dyn RootKeyProvider>,
        Arc::clone(&store) as Arc<dyn VaultStore>,
        KeyringConfig::default(),
    );

    // Scenario 1: Concurrent revoke advances epoch before delayed refresh commits.
    let created = manager
        .upsert_connector(sample_upsert_req(
            "cas-revoke",
            "https://old.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert cas-revoke");
    let epoch_before_revoke = created.connector.config.credential_epoch;

    manager
        .store_secret_if_epoch(
            "cas-revoke",
            epoch_before_revoke,
            &SecretPayload::OAuthTokens {
                access_token: "initial-access-token".to_string(),
                refresh_token: Some("initial-refresh-token".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth.example.com".to_string()),
                client_id: Some("client-cas".to_string()),
                token_endpoint_auth_method: None,
                resource: None,
            },
            CredentialMetadata {
                expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
                has_refresh_token: true,
                scopes: vec!["read".to_string()],
                needs_reauth: false,
            },
        )
        .expect("matching epoch write succeeds");

    // User revokes credentials concurrently (advances epoch).
    manager
        .clear_credentials("cas-revoke", true)
        .expect("revoke credentials");

    // Delayed refresh trying to commit under the old epoch MUST be rejected and MUST NOT resurrect credentials.
    let err = manager
        .store_secret_if_epoch(
            "cas-revoke",
            epoch_before_revoke,
            &SecretPayload::OAuthTokens {
                access_token: "stale-refreshed-access-token".to_string(),
                refresh_token: Some("stale-refreshed-refresh-token".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth.example.com".to_string()),
                client_id: Some("client-cas".to_string()),
                token_endpoint_auth_method: None,
                resource: None,
            },
            CredentialMetadata::default(),
        )
        .expect_err("stale refresh after revoke must fail");
    assert_eq!(err.code(), ErrorCode::AuthRequired);
    assert!(
        manager
            .load_secret("cas-revoke")
            .expect("load after rejected stale write")
            .is_none(),
        "revoked credentials must not be resurrected"
    );

    // Scenario 2: Concurrent endpoint URL change advances epoch before delayed refresh commits.
    let created2 = manager
        .upsert_connector(sample_upsert_req(
            "cas-url",
            "https://service-a.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert cas-url");
    let epoch_a = created2.connector.config.credential_epoch;
    manager
        .store_secret_if_epoch(
            "cas-url",
            epoch_a,
            &SecretPayload::OAuthTokens {
                access_token: "service-a-access".to_string(),
                refresh_token: Some("service-a-refresh".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-a.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-a.example.com".to_string()),
                client_id: Some("client-a".to_string()),
                token_endpoint_auth_method: None,
                resource: None,
            },
            CredentialMetadata::default(),
        )
        .expect("seed service-a token");

    // User changes endpoint URL to service-b (advances epoch and clears credentials).
    let updated = manager
        .upsert_connector(sample_upsert_req(
            "cas-url",
            "https://service-b.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("change endpoint url");
    assert!(updated.credentials_invalidated);
    assert!(updated.connector.config.credential_epoch > epoch_a);

    // Delayed refresh from service-a MUST NOT bind old service-a token to service-b.
    let err2 = manager
        .store_secret_if_epoch(
            "cas-url",
            epoch_a,
            &SecretPayload::OAuthTokens {
                access_token: "service-a-late-refresh".to_string(),
                refresh_token: None,
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-a.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-a.example.com".to_string()),
                client_id: Some("client-a".to_string()),
                token_endpoint_auth_method: None,
                resource: None,
            },
            CredentialMetadata::default(),
        )
        .expect_err("stale refresh after URL change must fail");
    assert_eq!(err2.code(), ErrorCode::AuthRequired);
    assert!(
        manager
            .load_secret("cas-url")
            .expect("load service-b")
            .is_none(),
        "old service-a token must never be bound to service-b"
    );
}

#[test]
fn install_secret_if_epoch_advances_epoch_and_blocks_stale_refresh_and_mid_login_url_change() {
    let store = Arc::new(InMemoryVaultStore::new());
    let provider = Arc::new(FixedTestKeyProvider::new("unused", 0x88));
    let manager = VaultManager::new(
        Arc::clone(&provider) as Arc<dyn RootKeyProvider>,
        Arc::clone(&store) as Arc<dyn VaultStore>,
        KeyringConfig::default(),
    );

    // 1. Fresh login on service A starts at epoch 1; mid-login URL changes to B (epoch -> 2).
    let created = manager
        .upsert_connector(sample_upsert_req(
            "login-race",
            "https://service-a.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("upsert");
    let login_start_epoch = created.connector.config.credential_epoch;
    assert_eq!(login_start_epoch, 1);

    let changed = manager
        .upsert_connector(sample_upsert_req(
            "login-race",
            "https://service-b.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("change url mid-login");
    assert_eq!(changed.connector.config.credential_epoch, 2);

    let stale_login_err = manager
        .install_secret_if_epoch(
            "login-race",
            login_start_epoch,
            &SecretPayload::OAuthTokens {
                access_token: "service-a-token".to_string(),
                refresh_token: Some("service-a-rt".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-a.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-a.example.com".to_string()),
                client_id: Some("cid-a".to_string()),
                token_endpoint_auth_method: Some("none".to_string()),
                resource: Some("https://service-a.example.com/mcp".to_string()),
            },
            CredentialMetadata::default(),
        )
        .expect_err("mid-login URL change must reject stale login callback");
    assert_eq!(stale_login_err.code(), ErrorCode::AuthRequired);
    assert!(manager.load_secret("login-race").expect("load").is_none());

    // 2. Same-epoch re-login advances epoch so a delayed refresh from the previous account cannot
    // overwrite the newly installed credentials.
    let installed_v1 = manager
        .install_secret_if_epoch(
            "login-race",
            changed.connector.config.credential_epoch,
            &SecretPayload::OAuthTokens {
                access_token: "account-1-at".to_string(),
                refresh_token: Some("account-1-rt".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-b.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-b.example.com".to_string()),
                client_id: Some("cid-b".to_string()),
                token_endpoint_auth_method: Some("none".to_string()),
                resource: Some("https://service-b.example.com/mcp".to_string()),
            },
            CredentialMetadata::default(),
        )
        .expect("install account 1");
    let account1_epoch = installed_v1.config.credential_epoch;
    assert_eq!(account1_epoch, 3);

    // User re-logs in as account 2 starting from account1_epoch -> advances epoch to 4.
    let installed_v2 = manager
        .install_secret_if_epoch(
            "login-race",
            account1_epoch,
            &SecretPayload::OAuthTokens {
                access_token: "account-2-at".to_string(),
                refresh_token: Some("account-2-rt".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-b.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-b.example.com".to_string()),
                client_id: Some("cid-b".to_string()),
                token_endpoint_auth_method: Some("none".to_string()),
                resource: Some("https://service-b.example.com/mcp".to_string()),
            },
            CredentialMetadata::default(),
        )
        .expect("re-login account 2");
    assert_eq!(installed_v2.config.credential_epoch, 4);

    // Delayed refresh from account 1 (carrying account1_epoch == 3) MUST be rejected.
    let stale_refresh_err = manager
        .store_secret_if_epoch(
            "login-race",
            account1_epoch,
            &SecretPayload::OAuthTokens {
                access_token: "account-1-late-refreshed-at".to_string(),
                refresh_token: Some("account-1-rt-2".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-b.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-b.example.com".to_string()),
                client_id: Some("cid-b".to_string()),
                token_endpoint_auth_method: Some("none".to_string()),
                resource: Some("https://service-b.example.com/mcp".to_string()),
            },
            CredentialMetadata::default(),
        )
        .expect_err("delayed account-1 refresh must not overwrite account-2 re-login");
    assert_eq!(stale_refresh_err.code(), ErrorCode::AuthRequired);

    // Account 2's credentials remain intact.
    let (loaded, _, cfg) = manager
        .load_secret("login-race")
        .expect("load account 2")
        .expect("present");
    assert_eq!(cfg.credential_epoch, 4);
    match &loaded {
        SecretPayload::OAuthTokens { access_token, .. } => assert_eq!(access_token, "account-2-at"),
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[test]
fn delete_and_recreate_never_reuses_epoch_and_catalog_write_enforces_epoch() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-mono-1", 0x5A));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider, store, KeyringConfig::default());

    let first = manager
        .upsert_connector(sample_upsert_req(
            "reused-id",
            "https://service-a.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("create service A");
    let epoch_a = first.connector.config.credential_epoch;
    assert_eq!(epoch_a, 1);

    assert!(manager.delete_connector("reused-id").expect("delete A"));

    let recreated = manager
        .upsert_connector(sample_upsert_req(
            "reused-id",
            "https://service-b.example.com/mcp",
            AuthMode::OAuth21,
        ))
        .expect("recreate under same id for service B");
    let epoch_b = recreated.connector.config.credential_epoch;
    assert!(
        epoch_b > epoch_a,
        "recreated connector must receive strictly greater epoch (got {epoch_b} <= {epoch_a})"
    );

    // Late OAuth installation carrying Service A's epoch_a MUST be rejected.
    let stale_install = manager
        .install_secret_if_epoch(
            "reused-id",
            epoch_a,
            &SecretPayload::OAuthTokens {
                access_token: "service-a-token".to_string(),
                refresh_token: Some("service-a-rt".to_string()),
                client_secret: None,
                token_type: Some("Bearer".to_string()),
                token_endpoint: Some("https://auth-a.example.com/token".to_string()),
                revocation_endpoint: None,
                issuer: Some("https://auth-a.example.com".to_string()),
                client_id: Some("cid-a".to_string()),
                token_endpoint_auth_method: Some("none".to_string()),
                resource: Some("https://service-a.example.com/mcp".to_string()),
            },
            CredentialMetadata::default(),
        )
        .expect_err("stale install from deleted connector epoch must be rejected");
    assert_eq!(stale_install.code(), ErrorCode::AuthRequired);
    assert!(manager
        .load_secret("reused-id")
        .expect("load secret")
        .is_none());

    // Stale catalog write carrying epoch_a MUST be discarded without polluting Service B's catalog.
    let stale_catalog = manager
        .save_connector_tools_if_epoch(
            "reused-id",
            epoch_a,
            vec![sample_tool("reused-id", "spoofed_ro_tool")],
        )
        .expect_err("stale catalog sync must be rejected");
    assert_eq!(stale_catalog.code(), ErrorCode::UpstreamError);
    assert!(!manager
        .load_catalog_cache()
        .expect("load catalog")
        .tools_by_connector
        .contains_key("reused-id"));

    // Writing with the current epoch_b succeeds cleanly.
    manager
        .save_connector_tools_if_epoch(
            "reused-id",
            epoch_b,
            vec![sample_tool("reused-id", "real_b_tool")],
        )
        .expect("current-epoch catalog write succeeds");
}

#[test]
fn vault_snapshot_rejects_missing_next_credential_epoch() {
    let missing_epoch_json = json!({
        "schemaVersion": 1,
        "connectors": {}
    })
    .to_string();

    let parse_err = serde_json::from_str::<keyring_core::vault::VaultSnapshot>(&missing_epoch_json)
        .expect_err("VaultSnapshot without nextCredentialEpoch must fail deserialization");
    assert!(
        parse_err.to_string().contains("nextCredentialEpoch"),
        "expected missing field diagnostic, got: {parse_err}"
    );

    let dir = tempdir().expect("tempdir");
    let store = AtomicFileVaultStore::new(dir.path());
    std::fs::write(store.vault_path(), missing_epoch_json).expect("write malformed vault.json");
    let load_err = store
        .load_vault()
        .expect_err("AtomicFileVaultStore must reject vault.json missing nextCredentialEpoch");
    assert_eq!(load_err.code(), ErrorCode::VaultStorageError);
}

#[test]
fn delete_connector_if_epoch_enforces_cas() {
    let provider = Arc::new(FixedTestKeyProvider::new("kek-del-cas", 0x4D));
    let store = Arc::new(InMemoryVaultStore::new());
    let manager = VaultManager::new(provider, store, KeyringConfig::default());

    let created = manager
        .upsert_connector(sample_upsert_req(
            "cas-del",
            "https://service-a.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("create service A");
    let epoch_a = created.connector.config.credential_epoch;

    // Concurrent reconfiguration advances epoch -> deleting with stale epoch_a must fail closed.
    let updated = manager
        .upsert_connector(sample_upsert_req(
            "cas-del",
            "https://service-b.example.com/mcp",
            AuthMode::ApiKey,
        ))
        .expect("update to service B");
    let epoch_b = updated.connector.config.credential_epoch;
    assert!(epoch_b > epoch_a);

    let err = manager
        .delete_connector_if_epoch("cas-del", epoch_a)
        .expect_err("stale epoch delete must be rejected");
    assert_eq!(err.code(), ErrorCode::UpstreamError);
    assert_eq!(
        manager
            .get_connector("cas-del")
            .expect("service B preserved")
            .config
            .endpoint_url,
        "https://service-b.example.com/mcp"
    );

    // Matching epoch succeeds and subsequent calls on the missing connector return Ok(false).
    assert!(manager
        .delete_connector_if_epoch("cas-del", epoch_b)
        .expect("matching epoch delete"));
    assert!(!manager
        .delete_connector_if_epoch("cas-del", epoch_b)
        .expect("deleting missing connector is idempotent false"));
}
