//! Connector vault coordinator combining [`RootKeyProvider`], [`VaultStore`], and AES-256-GCM AAD
//! envelopes under cross-process synchronized state transitions.
//!
//! Origin: `ADR 0001` Section 2 & `PLG-7` connector CRUD contract.
//! Purpose / invariant:
//! - Fail-closed root trust: read/unseal paths NEVER silently create a replacement KEK if the
//!   existing KEK is missing (`VaultUnavailable`).
//! - Endpoint URL canonicalization and automatic epoch advancement + credential/catalog
//!   invalidation whenever an existing connector's canonical endpoint URL or auth mode changes.
//! - Full header + context AAD binding (`v1`, `alg`, `key_id`, `connector_id`, `endpoint_url`, `epoch`).
//! - Cross-process exclusive transaction locking via [`VaultStore::lock_exclusive`].

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::config::KeyringConfig;
use crate::error::{KeyringError, KeyringResult};
use crate::protocol::{
    AuthMode, AuthStatus, ConnectorConfig, ConnectorSummary, PermissionPolicy, ToolDescriptor,
    UpsertConnectorRequest, UpsertConnectorResult, VaultStatus,
};
use crate::vault::envelope::{
    build_envelope_aad, canonicalize_endpoint_url, seal_secret, unseal_secret,
    ENVELOPE_ALG_AES_256_GCM,
};
use crate::vault::traits::{
    CatalogCacheSnapshot, CredentialMetadata, LoadedMasterKey, RootKeyProvider, SecretPayload,
    StoredConnectorRecord, VaultLockGuard, VaultSnapshot, VaultStore,
};

/// Initial `credential_epoch` assigned to newly created connectors.
const INITIAL_CREDENTIAL_EPOCH: u64 = 1;

/// Synchronized manager coordinating connector metadata, AAD-bound credential envelopes, and
/// per-connector tool catalog caches.
pub struct VaultManager {
    root_key_provider: Arc<dyn RootKeyProvider>,
    store: Arc<dyn VaultStore>,
    config: KeyringConfig,
}

impl std::fmt::Debug for VaultManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultManager")
            .field("backend_id", &self.root_key_provider.backend_id())
            .field("security_level", &self.root_key_provider.security_level())
            .field(
                "allow_insecure_loopback",
                &self.config.allow_insecure_loopback,
            )
            .finish()
    }
}

impl VaultManager {
    /// Creates a new [`VaultManager`] over the given root key provider, persistence store, and config.
    pub fn new(
        root_key_provider: Arc<dyn RootKeyProvider>,
        store: Arc<dyn VaultStore>,
        config: KeyringConfig,
    ) -> Self {
        Self {
            root_key_provider,
            store,
            config,
        }
    }

    /// Returns the runtime [`KeyringConfig`] bound to this manager.
    pub fn config(&self) -> &KeyringConfig {
        &self.config
    }

    /// Verifies fail-closed root trust and returns [`VaultStatus`].
    ///
    /// If encrypted credentials already exist in the vault but the KEK is missing, this fails
    /// closed with [`KeyringError::VaultUnavailable`] rather than silently creating a replacement KEK.
    pub fn vault_status(&self) -> KeyringResult<VaultStatus> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        let kek = self.load_or_init_kek_safely(&snapshot)?;
        Ok(VaultStatus {
            backend_id: self.root_key_provider.backend_id().to_string(),
            security_level: self.root_key_provider.security_level(),
            key_id: kek.key_id,
            connector_count: snapshot.connectors.len(),
        })
    }

    /// Lists all configured connectors as secret-free [`ConnectorSummary`] records.
    pub fn list_connectors(&self) -> KeyringResult<Vec<ConnectorSummary>> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        let catalog = self.store.load_catalog_cache()?;
        let now = Utc::now();

        Ok(snapshot
            .connectors
            .values()
            .map(|record| build_connector_summary(record, &catalog, now))
            .collect())
    }

    /// Returns the stored record (config + ciphertext envelope + metadata) for `id`.
    pub fn get_connector(&self, id: &str) -> KeyringResult<StoredConnectorRecord> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        snapshot
            .connectors
            .get(id)
            .cloned()
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))
    }

    /// Inserts or updates a connector definition after canonicalizing its endpoint URL.
    ///
    /// When updating an existing connector whose canonical `endpoint_url` or `auth_mode` changes,
    /// this method advances `credential_epoch += 1`, clears `secret_envelope` and `credential_meta`,
    /// clears the connector's cached tool catalog, and returns `credentials_invalidated: true`.
    pub fn upsert_connector(
        &self,
        req: UpsertConnectorRequest,
    ) -> KeyringResult<UpsertConnectorResult> {
        validate_upsert_request(&req)?;
        let canonical_url =
            canonicalize_endpoint_url(&req.endpoint_url, self.config.allow_insecure_loopback)?;

        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let now = Utc::now();

        let (
            created_at,
            credential_epoch,
            secret_envelope,
            credential_meta,
            credentials_invalidated,
            is_new,
        ) = if let Some(existing) = snapshot.connectors.get(&req.id) {
            let invalidated = existing.config.endpoint_url != canonical_url
                || existing.config.auth_mode != req.auth_mode;
            let next_epoch = if invalidated {
                existing
                    .config
                    .credential_epoch
                    .checked_add(1)
                    .ok_or_else(|| {
                        KeyringError::VaultStorage("credential_epoch overflow".to_string())
                    })?
            } else {
                existing.config.credential_epoch
            };
            let (envelope, meta) = if invalidated {
                (None, CredentialMetadata::default())
            } else {
                (
                    existing.secret_envelope.clone(),
                    existing.credential_meta.clone(),
                )
            };
            (
                existing.config.created_at,
                next_epoch,
                envelope,
                meta,
                invalidated,
                false,
            )
        } else {
            (
                now,
                INITIAL_CREDENTIAL_EPOCH,
                None,
                CredentialMetadata::default(),
                false,
                true,
            )
        };

        let updated_record = StoredConnectorRecord {
            config: ConnectorConfig {
                id: req.id.clone(),
                name: req.name,
                endpoint_url: canonical_url,
                auth_mode: req.auth_mode,
                policy: req.policy,
                api_key_header_name: req.api_key_header_name,
                api_key_prefix: req.api_key_prefix,
                oauth_scopes: req.oauth_scopes,
                static_client_id: req.static_client_id,
                credential_epoch,
                created_at,
                updated_at: now,
            },
            secret_envelope,
            credential_meta,
        };

        snapshot
            .connectors
            .insert(req.id.clone(), updated_record.clone());

        let evict_id = (credentials_invalidated || is_new).then_some(req.id.as_str());
        let catalog = self.commit_vault_with_catalog_eviction(&snapshot, evict_id)?;

        let summary = build_connector_summary(&updated_record, &catalog, now);
        Ok(UpsertConnectorResult {
            connector: summary,
            credentials_invalidated,
        })
    }

    /// Deletes a connector along with its encrypted credentials and cached tool catalog.
    ///
    /// Returns `Ok(true)` if the connector existed and was removed, or `Ok(false)` otherwise.
    pub fn delete_connector(&self, id: &str) -> KeyringResult<bool> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        if snapshot.connectors.remove(id).is_none() {
            return Ok(false);
        }

        self.commit_vault_with_catalog_eviction(&snapshot, Some(id))?;
        Ok(true)
    }

    /// Updates a connector's two-tier permission gate policy (`standard` or `read_only`).
    pub fn set_policy(
        &self,
        id: &str,
        policy: PermissionPolicy,
    ) -> KeyringResult<ConnectorSummary> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let catalog = self.store.load_catalog_cache()?;
        let now = Utc::now();

        let record = snapshot
            .connectors
            .get_mut(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;
        record.config.policy = policy;
        record.config.updated_at = now;
        let updated = record.clone();

        self.store.save_vault(&snapshot)?;
        Ok(build_connector_summary(&updated, &catalog, now))
    }

    /// Encrypts and persists `payload` for connector `id` bound via AAD to
    /// `(v1, alg, key_id, connector_id, canonical_endpoint_url, credential_epoch)`.
    ///
    /// For interactive credential installation (`set_api_key`, fresh OAuth authorization completion)
    /// where the caller intentionally writes under the connector's current epoch. Background/on-demand
    /// token refresh MUST use [`Self::store_secret_if_epoch`] to prevent stale refresh results from
    /// resurrecting revoked credentials or binding old tokens to a newly changed endpoint URL.
    pub fn store_secret(
        &self,
        id: &str,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        self.store_secret_inner(id, None, payload, meta)
    }

    /// Atomically verifies that connector `id` is still at `expected_epoch` inside the
    /// cross-process `.vault.lock` critical section before sealing and persisting `payload`.
    ///
    /// If a concurrent revoke (`clear_credentials`) or endpoint URL / auth mode change advanced
    /// `credential_epoch`, this refuses the stale write with [`KeyringError::AuthRequired`] so
    /// delayed refresh responses can never resurrect revoked credentials or bind old tokens to a
    /// new endpoint.
    pub fn store_secret_if_epoch(
        &self,
        id: &str,
        expected_epoch: u64,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        self.store_secret_inner(id, Some(expected_epoch), payload, meta)
    }

    fn store_secret_inner(
        &self,
        id: &str,
        expected_epoch: Option<u64>,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let catalog = self.store.load_catalog_cache()?;

        let Some(existing) = snapshot.connectors.get(id) else {
            return Err(KeyringError::ConnectorNotFound(id.to_string()));
        };

        if let Some(expected) = expected_epoch {
            if existing.config.credential_epoch != expected {
                return Err(KeyringError::AuthRequired {
                    connector_id: id.to_string(),
                    reason: format!(
                        "credential epoch advanced concurrently (expected {expected}, current {}); refusing stale credential write",
                        existing.config.credential_epoch
                    ),
                });
            }
        }

        match (existing.config.auth_mode, payload) {
            (AuthMode::ApiKey, SecretPayload::ApiKey { .. })
            | (AuthMode::OAuth21, SecretPayload::OAuthTokens { .. }) => {}
            (AuthMode::ApiKey, SecretPayload::OAuthTokens { .. }) => {
                return Err(KeyringError::InvalidRequest(
                    "cannot store OAuth tokens for an api_key connector".to_string(),
                ));
            }
            (AuthMode::OAuth21, SecretPayload::ApiKey { .. }) => {
                return Err(KeyringError::InvalidRequest(
                    "cannot store an API key for an oauth21 connector".to_string(),
                ));
            }
        }

        // Refuse to silently mint a brand-new KEK if *other* connectors already hold ciphertext
        // encrypted under a missing KEK.
        let other_envelopes_exist = snapshot
            .connectors
            .iter()
            .any(|(other_id, rec)| other_id != id && rec.secret_envelope.is_some());
        let kek = match self
            .root_key_provider
            .load_existing_kek(self.store.as_ref())?
        {
            Some(existing_kek) => existing_kek,
            None if other_envelopes_exist => {
                return Err(KeyringError::VaultUnavailable(
                    "root KEK is missing while other encrypted connectors exist; refusing to silently mint a replacement key"
                        .to_string(),
                ));
            }
            None => self
                .root_key_provider
                .load_or_create_kek(self.store.as_ref())?,
        };

        let record = snapshot
            .connectors
            .get_mut(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

        let aad = build_envelope_aad(
            &record.config.id,
            &record.config.endpoint_url,
            record.config.credential_epoch,
            ENVELOPE_ALG_AES_256_GCM,
            &kek.key_id,
        );
        let envelope = seal_secret(&kek, &aad, payload)?;

        let now = Utc::now();
        record.secret_envelope = Some(envelope);
        record.credential_meta = meta;
        record.config.updated_at = now;
        let updated = record.clone();

        self.store.save_vault(&snapshot)?;
        Ok(build_connector_summary(&updated, &catalog, now))
    }

    /// Loads and decrypts the stored secret payload for connector `id`, returning `Ok(None)` when
    /// no credential envelope is currently persisted.
    ///
    /// Security invariant: NEVER silently creates a new KEK if the existing root KEK is missing.
    pub fn load_secret(
        &self,
        id: &str,
    ) -> KeyringResult<Option<(SecretPayload, CredentialMetadata, ConnectorConfig)>> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        let record = snapshot
            .connectors
            .get(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

        let Some(ref envelope) = record.secret_envelope else {
            return Ok(None);
        };

        let kek = self
            .root_key_provider
            .load_existing_kek(self.store.as_ref())?
            .ok_or_else(|| {
                KeyringError::VaultUnavailable(
                    "root KEK missing; cannot unseal stored credentials without silently creating a new key"
                        .to_string(),
                )
            })?;

        let aad = build_envelope_aad(
            &record.config.id,
            &record.config.endpoint_url,
            record.config.credential_epoch,
            &envelope.alg,
            &envelope.key_id,
        );
        let payload = unseal_secret(&kek, &aad, envelope)?;
        Ok(Some((
            payload,
            record.credential_meta.clone(),
            record.config.clone(),
        )))
    }

    /// Atomically clears local credentials and cached tools for `id`, advancing `credential_epoch`.
    ///
    /// Attempts to unseal the prior credential using `load_existing_kek` (never silently minting a
    /// replacement KEK) so callers can execute RFC 7009 revocation upstream. Even if unsealing fails
    /// (for example due to a missing/rotated KEK or damaged ciphertext), local destruction still
    /// completes and returns `Ok(Some((None, prior_meta, prior_config)))`.
    pub fn clear_credentials(
        &self,
        id: &str,
        needs_reauth: bool,
    ) -> KeyringResult<Option<(Option<SecretPayload>, CredentialMetadata, ConnectorConfig)>> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let record = snapshot
            .connectors
            .get_mut(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

        let prior_meta = record.credential_meta.clone();
        let prior_config = record.config.clone();

        let prior_result = if let Some(ref envelope) = record.secret_envelope {
            let aad = build_envelope_aad(
                &prior_config.id,
                &prior_config.endpoint_url,
                prior_config.credential_epoch,
                &envelope.alg,
                &envelope.key_id,
            );
            let decrypted = self
                .root_key_provider
                .load_existing_kek(self.store.as_ref())
                .ok()
                .flatten()
                .and_then(|kek| unseal_secret(&kek, &aad, envelope).ok());
            Some((decrypted, prior_meta, prior_config))
        } else {
            None
        };

        let next_epoch = record
            .config
            .credential_epoch
            .checked_add(1)
            .ok_or_else(|| KeyringError::VaultStorage("credential_epoch overflow".to_string()))?;

        record.secret_envelope = None;
        record.credential_meta = CredentialMetadata {
            needs_reauth,
            ..CredentialMetadata::default()
        };
        record.config.credential_epoch = next_epoch;
        record.config.updated_at = Utc::now();

        self.commit_vault_with_catalog_eviction(&snapshot, Some(id))?;
        Ok(prior_result)
    }

    /// Loads the current non-secret tool catalog cache snapshot.
    pub fn load_catalog_cache(&self) -> KeyringResult<CatalogCacheSnapshot> {
        let _guard = self.acquire_lock()?;
        self.store.load_catalog_cache()
    }

    /// Persists the synced tool descriptor list for connector `id`.
    pub fn save_connector_tools(&self, id: &str, tools: Vec<ToolDescriptor>) -> KeyringResult<()> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        if !snapshot.connectors.contains_key(id) {
            return Err(KeyringError::ConnectorNotFound(id.to_string()));
        }

        let mut catalog = self.store.load_catalog_cache()?;
        catalog.tools_by_connector.insert(id.to_string(), tools);
        self.store.save_catalog_cache(&catalog)
    }

    /// Removes cached tool descriptors for connector `id` (idempotent if none are cached).
    pub fn clear_connector_tools(&self, id: &str) -> KeyringResult<()> {
        let _guard = self.acquire_lock()?;
        let mut catalog = self.store.load_catalog_cache()?;
        if catalog.tools_by_connector.remove(id).is_some() {
            self.store.save_catalog_cache(&catalog)?;
        }
        Ok(())
    }

    fn load_or_init_kek_safely(&self, snapshot: &VaultSnapshot) -> KeyringResult<LoadedMasterKey> {
        if let Some(kek) = self
            .root_key_provider
            .load_existing_kek(self.store.as_ref())?
        {
            return Ok(kek);
        }

        let has_encrypted_credentials = snapshot
            .connectors
            .values()
            .any(|rec| rec.secret_envelope.is_some());
        if has_encrypted_credentials {
            return Err(KeyringError::VaultUnavailable(
                "root KEK missing while encrypted credentials exist in vault".to_string(),
            ));
        }

        self.root_key_provider
            .load_or_create_kek(self.store.as_ref())
    }

    /// Persists `snapshot` after evicting any rebuildable catalog entry for `evict_connector_id`.
    fn commit_vault_with_catalog_eviction(
        &self,
        snapshot: &VaultSnapshot,
        evict_connector_id: Option<&str>,
    ) -> KeyringResult<CatalogCacheSnapshot> {
        let mut catalog = self.store.load_catalog_cache()?;
        let mut prev_catalog = None;

        if let Some(id) = evict_connector_id {
            if catalog.tools_by_connector.contains_key(id) {
                prev_catalog = Some(catalog.clone());
                catalog.tools_by_connector.remove(id);
                self.store.save_catalog_cache(&catalog)?;
            }
        }

        if let Err(err) = self.store.save_vault(snapshot) {
            if let Some(prev) = prev_catalog {
                let _ = self.store.save_catalog_cache(&prev);
            }
            return Err(err);
        }

        Ok(catalog)
    }

    fn acquire_lock(&self) -> KeyringResult<VaultLockGuard> {
        self.store.lock_exclusive()
    }
}

fn validate_upsert_request(req: &UpsertConnectorRequest) -> KeyringResult<()> {
    if req.id.trim().is_empty() || req.id.chars().any(char::is_whitespace) {
        return Err(KeyringError::InvalidRequest(
            "connector id must be non-empty and contain no whitespace".to_string(),
        ));
    }
    if req.name.trim().is_empty() {
        return Err(KeyringError::InvalidRequest(
            "connector name must not be empty".to_string(),
        ));
    }
    if let Some(ref header_name) = req.api_key_header_name {
        if header_name.trim().is_empty() {
            return Err(KeyringError::InvalidRequest(
                "api_key_header_name must not be empty when specified".to_string(),
            ));
        }
    }
    Ok(())
}

fn derive_auth_status(record: &StoredConnectorRecord, now: DateTime<Utc>) -> AuthStatus {
    if record.credential_meta.needs_reauth {
        return AuthStatus::NeedsReauth;
    }
    if record.secret_envelope.is_none() {
        return AuthStatus::Unauthenticated;
    }
    match record.config.auth_mode {
        AuthMode::ApiKey => AuthStatus::Authorized,
        AuthMode::OAuth21 => match record.credential_meta.expires_at {
            Some(expires_at) if expires_at <= now => {
                if record.credential_meta.has_refresh_token {
                    AuthStatus::Refreshable
                } else {
                    AuthStatus::NeedsReauth
                }
            }
            _ => AuthStatus::Authorized,
        },
    }
}

fn build_connector_summary(
    record: &StoredConnectorRecord,
    catalog: &CatalogCacheSnapshot,
    now: DateTime<Utc>,
) -> ConnectorSummary {
    let cached_tool_count = catalog
        .tools_by_connector
        .get(&record.config.id)
        .map_or(0, Vec::len);

    ConnectorSummary {
        config: record.config.clone(),
        auth_status: derive_auth_status(record, now),
        expires_at: record.credential_meta.expires_at,
        cached_tool_count,
    }
}
