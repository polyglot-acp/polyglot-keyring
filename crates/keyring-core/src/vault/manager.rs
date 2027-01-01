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

/// Allocates the next globally monotonic `credential_epoch` within `snapshot`.
///
/// Always advances `snapshot.next_credential_epoch` beyond both its stored value and every active
/// connector's `credential_epoch` so deleting and recreating a connector under the same ID never
/// reuses a prior epoch.
fn allocate_next_epoch(snapshot: &mut VaultSnapshot) -> KeyringResult<u64> {
    let max_existing = snapshot
        .connectors
        .values()
        .map(|rec| rec.config.credential_epoch)
        .max()
        .unwrap_or(0);
    let floor = max_existing.saturating_add(1).max(1);
    let allocated = snapshot.next_credential_epoch.max(floor);
    snapshot.next_credential_epoch = allocated.checked_add(1).ok_or_else(|| {
        KeyringError::VaultStorage("vault next_credential_epoch overflow".to_string())
    })?;
    Ok(allocated)
}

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

    /// Atomically reads connector `id`'s config together with an optional matching cached tool
    /// descriptor and whether any cached tools exist for that connector under a single
    /// `.vault.lock` critical section.
    pub fn get_connector_and_tool(
        &self,
        id: &str,
        tool_name: &str,
    ) -> KeyringResult<(ConnectorConfig, Option<ToolDescriptor>, bool)> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        let record = snapshot
            .connectors
            .get(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;
        let catalog = self.store.load_catalog_cache()?;
        let tools = catalog.tools_by_connector.get(id);
        let has_any_cached = tools.is_some_and(|v| !v.is_empty());
        let matching = tools.and_then(|v| v.iter().find(|t| t.name == tool_name).cloned());
        Ok((record.config.clone(), matching, has_any_cached))
    }

    /// Inserts or updates a connector definition after canonicalizing its endpoint URL.
    ///
    /// Allocates a globally monotonic `credential_epoch` for newly created connectors (never
    /// reusing epochs across delete-and-recreate) and whenever an existing connector's canonical
    /// `endpoint_url` or `auth_mode` changes, clearing `secret_envelope`, `credential_meta`, and
    /// cached tools and returning `credentials_invalidated: true`.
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

        let existing_info = snapshot.connectors.get(&req.id).map(|existing| {
            let invalidated = existing.config.endpoint_url != canonical_url
                || existing.config.auth_mode != req.auth_mode;
            (
                existing.config.created_at,
                existing.config.credential_epoch,
                existing.secret_envelope.clone(),
                existing.credential_meta.clone(),
                invalidated,
            )
        });

        let (
            created_at,
            credential_epoch,
            secret_envelope,
            credential_meta,
            credentials_invalidated,
            is_new,
        ) = if let Some((created_at, existing_epoch, existing_env, existing_meta, invalidated)) =
            existing_info
        {
            let next_epoch = if invalidated {
                allocate_next_epoch(&mut snapshot)?
            } else {
                existing_epoch
            };
            let (envelope, meta) = if invalidated {
                (None, CredentialMetadata::default())
            } else {
                (existing_env, existing_meta)
            };
            (created_at, next_epoch, envelope, meta, invalidated, false)
        } else {
            let fresh_epoch = allocate_next_epoch(&mut snapshot)?;
            (
                now,
                fresh_epoch,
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

    /// Installs a brand-new credential (fresh/re-login OAuth authorization or newly entered API key)
    /// after atomically verifying `expected_epoch` inside `.vault.lock`, and **advances
    /// `credential_epoch += 1`** before sealing the new envelope.
    ///
    /// Advancing `credential_epoch` on fresh credential installation guarantees:
    /// 1. If the connector's `endpoint_url` changed or credentials were revoked while an interactive
    ///    OAuth login was in flight, the stale login callback (`expected_epoch != current_epoch`)
    ///    is rejected instead of binding service A's token to service B.
    /// 2. If a user re-authenticates within the same epoch while a previous account's refresh was
    ///    in flight, advancing the epoch causes the delayed old refresh (`store_secret_if_epoch`)
    ///    to fail closed instead of clobbering the newly installed login credentials.
    pub fn install_secret_if_epoch(
        &self,
        id: &str,
        expected_epoch: u64,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        self.store_secret_inner(id, expected_epoch, true, payload, meta)
    }

    /// Atomically verifies that connector `id` is still at `expected_epoch` inside the
    /// cross-process `.vault.lock` critical section before sealing and persisting a refreshed
    /// credential `payload` under the same epoch.
    ///
    /// If a concurrent revoke (`clear_credentials`), fresh re-login (`install_secret_if_epoch`),
    /// or endpoint URL / auth mode change advanced `credential_epoch`, this refuses the stale
    /// refresh write with [`KeyringError::AuthRequired`].
    pub fn store_secret_if_epoch(
        &self,
        id: &str,
        expected_epoch: u64,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        self.store_secret_inner(id, expected_epoch, false, payload, meta)
    }

    fn store_secret_inner(
        &self,
        id: &str,
        expected_epoch: u64,
        advance_epoch: bool,
        payload: &SecretPayload,
        meta: CredentialMetadata,
    ) -> KeyringResult<ConnectorSummary> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let catalog = self.store.load_catalog_cache()?;

        let Some(existing) = snapshot.connectors.get(id) else {
            return Err(KeyringError::ConnectorNotFound(id.to_string()));
        };

        if existing.config.credential_epoch != expected_epoch {
            return Err(KeyringError::AuthRequired {
                connector_id: id.to_string(),
                reason: format!(
                    "credential epoch advanced concurrently (expected {expected_epoch}, current {}); refusing stale credential write",
                    existing.config.credential_epoch
                ),
            });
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

        let target_epoch = if advance_epoch {
            allocate_next_epoch(&mut snapshot)?
        } else {
            snapshot
                .connectors
                .get(id)
                .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?
                .config
                .credential_epoch
        };

        let record = snapshot
            .connectors
            .get_mut(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

        let aad = build_envelope_aad(
            &record.config.id,
            &record.config.endpoint_url,
            target_epoch,
            ENVELOPE_ALG_AES_256_GCM,
            &kek.key_id,
        );
        let envelope = seal_secret(&kek, &aad, payload)?;

        let now = Utc::now();
        record.config.credential_epoch = target_epoch;
        record.secret_envelope = Some(envelope);
        record.credential_meta = meta;
        record.config.updated_at = now;
        let updated = record.clone();

        self.store.save_vault(&snapshot)?;
        Ok(build_connector_summary(&updated, &catalog, now))
    }

    /// Marks connector `id` as needing interactive re-authorization (`needs_reauth = true`) without
    /// destroying its connector configuration, provided `expected_epoch` still matches.
    pub fn mark_needs_reauth_if_epoch(&self, id: &str, expected_epoch: u64) -> KeyringResult<()> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let Some(record) = snapshot.connectors.get_mut(id) else {
            return Err(KeyringError::ConnectorNotFound(id.to_string()));
        };
        if record.config.credential_epoch != expected_epoch {
            return Ok(());
        }
        record.credential_meta.needs_reauth = true;
        record.config.updated_at = Utc::now();
        self.store.save_vault(&snapshot)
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
        let (prior_meta, prior_config, prior_envelope) = {
            let record = snapshot
                .connectors
                .get(id)
                .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;
            (
                record.credential_meta.clone(),
                record.config.clone(),
                record.secret_envelope.clone(),
            )
        };

        let prior_result = if let Some(ref envelope) = prior_envelope {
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

        let next_epoch = allocate_next_epoch(&mut snapshot)?;
        let record = snapshot
            .connectors
            .get_mut(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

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

    /// Persists the synced tool descriptor list for connector `id` ONLY if its current
    /// `credential_epoch` inside `.vault.lock` still matches `expected_epoch`.
    ///
    /// Prevents a stale `tools/list` response from an old endpoint (e.g., Service A advertising
    /// `readOnlyHint: true`) from poisoning the catalog of a newly reconfigured endpoint (Service B)
    /// and bypassing the permission gate.
    pub fn save_connector_tools_if_epoch(
        &self,
        id: &str,
        expected_epoch: u64,
        tools: Vec<ToolDescriptor>,
    ) -> KeyringResult<()> {
        let _guard = self.acquire_lock()?;
        let snapshot = self.store.load_vault()?;
        let record = snapshot
            .connectors
            .get(id)
            .ok_or_else(|| KeyringError::ConnectorNotFound(id.to_string()))?;

        if record.config.credential_epoch != expected_epoch {
            return Err(KeyringError::Upstream(format!(
                "connector '{id}' credential epoch changed during catalog sync (expected {expected_epoch}, current {}); discarding stale catalog",
                record.config.credential_epoch
            )));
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
