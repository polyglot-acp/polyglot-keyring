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

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use fs2::FileExt;
use rand::RngCore;
use uuid::Uuid;
use zeroize::Zeroizing;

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

/// Unsealed prior credential snapshot returned by credential-clearing operations so callers can
/// perform upstream RFC 7009 token revocation after local destruction.
pub type PriorCredentialTuple = (Option<SecretPayload>, CredentialMetadata, ConnectorConfig);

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

    /// Atomically verifies that connector `id` is still at `expected_epoch` inside `.vault.lock`
    /// before deleting its configuration, encrypted credentials, and cached tool catalog.
    ///
    /// Returns `Ok(true)` if the connector matched `expected_epoch` and was deleted, `Ok(false)`
    /// if the connector was already absent, or `Err(KeyringError::Upstream)` if a concurrent
    /// reconfiguration or re-login advanced `credential_epoch` (preventing accidental deletion of
    /// a newly configured connector after a slow remote revocation).
    pub fn delete_connector_if_epoch(&self, id: &str, expected_epoch: u64) -> KeyringResult<bool> {
        let _guard = self.acquire_lock()?;
        let mut snapshot = self.store.load_vault()?;
        let Some(existing) = snapshot.connectors.get(id) else {
            return Ok(false);
        };
        if existing.config.credential_epoch != expected_epoch {
            return Err(KeyringError::Upstream(format!(
                "connector '{id}' changed concurrently during deletion (expected epoch {expected_epoch}, current {}); refusing stale delete",
                existing.config.credential_epoch
            )));
        }

        snapshot.connectors.remove(id);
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
    ) -> KeyringResult<Option<PriorCredentialTuple>> {
        self.clear_credentials_returning_epoch(id, needs_reauth)
            .map(|(_, prior)| prior)
    }

    /// Identical to [`Self::clear_credentials`], additionally returning the newly allocated
    /// post-revocation `credential_epoch` so callers (such as `KeyringGateway::delete_connector`)
    /// can perform epoch-guarded CAS deletion after completing remote RFC 7009 revocation.
    pub fn clear_credentials_returning_epoch(
        &self,
        id: &str,
        needs_reauth: bool,
    ) -> KeyringResult<(u64, Option<PriorCredentialTuple>)> {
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
        Ok((next_epoch, prior_result))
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

/// Single-owner vault lockfile shared across `keyring-daemon`, credential-mutating CLI commands,
/// and embedded `keyring-ffi` handles so at most one active owner can refresh or mutate a vault
/// directory at any time.
pub const VAULT_OWNER_LOCK_FILE_NAME: &str = ".daemon.lock";

/// Non-blocking cross-process exclusive file lock guard (`fs2::FileExt::try_lock_exclusive`).
///
/// Shared across `keyring-daemon`, credential-mutating CLI commands, and embedded `keyring-ffi`
/// handles to guarantee at most one active owner per vault directory, preventing concurrent
/// refresh token rotation races that would otherwise trigger `invalid_grant` / `needs_reauth`.
#[derive(Debug)]
pub struct ExclusiveFileLock {
    file: File,
}

impl ExclusiveFileLock {
    /// Attempts to acquire the canonical single-owner vault lock (`<vault_dir>/.daemon.lock`).
    ///
    /// Returns `Ok(Some(lock))` when acquired, `Ok(None)` when another daemon, CLI command, or
    /// embedded FFI handle already owns `vault_dir`, or `Err(KeyringError::VaultStorage)` on I/O
    /// failures.
    pub fn try_acquire_vault_owner(vault_dir: &Path) -> KeyringResult<Option<Self>> {
        Self::try_acquire(&vault_dir.join(VAULT_OWNER_LOCK_FILE_NAME))
    }

    /// Attempts to acquire an OS-enforced non-blocking exclusive lock on `path`.
    ///
    /// Returns `Ok(Some(lock))` when acquired, `Ok(None)` when another process/handle already
    /// holds the lock, or `Err(KeyringError::VaultStorage)` on unexpected filesystem errors.
    pub fn try_acquire(path: &Path) -> KeyringResult<Option<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    KeyringError::VaultStorage(format!(
                        "failed to create lockfile parent directory: {err}"
                    ))
                })?;
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path).map_err(|err| {
            KeyringError::VaultStorage(format!("failed to open exclusive lockfile: {err}"))
        })?;

        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(Self { file })),
            Err(err) if is_lock_contended(&err) => Ok(None),
            Err(err) => Err(KeyringError::VaultStorage(format!(
                "failed to acquire exclusive lockfile: {err}"
            ))),
        }
    }
}

impl Drop for ExclusiveFileLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

fn is_lock_contended(err: &std::io::Error) -> bool {
    let contended = fs2::lock_contended_error();
    err.kind() == contended.kind()
        || (contended.raw_os_error().is_some() && err.raw_os_error() == contended.raw_os_error())
}

/// Generates a 256-bit cryptographically random token from the OS CSPRNG (`OsRng`), encoded as
/// URL-safe unpadded Base64 inside [`Zeroizing`] memory.
pub fn generate_high_entropy_token_b64() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()))
}

/// Atomically writes `content` to `path` with owner-only filesystem permissions (Unix `0o600`,
/// Windows protected current-user-SID DACL) via a same-directory temporary file and rename.
///
/// On Windows, the protected DACL is applied to the empty `.tmp` file BEFORE any secret bytes are
/// written so plaintext never transiently inherits a broader parent directory ACL.
pub fn write_owner_only_secret_file(path: &Path, content: &[u8]) -> KeyringResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        KeyringError::VaultStorage(format!("failed to create secret file directory: {err}"))
    })?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret-file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(windows)]
        {
            // Create empty `.tmp` file -> lock down protected current-user DACL -> write secret bytes.
            let empty = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            drop(empty);
            enforce_owner_only_path_permissions(&tmp_path)?;
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(content)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(content)?;
            file.sync_all()?;
            drop(file);
            enforce_owner_only_path_permissions(&tmp_path)?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        }
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(KeyringError::VaultStorage(format!(
            "failed to write owner-only file '{file_name}': {err}"
        )));
    }
    Ok(())
}

/// Enforces owner-only filesystem permissions (Unix `0o600`, Windows protected current-user-SID
/// DACL) on an existing file or socket path.
pub fn enforce_owner_only_path_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        enforce_windows_current_user_dacl(path, false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Enforces owner-only filesystem permissions (Unix `0o700`, Windows protected current-user-SID
/// inheritable DACL) on an existing directory path.
pub fn enforce_owner_only_dir_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        enforce_windows_current_user_dacl(path, true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
fn enforce_windows_current_user_dacl(path: &Path, inheritable: bool) -> std::io::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
        HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened by `OpenProcessToken`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(HLOCAL);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by Win32 security conversion APIs.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle; `token` receives the handle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: Passing null queries the required byte length into `needed`.
    let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    // SAFETY: `GetLastError` reads the calling thread's error slot.
    let probe_err = unsafe { GetLastError() };
    if probe_err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        return Err(std::io::Error::from_raw_os_error(probe_err as i32));
    }

    let mut token_buf = vec![0u8; needed as usize];
    // SAFETY: `token_buf` has `needed` bytes for `TOKEN_USER`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            token_buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` prefix in `token_buf`.
    let user_sid = unsafe { (*(token_buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut sid_wstr: *mut u16 = ptr::null_mut();
    // SAFETY: `user_sid` is a valid PSID from `GetTokenInformation`.
    let converted = unsafe { ConvertSidToStringSidW(user_sid, &mut sid_wstr) };
    if converted == 0 || sid_wstr.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let _sid_guard = LocalMemGuard(sid_wstr as HLOCAL);

    let mut sid_len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` guarantees a NUL-terminated UTF-16 buffer.
    while unsafe { *sid_wstr.add(sid_len) } != 0 {
        sid_len += 1;
    }
    // SAFETY: Slice covers `sid_len` valid UTF-16 code units.
    let sid_str =
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_wstr, sid_len) });

    let ace_flags = if inheritable { "OICI" } else { "" };
    let sddl = format!("D:P(A;{ace_flags};FA;;;{sid_str})");
    let sddl_wide: Vec<u16> = OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sec_desc: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16; `sec_desc` is freed by `LocalMemGuard`.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sec_desc,
            ptr::null_mut(),
        )
    };
    if sd_ok == 0 || sec_desc.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let _sd_guard = LocalMemGuard(sec_desc as HLOCAL);

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    // SAFETY: `sec_desc` is a valid security descriptor created above.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sec_desc, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    let mut path_wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `path_wide` is NUL-terminated UTF-16 and `dacl` points inside live `sec_desc`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}
