//! Two-axis provider-agnostic vault contracts (`RootKeyProvider` x `VaultStore`).
//!
//! Origin: `ADR 0001` Section 2.
//! Purpose / invariant: Decouples `keyring-core` completely from OS/hardware keystores and
//! storage media while guaranteeing fail-closed root trust, fingerprint-derived KEK IDs,
//! encrypted OAuth endpoint/client metadata, unified AES-256-GCM + AAD envelopes, and clean
//! zeroization of plaintext secrets in memory.

use std::any::Any;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::KeyringResult;
use crate::protocol::{ConnectorConfig, SecretEnvelope, SecurityLevel, ToolDescriptor};

/// 32-byte (256-bit) local Key Encryption Key held strictly in zeroized memory.
pub type MasterKey = Zeroizing<[u8; 32]>;

/// Domain separator used when deriving a non-reversible fingerprint `key_id` from a 32-byte KEK.
const KEK_ID_DOMAIN_SEPARATOR: &[u8] = b"polyglot-keyring:kek-id:v1";

/// Derives a stable, non-reversible fingerprint identifier (`"kek-<16hex>"`) from a 32-byte KEK.
///
/// Origin: Security hardening (`ADR 0001`) so KEK loss or rotation produces a distinct `key_id`
/// instead of silently reusing a hardcoded label across different keys.
pub fn derive_kek_key_id(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEK_ID_DOMAIN_SEPARATOR);
    hasher.update(key);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(4 + 16);
    hex.push_str("kek-");
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Key material metadata plus 32-byte KEK returned by a [`RootKeyProvider`].
pub struct LoadedMasterKey {
    /// Fingerprint-derived generation identifier written into every [`SecretEnvelope::key_id`].
    pub key_id: String,
    /// Zeroized 256-bit AES-GCM Key Encryption Key.
    pub key: MasterKey,
}

impl LoadedMasterKey {
    /// Constructs a [`LoadedMasterKey`] whose `key_id` is deterministically derived from `key`.
    pub fn from_key(key: MasterKey) -> Self {
        let key_id = derive_kek_key_id(&key);
        Self { key_id, key }
    }
}

impl std::fmt::Debug for LoadedMasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedMasterKey")
            .field("key_id", &self.key_id)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Persisted wrapped-KEK slot used by wrap-based providers (Windows DPAPI, Android Keystore).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedKekRecord {
    /// Envelope schema version (pinned to `1`).
    pub v: u32,
    /// Owning `RootKeyProvider::backend_id()`.
    pub backend_id: String,
    /// Fingerprint-derived KEK generation identifier (e.g. `"kek-0123456789abcdef"`).
    pub key_id: String,
    /// Base64-encoded platform-wrapped KEK ciphertext.
    pub wrapped_b64: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Slot persistence callback supplied to [`RootKeyProvider`] for backends that wrap a KEK blob
/// (Windows DPAPI, Android Keystore) rather than storing raw key bytes inside an OS KV vault.
pub trait WrappedKeySlot: Send + Sync {
    /// Loads the wrapped KEK record if one has been created for this vault.
    fn load_wrapped_kek(&self) -> KeyringResult<Option<WrappedKekRecord>>;

    /// Atomically persists a wrapped KEK record.
    fn save_wrapped_kek(&self, record: &WrappedKekRecord) -> KeyringResult<()>;

    /// Removes the persisted wrapped KEK record (for key destruction/reset).
    fn delete_wrapped_kek(&self) -> KeyringResult<()>;
}

/// Axis 1: Platform- and hardware-agnostic root trust provider (`ADR 0001`).
///
/// Implementations MUST fail closed with `KeyringError::VaultUnavailable` when root trust is
/// locked or missing; silent plaintext fallback is strictly forbidden.
pub trait RootKeyProvider: Send + Sync {
    /// Stable backend identifier (e.g. `"win-dpapi"`, `"macos-keychain"`, `"android-keystore"`).
    fn backend_id(&self) -> &'static str;

    /// Hardware/OS security tier advertised to the Host Control Plane UI.
    fn security_level(&self) -> SecurityLevel;

    /// Loads an existing local 256-bit KEK without creating a replacement key if none exists.
    ///
    /// Read/unseal paths MUST call this method so a missing or wiped OS KEK never silently
    /// generates a fresh key and masquerades as ciphertext tampering.
    fn load_existing_kek(
        &self,
        slot: &dyn WrappedKeySlot,
    ) -> KeyringResult<Option<LoadedMasterKey>>;

    /// Loads or initializes the local 256-bit KEK using the OS/hardware root of trust.
    fn load_or_create_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<LoadedMasterKey>;

    /// Deletes the OS/hardware root key material and any wrapped slot record.
    fn delete_kek(&self, slot: &dyn WrappedKeySlot) -> KeyringResult<()>;
}

/// Non-secret display metadata stored alongside an encrypted credential envelope.
///
/// Security invariant: Security-sensitive OAuth routing endpoints (`token_endpoint`,
/// `revocation_endpoint`, `issuer`) and `client_id` MUST live inside the encrypted
/// [`SecretPayload::OAuthTokens`] envelope, NEVER in this plaintext metadata struct.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialMetadata {
    /// Optional access token UTC expiry timestamp used for on-demand refresh lead check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Whether the encrypted payload contains an OAuth `refresh_token`.
    #[serde(default)]
    pub has_refresh_token: bool,
    /// Granted scopes if reported by the token endpoint (display metadata only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Marks credentials as requiring interactive re-auth (e.g., refresh token rejected).
    #[serde(default)]
    pub needs_reauth: bool,
}

/// Plaintext secret payload serialized ONLY inside an AES-256-GCM [`SecretEnvelope`].
///
/// Automatically zeroized on drop and redacted in `Debug`.
#[allow(clippy::large_enum_variant)] // Ephemeral unsealed payload held briefly on stack, never stored in bulk collections.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretPayload {
    /// Static API key secret.
    ApiKey {
        /// Raw API key string.
        api_key: String,
    },
    /// OAuth 2.1 token set and integrity-protected authorization server routing metadata.
    OAuthTokens {
        /// Current OAuth access token.
        access_token: String,
        /// Optional rotating OAuth refresh token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh_token: Option<String>,
        /// Optional confidential `client_secret` if issued during registration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_secret: Option<String>,
        /// Token type (typically `"Bearer"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_type: Option<String>,
        /// Dynamically discovered RFC 8414 token endpoint URL (authenticated inside ciphertext
        /// so local vault tampering cannot redirect refresh tokens to an attacker host).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_endpoint: Option<String>,
        /// Dynamically discovered RFC 7009 revocation endpoint URL (authenticated inside ciphertext).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation_endpoint: Option<String>,
        /// Authorization server issuer URL verified via RFC 9207 (authenticated inside ciphertext).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        /// OAuth `client_id` obtained via DCR or static config (authenticated inside ciphertext).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        /// Token endpoint authentication method (`"client_secret_basic"`, `"client_secret_post"`, or `"none"`),
        /// authenticated inside ciphertext so restarts preserve Basic auth for refresh and revocation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_endpoint_auth_method: Option<String>,
        /// RFC 8707 canonical `resource` indicator bound during authorization and reused on refresh.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource: Option<String>,
    },
}

impl std::fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKey { .. } => f.write_str("SecretPayload::ApiKey([REDACTED])"),
            Self::OAuthTokens {
                refresh_token,
                client_secret,
                token_type,
                token_endpoint,
                revocation_endpoint,
                issuer,
                client_id,
                token_endpoint_auth_method,
                resource,
                ..
            } => f
                .debug_struct("SecretPayload::OAuthTokens")
                .field("access_token", &"[REDACTED]")
                .field("has_refresh_token", &refresh_token.is_some())
                .field("has_client_secret", &client_secret.is_some())
                .field("token_type", token_type)
                .field("has_token_endpoint", &token_endpoint.is_some())
                .field("has_revocation_endpoint", &revocation_endpoint.is_some())
                .field("has_issuer", &issuer.is_some())
                .field("has_client_id", &client_id.is_some())
                .field("token_endpoint_auth_method", token_endpoint_auth_method)
                .field("has_resource", &resource.is_some())
                .finish(),
        }
    }
}

/// One connector entry persisted inside [`VaultSnapshot`] (ciphertext only; zero plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredConnectorRecord {
    /// Non-secret connector configuration.
    pub config: ConnectorConfig,
    /// Optional AEAD-encrypted credential envelope bound via AAD to
    /// `(v, alg, key_id, connector_id, endpoint_url, credential_epoch)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_envelope: Option<SecretEnvelope>,
    /// Non-secret display credential metadata (expiry, scopes, refreshable flag).
    #[serde(default)]
    pub credential_meta: CredentialMetadata,
}

fn default_next_credential_epoch() -> u64 {
    1
}

/// Versioned persistence snapshot of all connectors and encrypted envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultSnapshot {
    /// Snapshot schema version (pinned to `1`).
    pub schema_version: u32,
    /// Monotonically increasing vault-wide credential epoch allocator.
    ///
    /// Guarantees credential epochs are never reused within a vault—even if a connector is deleted
    /// and recreated under the exact same `connector_id`.
    #[serde(default = "default_next_credential_epoch")]
    pub next_credential_epoch: u64,
    /// Map from `connector_id` -> [`StoredConnectorRecord`].
    #[serde(default)]
    pub connectors: BTreeMap<String, StoredConnectorRecord>,
}

impl Default for VaultSnapshot {
    fn default() -> Self {
        Self {
            schema_version: 1,
            next_credential_epoch: 1,
            connectors: BTreeMap::new(),
        }
    }
}

/// Separate rebuildable cache of non-secret external MCP tool descriptors.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogCacheSnapshot {
    /// Cache schema version (pinned to `1`).
    pub schema_version: u32,
    /// Map from `connector_id` -> cached [`ToolDescriptor`] list.
    #[serde(default)]
    pub tools_by_connector: BTreeMap<String, Vec<ToolDescriptor>>,
}

/// Opaque RAII guard returned by [`VaultStore::lock_exclusive`].
pub type VaultLockGuard = Box<dyn Any + Send>;

/// Axis 2: Persistence-medium-agnostic vault storage backend (`ADR 0001`).
///
/// Default implementation is `AtomicFileVaultStore` (zero SQLite, cross-process locked);
/// tests inject `InMemoryVaultStore`.
pub trait VaultStore: WrappedKeySlot + Send + Sync {
    /// Acquires an exclusive lock serializing read-modify-write transactions across threads
    /// and (for file-backed stores) across OS processes sharing the same vault directory.
    fn lock_exclusive(&self) -> KeyringResult<VaultLockGuard>;

    /// Loads the current connector & ciphertext snapshot (returns default empty snapshot if absent).
    fn load_vault(&self) -> KeyringResult<VaultSnapshot>;

    /// Atomically persists the entire connector & ciphertext snapshot.
    fn save_vault(&self, snapshot: &VaultSnapshot) -> KeyringResult<()>;

    /// Loads the rebuildable non-secret tool catalog cache.
    fn load_catalog_cache(&self) -> KeyringResult<CatalogCacheSnapshot>;

    /// Atomically persists the rebuildable non-secret tool catalog cache.
    fn save_catalog_cache(&self, cache: &CatalogCacheSnapshot) -> KeyringResult<()>;
}
