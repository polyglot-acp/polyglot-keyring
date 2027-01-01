//! Provider-agnostic vault engine (`RootKeyProvider` x `VaultStore`) and AES-256-GCM + AAD envelopes.

pub mod atomic_store;
pub mod envelope;
pub mod manager;
pub mod memory_store;
pub mod traits;

pub use atomic_store::{
    AtomicFileVaultStore, CATALOG_CACHE_FILE_NAME, VAULT_FILE_NAME, WRAPPED_KEK_FILE_NAME,
};
pub use envelope::{
    build_envelope_aad, canonicalize_endpoint_url, seal_secret, unseal_secret,
    ENVELOPE_ALG_AES_256_GCM, ENVELOPE_VERSION,
};
pub use manager::VaultManager;
pub use memory_store::InMemoryVaultStore;
pub use traits::{
    CatalogCacheSnapshot, CredentialMetadata, LoadedMasterKey, MasterKey, RootKeyProvider,
    SecretPayload, StoredConnectorRecord, VaultSnapshot, VaultStore, WrappedKekRecord,
    WrappedKeySlot,
};
