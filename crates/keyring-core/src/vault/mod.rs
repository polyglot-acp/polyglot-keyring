//! Provider-agnostic vault engine (`RootKeyProvider` x `VaultStore`) and AES-256-GCM + AAD envelopes.

pub mod traits;

pub use traits::{
    CatalogCacheSnapshot, CredentialMetadata, LoadedMasterKey, MasterKey, RootKeyProvider,
    SecretPayload, StoredConnectorRecord, VaultSnapshot, VaultStore, WrappedKekRecord,
    WrappedKeySlot,
};
