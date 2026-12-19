//! Identity core: stable identifiers (`did:egov:<hex>`) and the identity store.

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DID_PREFIX: &str = "did:egov:";

/// Stable identifier for a person or entity, derived from a registry key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdentityId(String);

impl IdentityId {
    /// Derive an identifier from a registry key (e.g. a national registry number).
    ///
    /// Only a truncated SHA-256 digest of the key is stored, never the key itself.
    pub fn derive(registry_key: &str) -> Self {
        let digest = Sha256::digest(registry_key.as_bytes());
        Self(format!("{DID_PREFIX}{}", hex::encode(&digest[..16])))
    }

    /// Parse and validate an existing identifier string.
    pub fn parse(raw: impl Into<String>) -> Result<Self, IdentityError> {
        let raw = raw.into();
        let suffix = raw
            .strip_prefix(DID_PREFIX)
            .ok_or_else(|| IdentityError::InvalidId(raw.clone()))?;
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(IdentityError::InvalidId(raw));
        }
        Ok(Self(raw))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A registered identity in the civil registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: IdentityId,
    pub display_name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("invalid identity id: {0}")]
    InvalidId(String),
    #[error("identity already registered: {0}")]
    AlreadyRegistered(IdentityId),
    #[error("identity not found: {0}")]
    NotFound(IdentityId),
    #[error("storage failure: {0}")]
    Storage(String),
}

/// Storage boundary for identities; implementable by in-memory and persistent backends.
pub trait IdentityStore: Send {
    fn insert(&mut self, identity: Identity) -> Result<(), IdentityError>;
    fn get(&self, id: &IdentityId) -> Option<Identity>;
    fn list(&self) -> Vec<Identity>;
}

#[derive(Debug, Default)]
pub struct InMemoryIdentityStore {
    identities: HashMap<IdentityId, Identity>,
}

impl InMemoryIdentityStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new identity from a registry key and display name.
    pub fn register(
        &mut self,
        registry_key: &str,
        display_name: impl Into<String>,
    ) -> Result<Identity, IdentityError> {
        let identity = Identity {
            id: IdentityId::derive(registry_key),
            display_name: display_name.into(),
            created_at: Utc::now(),
        };
        self.insert(identity.clone())?;
        Ok(identity)
    }

    pub fn len(&self) -> usize {
        self.identities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }
}

impl IdentityStore for InMemoryIdentityStore {
    fn insert(&mut self, identity: Identity) -> Result<(), IdentityError> {
        if self.identities.contains_key(&identity.id) {
            return Err(IdentityError::AlreadyRegistered(identity.id));
        }
        self.identities.insert(identity.id.clone(), identity);
        Ok(())
    }

    fn get(&self, id: &IdentityId) -> Option<Identity> {
        self.identities.get(id).cloned()
    }

    fn list(&self) -> Vec<Identity> {
        let mut all: Vec<Identity> = self.identities.values().cloned().collect();
        all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_stable_identifier() {
        let a = IdentityId::derive("LU-1990-0001");
        let b = IdentityId::derive("LU-1990-0001");
        let c = IdentityId::derive("LU-1990-0002");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.as_str().starts_with("did:egov:"));
        assert!(!a.as_str().contains("1990"));
    }

    #[test]
    fn parses_valid_and_rejects_invalid_ids() {
        let id = IdentityId::derive("key");
        assert_eq!(IdentityId::parse(id.as_str()).unwrap(), id);
        assert!(IdentityId::parse("did:other:abc").is_err());
        assert!(IdentityId::parse("did:egov:").is_err());
        assert!(IdentityId::parse("did:egov:zzzz").is_err());
    }

    #[test]
    fn registers_and_rejects_duplicates() {
        let mut store = InMemoryIdentityStore::new();
        let identity = store.register("LU-1990-0001", "Ada Lovelace").unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.get(&identity.id).unwrap().display_name,
            "Ada Lovelace"
        );
        assert!(matches!(
            store.register("LU-1990-0001", "Duplicate"),
            Err(IdentityError::AlreadyRegistered(_))
        ));
    }
}
