//! Signed, hash-chained, append-only event log — audit by construction.
//!
//! Each event embeds the hash of its predecessor and is signed with the
//! platform's Ed25519 key, so any retroactive change, reordering, or removal
//! breaks the chain.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::identity::IdentityId;

/// `prev_hash` of the first event in the chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Event content that is hashed and signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventBody {
    pub seq: u64,
    pub prev_hash: String,
    pub kind: String,
    pub actor: IdentityId,
    pub payload: Value,
    pub recorded_at: DateTime<Utc>,
}

/// An event as stored in the log: body plus its hash and signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedEvent {
    #[serde(flatten)]
    pub body: EventBody,
    /// Hex-encoded SHA-256 of the serialized body.
    pub hash: String,
    /// Hex-encoded Ed25519 signature over the hash bytes.
    pub signature: String,
}

impl EventBody {
    fn hash(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("event body is always serializable");
        hex::encode(Sha256::digest(&bytes))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("chain broken at seq {0}: {1}")]
    ChainBroken(u64, String),
    #[error("invalid event at seq {0}: {1}")]
    InvalidEvent(u64, String),
    #[error("failed to serialize event: {0}")]
    Serialize(#[from] serde_json::Error),
}

pub struct EventLog {
    signing_key: SigningKey,
    events: Vec<SignedEvent>,
}

impl EventLog {
    pub fn new(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            events: Vec::new(),
        }
    }

    /// Generate a fresh signing key from the operating system RNG.
    pub fn generate_key() -> SigningKey {
        let mut bytes = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut bytes);
        SigningKey::from_bytes(&bytes)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Return the private signing key (server-only use, e.g. issuing credentials).
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Export the signing key seed so it can be persisted across restarts.
    pub fn signing_seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Rebuild a log from a persisted key and an ordered list of events.
    ///
    /// Fails if the persisted chain does not verify against the key.
    pub fn from_events(
        signing_key: SigningKey,
        events: Vec<SignedEvent>,
    ) -> Result<Self, LogError> {
        let log = Self {
            signing_key,
            events,
        };
        log.verify()?;
        Ok(log)
    }

    pub fn events(&self) -> &[SignedEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Append a new event to the chain and return it.
    pub fn append(
        &mut self,
        kind: impl Into<String>,
        actor: IdentityId,
        payload: Value,
    ) -> Result<&SignedEvent, LogError> {
        let body = EventBody {
            seq: self.events.len() as u64,
            prev_hash: self
                .events
                .last()
                .map_or_else(|| GENESIS_HASH.to_string(), |e| e.hash.clone()),
            kind: kind.into(),
            actor,
            payload,
            recorded_at: Utc::now(),
        };
        let hash = body.hash();
        let signature = self.signing_key.sign(hash.as_bytes());
        self.events.push(SignedEvent {
            body,
            hash,
            signature: hex::encode(signature.to_bytes()),
        });
        Ok(self.events.last().expect("just pushed"))
    }

    /// Verify the whole chain against the log's signing key.
    pub fn verify(&self) -> Result<(), LogError> {
        verify_chain(&self.events, &self.verifying_key())
    }
}

/// Verify hashes, signatures, sequence numbers, and links of an event chain.
pub fn verify_chain(events: &[SignedEvent], verifying_key: &VerifyingKey) -> Result<(), LogError> {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (index, event) in events.iter().enumerate() {
        let seq = event.body.seq;
        if seq != index as u64 {
            return Err(LogError::ChainBroken(seq, format!("expected seq {index}")));
        }
        if event.body.prev_hash != expected_prev {
            return Err(LogError::ChainBroken(
                seq,
                "prev_hash does not match".into(),
            ));
        }
        let recomputed = event.body.hash();
        if event.hash != recomputed {
            return Err(LogError::InvalidEvent(seq, "hash mismatch".into()));
        }
        let signature_bytes: [u8; 64] = hex::decode(&event.signature)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| LogError::InvalidEvent(seq, "malformed signature".into()))?;
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key
            .verify(event.hash.as_bytes(), &signature)
            .map_err(|_| LogError::InvalidEvent(seq, "signature does not verify".into()))?;
        expected_prev = event.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_log() -> EventLog {
        let mut log = EventLog::new(EventLog::generate_key());
        let actor = IdentityId::derive("LU-1990-0001");
        log.append(
            "identity.registered",
            actor.clone(),
            serde_json::json!({ "name": "Ada" }),
        )
        .unwrap();
        log.append(
            "document.issued",
            actor,
            serde_json::json!({ "doc": "cert-1" }),
        )
        .unwrap();
        log
    }

    #[test]
    fn appends_linked_signed_events() {
        let log = sample_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log.events()[0].body.prev_hash, GENESIS_HASH);
        assert_eq!(log.events()[1].body.prev_hash, log.events()[0].hash);
        log.verify().unwrap();
    }

    #[test]
    fn detects_tampered_payload() {
        let mut log = sample_log();
        log.events[0].body.payload = serde_json::json!({ "name": "Mallory" });
        assert!(matches!(log.verify(), Err(LogError::InvalidEvent(0, _))));
    }

    #[test]
    fn detects_tampering_with_recomputed_hash() {
        let mut log = sample_log();
        log.events[0].body.payload = serde_json::json!({ "name": "Mallory" });
        log.events[0].hash = log.events[0].body.hash();
        assert!(matches!(log.verify(), Err(LogError::InvalidEvent(0, _))));
    }

    #[test]
    fn detects_removed_event() {
        let mut log = sample_log();
        log.events.remove(0);
        assert!(matches!(log.verify(), Err(LogError::ChainBroken(1, _))));
    }

    #[test]
    fn detects_wrong_key() {
        let log = sample_log();
        let other = EventLog::generate_key().verifying_key();
        assert!(verify_chain(log.events(), &other).is_err());
    }
}
