//! Documents — a signed, timestamped record that a subject signed a document
//! hash (QES-lite: platform-attested signing with a tamper-evident timestamp,
//! where the event chain itself provides the timestamp proof).
//!
//! Also provides a [`SignedTimestamp`] token (TSA-like): a signed attestation
//! binding a hash to a point in time.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;
use crate::vc::{ISSUER_DID, Proof};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedDocument {
    pub document_id: Uuid,
    pub subject: IdentityId,
    pub hash: String,
    pub signed_at: DateTime<Utc>,
}

impl SignedDocument {
    /// Rebuild signed documents from `document.signed` events.
    pub fn project(events: &[SignedEvent]) -> Vec<Self> {
        events
            .iter()
            .filter(|event| event.body.kind == "document.signed")
            .filter_map(|event| {
                let payload = &event.body.payload;
                let document_id = payload
                    .get("document_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| Uuid::parse_str(raw).ok())?;
                let subject = payload
                    .get("subject_id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|raw| IdentityId::parse(raw).ok())?;
                let hash = payload
                    .get("hash")
                    .and_then(serde_json::Value::as_str)?
                    .to_string();
                Some(Self {
                    document_id,
                    subject,
                    hash,
                    signed_at: event.body.recorded_at,
                })
            })
            .collect()
    }

    /// SHA-256 hex digest of document content.
    pub fn hash_content(content: &str) -> String {
        hex::encode(Sha256::digest(content.as_bytes()))
    }
}

/// A timestamp token binding a hash to a point in time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimestampToken {
    pub hash: String,
    pub timestamped_at: DateTime<Utc>,
}

/// A signed timestamp token (TSA-like, Ed25519 instead of RFC 3161 CMS).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedTimestamp {
    #[serde(flatten)]
    pub token: TimestampToken,
    pub proof: Proof,
}

impl SignedTimestamp {
    pub fn issue(token: TimestampToken, signing_key: &SigningKey) -> Self {
        let digest = Sha256::digest(
            serde_json::to_vec(&token).expect("timestamp token is always serializable"),
        );
        let signature = signing_key.sign(&digest);
        Self {
            token,
            proof: Proof {
                proof_type: "Ed25519Signature2020".to_string(),
                created: Utc::now(),
                verification_method: format!("{ISSUER_DID}#key-1"),
                proof_value: hex::encode(signature.to_bytes()),
            },
        }
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> bool {
        let digest = Sha256::digest(
            serde_json::to_vec(&self.token).expect("timestamp token is always serializable"),
        );
        let Ok(bytes) = hex::decode(&self.proof.proof_value) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&bytes) else {
            return false;
        };
        verifying_key.verify(&digest, &signature).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_log::EventLog;
    use serde_json::json;

    #[test]
    fn hash_and_project() {
        let hash = SignedDocument::hash_content("hello");
        assert_eq!(hash.len(), 64);

        let mut log = EventLog::new(EventLog::generate_key());
        let subject = IdentityId::derive("LU-1990-0001");
        log.append(
            "document.signed",
            subject.clone(),
            json!({ "document_id": Uuid::new_v4(), "subject_id": subject, "hash": hash }),
        )
        .unwrap();
        let docs = SignedDocument::project(log.events());
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].hash, hash);
    }

    #[test]
    fn signed_timestamp_round_trips() {
        let key = EventLog::generate_key();
        let token = TimestampToken {
            hash: "abc".to_string(),
            timestamped_at: Utc::now(),
        };
        let signed = SignedTimestamp::issue(token, &key);
        assert!(signed.verify(&key.verifying_key()));
    }
}
