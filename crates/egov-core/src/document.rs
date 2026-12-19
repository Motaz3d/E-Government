//! Documents — a signed, timestamped record that a subject signed a document
//! hash (QES-lite: platform-attested signing with a tamper-evident timestamp,
//! where the event chain itself provides the timestamp proof).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::event_log::SignedEvent;
use crate::identity::IdentityId;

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
}
