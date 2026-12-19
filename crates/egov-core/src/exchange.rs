//! Signed data-exchange response (X-Road-lite): the platform attests the
//! released data, so the consuming organization can verify authenticity and
//! integrity end-to-end.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::identity::IdentityId;
use crate::vc::{ISSUER_DID, Proof};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataResponse {
    pub subject: IdentityId,
    pub grantee: IdentityId,
    pub scope: String,
    pub value: Value,
    pub issued_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedDataResponse {
    #[serde(flatten)]
    pub response: DataResponse,
    pub proof: Proof,
}

impl SignedDataResponse {
    pub fn issue(response: DataResponse, signing_key: &SigningKey) -> Self {
        let digest = Sha256::digest(
            serde_json::to_vec(&response).expect("data response is always serializable"),
        );
        let signature = signing_key.sign(&digest);
        Self {
            response,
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
            serde_json::to_vec(&self.response).expect("data response is always serializable"),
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
    fn signed_response_round_trips() {
        let key = EventLog::generate_key();
        let response = DataResponse {
            subject: IdentityId::derive("LU-1990-0001"),
            grantee: IdentityId::derive("LU-agency-1"),
            scope: "name".to_string(),
            value: json!("Ada"),
            issued_at: Utc::now(),
        };
        let signed = SignedDataResponse::issue(response, &key);
        assert!(signed.verify(&key.verifying_key()));
    }
}
