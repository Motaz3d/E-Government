//! Verifiable Credentials (W3C VC) — a minimal POC.
//!
//! A credential carries claims about a subject, issued by the platform and
//! signed with its Ed25519 key. The signature covers the canonical serialization
//! of the credential (without its proof), so any tampering breaks verification.

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::identity::IdentityId;

/// The issuer DID used for credentials issued by this platform.
/// Equal to `IdentityId::derive("egov-issuer")`.
pub const ISSUER_DID: &str = "did:egov:6e175f1facf7caa0c2f59adc8654b50d";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Credential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: String,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub issuer: IdentityId,
    pub issuance_date: DateTime<Utc>,
    pub subject: IdentityId,
    pub claims: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub created: DateTime<Utc>,
    pub verification_method: String,
    /// Hex-encoded Ed25519 signature over the SHA-256 of the credential.
    pub proof_value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedCredential {
    #[serde(flatten)]
    pub credential: Credential,
    pub proof: Proof,
}

impl Credential {
    pub fn new(
        issuer: IdentityId,
        subject: IdentityId,
        credential_type: impl Into<String>,
        claims: Value,
    ) -> Self {
        Self {
            context: vec![
                "https://www.w3.org/2018/credentials/v1".to_string(),
                "https://egov.example/contexts/credentials/v1".to_string(),
            ],
            id: format!("urn:uuid:{}", Uuid::new_v4()),
            types: vec!["VerifiableCredential".to_string(), credential_type.into()],
            issuer,
            issuance_date: Utc::now(),
            subject,
            claims,
        }
    }

    fn signing_input(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("credential is always serializable")
    }
}

impl SignedCredential {
    pub fn issue(credential: Credential, signing_key: &SigningKey) -> Self {
        let digest = Sha256::digest(credential.signing_input());
        let signature = signing_key.sign(&digest);
        Self {
            credential,
            proof: Proof {
                proof_type: "Ed25519Signature2020".to_string(),
                created: Utc::now(),
                verification_method: format!("{ISSUER_DID}#key-1"),
                proof_value: hex::encode(signature.to_bytes()),
            },
        }
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> bool {
        let digest = Sha256::digest(self.credential.signing_input());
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

    fn sample() -> (SignedCredential, EventLog) {
        let log = EventLog::new(EventLog::generate_key());
        let issuer = IdentityId::derive("egov-issuer");
        let subject = IdentityId::derive("LU-1990-0001");
        let credential = Credential::new(
            issuer,
            subject,
            "EducationalCertificate",
            serde_json::json!({ "degree": "BSc Computer Science", "year": 2026 }),
        );
        let signed = SignedCredential::issue(credential, log.signing_key());
        (signed, log)
    }

    #[test]
    fn issued_credential_verifies() {
        let (signed, log) = sample();
        assert!(signed.verify(&log.verifying_key()));
        assert_eq!(signed.credential.types[1], "EducationalCertificate");
        assert_eq!(signed.credential.claims["degree"], "BSc Computer Science");
    }

    #[test]
    fn tampered_credential_fails_verification() {
        let (mut signed, log) = sample();
        signed.credential.claims["degree"] = serde_json::json!("PhD");
        assert!(!signed.verify(&log.verifying_key()));
    }

    #[test]
    fn wrong_key_fails_verification() {
        let (signed, _log) = sample();
        let other = EventLog::generate_key().verifying_key();
        assert!(!signed.verify(&other));
    }
}
