//! Verifiable Credentials (W3C VC) — a minimal POC.
//!
//! A credential carries claims about a subject, issued by the platform and
//! signed with its Ed25519 key. The signature covers the canonical serialization
//! of the credential (without its proof), so any tampering breaks verification.
//!
//! A W3C [StatusList2021](https://www.w3.org/TR/vc-status-list/) bitstring is
//! also produced and signed, so revocation can be checked standalone.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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

/// A W3C StatusList2021 revocation list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusList2021 {
    pub id: String,
    #[serde(rename = "statusPurpose")]
    pub status_purpose: String,
    #[serde(rename = "encodedList")]
    pub encoded_list: String,
    pub size: usize,
    pub issuer: IdentityId,
    #[serde(rename = "issuanceDate")]
    pub issuance_date: DateTime<Utc>,
}

/// A signed StatusList2021 (so it can be published and verified standalone).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedStatusList {
    #[serde(flatten)]
    pub status_list: StatusList2021,
    pub proof: Proof,
}

impl SignedStatusList {
    pub fn issue(status_list: StatusList2021, signing_key: &SigningKey) -> Self {
        let digest = Sha256::digest(
            serde_json::to_vec(&status_list).expect("status list is always serializable"),
        );
        let signature = signing_key.sign(&digest);
        Self {
            status_list,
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
            serde_json::to_vec(&self.status_list).expect("status list is always serializable"),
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

/// Pack the revoked indices into a StatusList2021 bitstring.
///
/// Bits are packed most-significant-bit first, so `revoked` index `i` sets bit
/// `i % 8` within byte `i / 8`.
fn encode_status_list(size: usize, revoked: &HashSet<usize>) -> Vec<u8> {
    let mut bytes = vec![0u8; size.div_ceil(8)];
    for &index in revoked {
        if index < size {
            let byte = index / 8;
            let bit = index % 8;
            bytes[byte] |= 0x80 >> bit;
        }
    }
    bytes
}

/// Build a base64url-encoded StatusList2021 bitstring.
pub fn build_revocation_list(size: usize, revoked: &HashSet<usize>) -> String {
    URL_SAFE_NO_PAD.encode(encode_status_list(size, revoked))
}

/// A selective-disclosure attestation: the platform re-attests a subset of a
/// credential's claims (Diia / DigiLocker "share one field" pattern).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Disclosure {
    pub subject: IdentityId,
    pub credential_id: String,
    pub claims: Value,
    pub issued_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedDisclosure {
    #[serde(flatten)]
    pub disclosure: Disclosure,
    pub proof: Proof,
}

impl SignedDisclosure {
    pub fn issue(disclosure: Disclosure, signing_key: &SigningKey) -> Self {
        let digest = Sha256::digest(
            serde_json::to_vec(&disclosure).expect("disclosure is always serializable"),
        );
        let signature = signing_key.sign(&digest);
        Self {
            disclosure,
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
            serde_json::to_vec(&self.disclosure).expect("disclosure is always serializable"),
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

    #[test]
    fn status_list_packs_bits_msb_first() {
        let mut revoked = HashSet::new();
        revoked.insert(0);
        revoked.insert(9);
        // 8 entries -> 2 bytes; bits 0 and 1 (index 9) set.
        let encoded = build_revocation_list(16, &revoked);
        let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        assert_eq!(bytes[0], 0b1000_0000); // index 0
        assert_eq!(bytes[1], 0b0100_0000); // index 9 -> bit 1 of byte 1
    }

    #[test]
    fn signed_status_list_verifies() {
        let log = EventLog::new(EventLog::generate_key());
        let status_list = StatusList2021 {
            id: "did:egov:issuer/status/revocation".to_string(),
            status_purpose: "revocation".to_string(),
            encoded_list: build_revocation_list(16, &HashSet::new()),
            size: 16,
            issuer: IdentityId::derive("egov-issuer"),
            issuance_date: Utc::now(),
        };
        let signed = SignedStatusList::issue(status_list, log.signing_key());
        assert!(signed.verify(&log.verifying_key()));
    }
}
