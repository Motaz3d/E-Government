//! Encryption-at-rest for the platform signing keys (POC).
//!
//! A key is derived from `EGOV_KEY_PASSPHRASE` with Argon2id and used to
//! encrypt key seeds with AES-256-GCM. The salt, nonce, and ciphertext are
//! stored together; the passphrase is never persisted.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand_core::RngCore;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// The passphrase used to derive the at-rest encryption key.
pub fn passphrase() -> Vec<u8> {
    std::env::var("EGOV_KEY_PASSPHRASE")
        .unwrap_or_else(|_| {
            tracing::warn!("EGOV_KEY_PASSPHRASE not set; using a development passphrase");
            "egov-dev-key-change-me".to_string()
        })
        .into_bytes()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes
}

fn derive_key(passphrase: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase, salt, &mut key)
        .expect("Argon2id key derivation must succeed");
    key
}

/// Encrypt `plaintext` with AES-256-GCM under a key derived from the passphrase.
///
/// Returns `(salt, nonce, ciphertext)`.
pub fn encrypt(plaintext: &[u8], passphrase: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let salt = random_bytes::<SALT_LEN>();
    let nonce = random_bytes::<NONCE_LEN>();
    let key = derive_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("AES-256 key length is fixed");
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext)
        .expect("AES-GCM encryption must succeed");
    (salt.to_vec(), nonce.to_vec(), ciphertext)
}

/// Decrypt a ciphertext produced by [`encrypt`].
pub fn decrypt(salt: &[u8], nonce: &[u8], ciphertext: &[u8], passphrase: &[u8]) -> Option<Vec<u8>> {
    let key = derive_key(passphrase, salt);
    let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
    cipher.decrypt(Nonce::from_slice(nonce), ciphertext).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_wrong_passphrase() {
        let secret = b"signing-key-seed-32-bytes------";
        let (salt, nonce, ciphertext) = encrypt(secret, b"correct horse");
        assert_ne!(ciphertext, secret);

        assert_eq!(
            decrypt(&salt, &nonce, &ciphertext, b"correct horse").unwrap(),
            secret
        );
        assert!(decrypt(&salt, &nonce, &ciphertext, b"wrong").is_none());
    }
}
