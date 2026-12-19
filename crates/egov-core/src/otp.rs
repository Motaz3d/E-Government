//! Time-based One-Time Password (TOTP, RFC 6238) — POC.
//!
//! Uses HMAC-SHA1, a 30-second time step, and 6 digits by default. The same
//! code works in authenticator apps (Google Authenticator, Aegis, etc.).

use hmac::{Hmac, KeyInit, Mac};
use rand_core::RngCore;
use sha1::Sha1;

/// The default TOTP time step (seconds).
pub const STEP_SECS: u64 = 30;
/// The default number of digits.
pub const DIGITS: u32 = 6;

/// Generate a random 20-byte TOTP secret.
pub fn generate_secret() -> Vec<u8> {
    let mut secret = [0u8; 20];
    rand_core::OsRng.fill_bytes(&mut secret);
    secret.to_vec()
}

/// Compute the TOTP code for a given secret and time step.
pub fn totp(secret: &[u8], time_step: u64, digits: u32) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&time_step.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let offset = (result[19] & 0x0f) as usize;
    let binary = ((u32::from(result[offset]) & 0x7f) << 24)
        | (u32::from(result[offset + 1]) << 16)
        | (u32::from(result[offset + 2]) << 8)
        | u32::from(result[offset + 3]);
    binary % 10u32.pow(digits)
}

/// Verify a code against the secret, allowing a window of time steps around now.
pub fn verify_totp(
    secret: &[u8],
    code: u32,
    now_secs: u64,
    step: u64,
    digits: u32,
    window: i64,
) -> bool {
    let current = (now_secs / step) as i64;
    for offset in -window..=window {
        let time_step = (current + offset).max(0) as u64;
        if totp(secret, time_step, digits) == code {
            return true;
        }
    }
    false
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode bytes as unpadded RFC 4648 base32 (for provisioning URIs / QR codes).
pub fn base32_encode(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len().div_ceil(5) * 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            output.push(BASE32[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(BASE32[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    output
}

/// Decode unpadded RFC 4648 base32.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut output = Vec::new();
    for ch in input.bytes() {
        let value = BASE32.iter().position(|&b| b == ch)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            output.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(output)
}

/// Build a `otpauth://` provisioning URI.
pub fn otpauth_uri(issuer: &str, account: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_base32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test vectors (8 digits, HMAC-SHA1).
    #[test]
    fn rfc6238_test_vectors() {
        let secret = b"12345678901234567890";
        let cases = [
            (59, 94287082),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ];
        for (time, expected) in cases {
            assert_eq!(totp(secret, time / 30, 8), expected, "time {time}");
        }
    }

    #[test]
    fn verify_accepts_within_window() {
        let secret = generate_secret();
        let now = 1_700_000_000u64;
        let code = totp(&secret, now / STEP_SECS, DIGITS);
        assert!(verify_totp(&secret, code, now, STEP_SECS, DIGITS, 1));
        assert!(verify_totp(&secret, code, now + 30, STEP_SECS, DIGITS, 1));
        assert!(!verify_totp(&secret, code, now + 90, STEP_SECS, DIGITS, 1));
    }

    #[test]
    fn base32_matches_known_value() {
        // Base32 of ASCII "12345678901234567890" is the well-known Aegis/GA test secret.
        assert_eq!(
            base32_encode(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }
}
