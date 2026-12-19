//! IBAN validation (ISO 13616), mod-97 checksum — used by the SEPA adapter.

/// Validate an IBAN: uppercase, non-empty country code, length 15..=34, and a
/// valid mod-97 checksum (moves the first 4 chars to the end, maps letters to
/// digits A=10..Z=35).
pub fn validate_iban(iban: &str) -> bool {
    let iban: String = iban
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();
    if !(15..=34).contains(&iban.len()) {
        return false;
    }
    let mut chars = iban.chars();
    let country: String = chars.by_ref().take(2).collect();
    if !country.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Rearrange: first 4 characters to the end.
    let rearranged = format!("{}{}", &iban[4..], &iban[..4]);
    // Map letters to their two-digit values (A=10..Z=35), then checksum mod 97.
    let mut digits = String::new();
    for c in rearranged.chars() {
        if c.is_ascii_uppercase() {
            digits.push_str(&(u32::from(c as u8 - b'A') + 10).to_string());
        } else if c.is_ascii_digit() {
            digits.push(c);
        } else {
            return false;
        }
    }
    let mut remainder = 0u32;
    for c in digits.chars() {
        remainder = (remainder * 10 + c.to_digit(10).unwrap()) % 97;
    }
    remainder == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_known_ibans() {
        assert!(validate_iban("DE89370400440532013000"));
        assert!(validate_iban("GB29 NWBK 6016 1331 9268 19"));
        assert!(validate_iban("FR1420041010050500013M02606"));
    }

    #[test]
    fn rejects_invalid_ibans() {
        assert!(!validate_iban("DE89370400440532013001")); // bad checksum
        assert!(!validate_iban(""));
        assert!(!validate_iban("DE00"));
        assert!(!validate_iban("1234567890123456")); // no country code
    }
}
