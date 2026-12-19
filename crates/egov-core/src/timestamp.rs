//! RFC 3161 timestamp-request (`TimeStampReq`) DER encoding and minimal
//! `TimeStampResp` status parsing (POC).
//!
//! Full `TimeStampResp`/CMS signature and certificate-chain verification is a
//! production follow-up requiring a TSA endpoint and a trust anchor.

/// Build an RFC 3161 `TimeStampReq` (DER) for a SHA-256 message imprint.
pub fn build_timestamp_request_der(hashed_message: &[u8]) -> Vec<u8> {
    // SHA-256 object identifier: 2.16.840.1.101.3.4.2.1
    let oid: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let oid_tlv = tlv(0x06, oid);

    // AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters NULL }
    let null = [0x05, 0x00];
    let mut alg_content = Vec::new();
    alg_content.extend(&oid_tlv);
    alg_content.extend(&null);
    let alg = tlv(0x30, &alg_content);

    // MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage OCTET STRING }
    let mut imprint_content = Vec::new();
    imprint_content.extend(&alg);
    imprint_content.extend(&tlv(0x04, hashed_message));
    let imprint = tlv(0x30, &imprint_content);

    // TimeStampReq ::= SEQUENCE {
    //   version INTEGER { v1(1) }, messageImprint, nonce INTEGER, certReq BOOLEAN }
    let mut req_content = Vec::new();
    req_content.extend(&tlv(0x02, &[0x01])); // version 1
    req_content.extend(&imprint);
    req_content.extend(&tlv(0x02, &[0x01])); // nonce 1 (static for the POC)
    req_content.extend(&[0x01, 0x01, 0x00]); // certReq FALSE
    tlv(0x30, &req_content)
}

/// Extract the PKIStatus from an RFC 3161 `TimeStampResp` DER encoding.
///
/// Status values: 0 = granted, 1 = grantedWithMods, 2 = rejection, 3 = waiting.
pub fn parse_timestamp_response_status(der: &[u8]) -> Option<u8> {
    // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, ... }
    let (content, _) = read_sequence(der)?;
    // PKIStatusInfo ::= SEQUENCE { status PKIStatus, ... }
    let (status_info, _) = read_sequence(content)?;
    // PKIStatus ::= INTEGER
    read_integer(status_info)
}

fn read_sequence(input: &[u8]) -> Option<(&[u8], usize)> {
    if input.first() != Some(&0x30) {
        return None;
    }
    let len = *input.get(1)? as usize;
    let content = input.get(2..2 + len)?;
    Some((content, 2 + len))
}

fn read_integer(input: &[u8]) -> Option<u8> {
    if input.first() != Some(&0x02) {
        return None;
    }
    let len = *input.get(1)? as usize;
    let value = input.get(2..2 + len)?;
    value.last().copied()
}

/// Encode a tag-length-value element (short-form lengths only).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let mut len_bytes = content.len().to_be_bytes().to_vec();
        while len_bytes.first() == Some(&0) {
            len_bytes.remove(0);
        }
        out.push(0x80 | len_bytes.len() as u8);
        out.extend(&len_bytes);
    }
    out.extend(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_sequence_with_sha256_imprint() {
        let hash = [0xABu8; 32];
        let req = build_timestamp_request_der(&hash);
        assert_eq!(req[0], 0x30, "must be a SEQUENCE");
        let oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        assert!(req.windows(oid.len()).any(|w| w == oid));
        assert!(req.windows(hash.len()).any(|w| w == hash));
    }

    #[test]
    fn parses_granted_and_rejection_status() {
        // TimeStampResp { status PKIStatusInfo { status INTEGER 0 } }
        let granted = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00];
        assert_eq!(parse_timestamp_response_status(&granted), Some(0));

        let rejection = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
        assert_eq!(parse_timestamp_response_status(&rejection), Some(2));
    }
}
