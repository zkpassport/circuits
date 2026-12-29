// DER, the encoding of X.509 certificates and of the attestations phones sign. Each element is a
// tag byte, a length, then the content. A tag byte holds the tag's class in its top two bits, whether
// the element contains other elements, then the tag number.

pub global CONTEXT_SPECIFIC: u8 = 0x80;
pub global CONSTRUCTED: u8 = 0x20;
/// A tag number of all ones in the first tag byte means the number continues in the next byte
pub global HIGH_TAG_NUMBER: u8 = 0x1f;
/// A length byte with this bit set counts the length bytes that follow in its low bits
pub global LONG_FORM: u8 = 0x80;

pub global BOOLEAN: u8 = 0x01;
pub global INTEGER: u8 = 0x02;
pub global BIT_STRING: u8 = 0x03;
pub global OCTET_STRING: u8 = 0x04;
pub global NULL: u8 = 0x05;
pub global OBJECT_IDENTIFIER: u8 = 0x06;
pub global ENUMERATED: u8 = 0x0a;
pub global UTF8_STRING: u8 = 0x0c;
pub global SEQUENCE: u8 = CONSTRUCTED | 0x10;
pub global SET: u8 = CONSTRUCTED | 0x11;

/// The tag byte of a constructed `[number]` element in a schema
pub fn context_tag(number: u8) -> u8 {
    CONTEXT_SPECIFIC | CONSTRUCTED | number
}

/// Checks that the element at `offset` has a one-byte `tag`. Returns its content length and the
/// offset where its content starts.
pub fn expect<let N: u32>(data: [u8; N], offset: u32, tag: u8) -> (u32, u32) {
    assert(data[offset] == tag, "Unexpected DER tag");
    let (content_len, consumed) = read_length(data, offset + 1);
    (content_len, offset + 1 + consumed)
}

/// Advance from a TLV's tag octet (at `pos`) past the whole element (skip it entirely).
/// Assumes a single-byte tag.
pub fn skip_element<let N: u32>(data: [u8; N], pos: u32) -> u32 {
    let (len, consumed) = read_length(data, pos + 1);
    pos + 1 + consumed + len
}

/// Reads a DigestInfo: SEQUENCE { AlgorithmIdentifier, OCTET STRING }. Returns the digest padded
/// to 64 bytes, its length (SHA-1 to SHA-512) and the offset after the DigestInfo.
pub fn read_digest_info<let N: u32>(data: [u8; N], offset: u32) -> ([u8; 64], u32, u32) {
    let (info_len, info_offset) = expect(data, offset, SEQUENCE);
    let (algorithm_len, algorithm_offset) = expect(data, info_offset, SEQUENCE);
    let (digest_len, digest_offset) = expect(data, algorithm_offset + algorithm_len, OCTET_STRING);
    assert(
        (digest_len == 20)
            | (digest_len == 28)
            | (digest_len == 32)
            | (digest_len == 48)
            | (digest_len == 64),
        "Invalid digest length",
    );
    assert(digest_offset + digest_len == info_offset + info_len, "Malformed DigestInfo");

    let mut digest = [0 as u8; 64];
    for i in 0..64 {
        if i < digest_len {
            digest[i] = data[digest_offset + i];
        }
    }

    (digest, digest_len, digest_offset + digest_len)
}

/// Read a DER length field whose first octet is at `data[pos]`.
///
/// Returns `(content_length, length_octets_consumed)` where the consumed count covers
/// the length octets only (not the preceding tag). Supports the short form and the 1-
/// and 2-byte long forms, which spans every field encountered in the X.509 certificates
/// and Android attestation structures parsed here (content lengths up to 65535).
pub fn read_length<let N: u32>(data: [u8; N], pos: u32) -> (u32, u32) {
    let (content_len, consumed) = read_ber_length(data, pos);
    if (data[pos] & LONG_FORM) != 0 {
        // DER minimality: long form only for values >= 128, with a non-zero leading octet.
        assert(content_len >= 128, "Non-minimal DER length encoding");
        assert(data[pos + 1] != 0, "Non-minimal DER length encoding");
    }
    (content_len, consumed)
}

/// Reads a BER length field like `read_length`, accepting the long form for any value
pub fn read_ber_length<let N: u32>(data: [u8; N], pos: u32) -> (u32, u32) {
    let first: u8 = data[pos];
    let mut content_len: u32 = 0;
    let mut consumed: u32 = 1;
    if (first & LONG_FORM) == 0 {
        content_len = first as u32;
    } else {
        let nlen: u32 = (first & !LONG_FORM) as u32;
        assert((nlen == 1) | (nlen == 2), "Unsupported DER length form");
        for i in 0..2 {
            if i < nlen {
                content_len = content_len * 256 + data[pos + 1 + i] as u32;
            }
        }
        consumed = 1 + nlen;
    }
    (content_len, consumed)
}

/// Reads the serial number of a certificate from its TBS, as an integer. Serials are at most
/// 20 octets (RFC 5280), plus a leading zero when the top bit is set, so they fit in a Field.
pub fn get_tbs_serial_number<let TBS_MAX_LEN: u32>(tbs: [u8; TBS_MAX_LEN]) -> Field {
    let mut p = expect(tbs, 0, SEQUENCE).1;
    if tbs[p] == context_tag(0) {
        p = skip_element(tbs, p);
    }
    assert(tbs[p] == INTEGER, "serialNumber INTEGER not found");
    let len = tbs[p + 1] as u32;
    assert((len >= 1) & (len <= 21), "serialNumber too long");
    assert((len < 21) | (tbs[p + 2] == 0), "serialNumber too long");
    let mut serial: Field = 0;
    for i in 0..21 {
        if i < len {
            serial = serial * 256 + tbs[p + 2 + i] as Field;
        }
    }
    serial
}

mod tests {
    use super::{
        context_tag, expect, get_tbs_serial_number, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING,
        read_digest_info, read_length, SEQUENCE, SET, skip_element,
    };

    #[test]
    fn test_tags_have_their_der_values() {
        assert_eq(SEQUENCE, 0x30);
        assert_eq(SET, 0x31);
        assert_eq(context_tag(0), 0xa0);
        assert_eq(context_tag(2), 0xa2);
    }

    #[test]
    fn test_read_digest_info_returns_the_padded_digest() {
        // id-sha256, 2.16.840.1.101.3.4.2.1
        let sha256_oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        let oid_len = sha256_oid.len() as u8;
        let algorithm = [SEQUENCE, 2 + oid_len, OBJECT_IDENTIFIER, oid_len].concat(sha256_oid);
        let digest_element = [OCTET_STRING, 32].concat([0x11; 32]);
        let data = [SEQUENCE, (algorithm.len() + digest_element.len()) as u8]
            .concat(algorithm)
            .concat(digest_element);

        let (digest, digest_len, end) = read_digest_info(data, 0);
        assert_eq(digest_len, 32);
        assert_eq(end, data.len());
        assert_eq(digest[31], 0x11);
        assert_eq(digest[32], 0);
    }

    #[test]
    fn test_expect_returns_the_content() {
        let data: [u8; 4] = [0x30, 0x02, 0x05, 0x00];
        let (len, content) = expect(data, 0, SEQUENCE);
        assert_eq(len, 2);
        assert_eq(content, 2);
    }

    #[test(should_fail_with = "Unexpected DER tag")]
    fn test_expect_rejects_another_tag() {
        let data: [u8; 2] = [0x31, 0x00];
        let _ = expect(data, 0, SEQUENCE);
    }

    #[test]
    fn test_skip_element_returns_the_offset_after_it() {
        let data: [u8; 5] = [INTEGER, 0x02, 0x01, 0x02, SEQUENCE];
        assert_eq(skip_element(data, 0), 4);
    }

    #[test]
    fn test_get_tbs_serial_number_after_the_version() {
        let version = [context_tag(0), 0x03, INTEGER, 0x01, 0x02];
        let tbs = [SEQUENCE, 0x09].concat(version).concat([INTEGER, 0x02, 0x12, 0x34]);
        assert_eq(get_tbs_serial_number(tbs), 0x1234);
    }

    #[test]
    fn test_get_tbs_serial_number_without_a_version() {
        let tbs: [u8; 6] = [SEQUENCE, 0x04, INTEGER, 0x02, 0x12, 0x34];
        assert_eq(get_tbs_serial_number(tbs), 0x1234);
    }

    #[test]
    fn test_get_tbs_serial_number_of_20_bytes() {
        let tbs = [SEQUENCE, 0x17, INTEGER, 0x15, 0x00].concat([0xff; 20]);
        assert_eq(get_tbs_serial_number(tbs), 0xffffffffffffffffffffffffffffffffffffffff);
    }

    #[test(should_fail_with = "serialNumber too long")]
    fn test_get_tbs_serial_number_rejects_21_bytes() {
        let tbs = [SEQUENCE, 0x17, INTEGER, 0x15, 0x01].concat([0xff; 20]);
        let _ = get_tbs_serial_number(tbs);
    }

    #[test]
    fn test_read_length_short_form() {
        // Single-octet length < 128 encodes the length directly in its low 7 bits.
        let data: [u8; 2] = [0x1E, 0x00]; // length 30
        let (len, consumed) = read_length(data, 0);
        assert_eq(len, 30);
        assert_eq(consumed, 1);
    }

    #[test]
    fn test_read_length_long_form_1_byte() {
        // 0x81 => one following length octet; 0x80 = 128.
        let data: [u8; 2] = [0x81, 0x80];
        let (len, consumed) = read_length(data, 0);
        assert_eq(len, 128);
        assert_eq(consumed, 2);
    }

    #[test]
    fn test_read_length_long_form_2_bytes() {
        // 0x82 => two following length octets; 0x01 0x41 = 321. Placed at a non-zero
        // position to mirror real usage (reading the length after a tag octet).
        let data: [u8; 5] = [0xAA, 0xBB, 0x82, 0x01, 0x41];
        let (len, consumed) = read_length(data, 2);
        assert_eq(len, 321);
        assert_eq(consumed, 3);
    }

    #[test(should_fail_with = "Unsupported DER length form")]
    fn test_read_length_rejects_unsupported_form() {
        // 0x83 => three following length octets, which is beyond what this reader (and the
        // certificates/attestations it parses) supports.
        let data: [u8; 4] = [0x83, 0x01, 0x00, 0x00];
        let _ = read_length(data, 0);
    }

    #[test(should_fail_with = "Non-minimal DER length encoding")]
    fn test_read_length_rejects_non_minimal_long_form() {
        // 0x81 0x7F: long form for 127, which the short form encodes in a single octet.
        let data: [u8; 2] = [0x81, 0x7F];
        let _ = read_length(data, 0);
    }

    #[test(should_fail_with = "Non-minimal DER length encoding")]
    fn test_read_length_rejects_leading_zero_octet() {
        // 0x82 0x00 0xFF: two octets with a leading zero for 255, which fits in one octet.
        let data: [u8; 3] = [0x82, 0x00, 0xFF];
        let _ = read_length(data, 0);
    }
}
