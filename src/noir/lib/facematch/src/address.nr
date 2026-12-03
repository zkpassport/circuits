use crate::constants::{ATTESTATION_TYPE_ADDRESS, FACEMATCH_MODE_STRICT};
use proof_of_address::{
    address_statement_digest, AddressRequest, check_address_country, check_canonical_address,
    HOLDER_LINK_FACE_MATCH, HOLDER_LINK_SAME_DOCUMENT,
};
use utils::{poseidon2_hash_packed, types::DG1Data};

/// The platform's offset in a verification method: 200 and 300 on iOS, 201 and 301 on Android
pub global PLATFORM_IOS: u16 = 0;
pub global PLATFORM_ANDROID: u16 = 1;

/// What a device attests about an address: the ZKPassportAppAttest client data of the address
/// type, whose data is the `[2] AddressAttestation` alternative
pub struct AddressAttestation {
    /// The verification tier: 2 for a document the device read, 3 for a self-declared address
    pub tier: u8,
    /// SHA-256 of the address statement
    pub statement_digest: [u8; 32],
    pub identity_dg2_hash: [u8; 64],
    pub identity_dg2_hash_len: u32,
    /// Whether a second document supplied the address, matched to the face by a strict face match
    pub has_second_document: bool,
    pub second_portrait_hash: [u8; 64],
    pub second_portrait_hash_len: u32,
}

/// Checks attested address client data against the address and the ID that proves identity, and
/// returns the verification method and the holder link the address proof commits to. The client
/// data must already be bound to the device attestation.
///
/// The attestation must name that ID's portrait (its normalized DG2 hash, as `comm_in` opens it),
/// and its statement digest must cover this address, its country, that ID's DG1 and the location
/// reading. A self-declared address carries a country and one reading; a document address neither.
pub fn check_address_attestation<let N: u32>(
    client_data: [u8; N],
    platform: u16,
    identity_dg1: DG1Data,
    identity_dg2_hash: Field,
    address: [u8; 256],
    address_len: u32,
    country: [u8; 3],
    location: [u8; 21],
    request: AddressRequest,
) -> (u16, u8) {
    let attestation = parse_address_client_data(client_data);
    assert((attestation.tier == 2) | (attestation.tier == 3), "Not an attested address tier");
    let verification_method = (attestation.tier as u16) * 100 + platform;

    assert(
        poseidon2_hash_packed(
            attestation.identity_dg2_hash,
            attestation.identity_dg2_hash_len,
        )
            == identity_dg2_hash,
        "The address attestation is for another ID",
    );

    check_canonical_address(address, address_len);
    // A self-declared address carries a country and one location reading; a document address
    // carries neither
    if attestation.tier == 2 {
        assert(country == [0, 0, 0], "Only a self-declared address carries a country");
        assert(location == [0; 21], "Only a self-declared address carries a location reading");
    } else {
        assert(location[0] == 1, "A self-declared address needs a location reading");
    }
    assert(
        address_statement_digest(address, address_len, country, identity_dg1, location)
            == attestation.statement_digest,
        "The address does not match its attestation",
    );
    check_address_country(verification_method, request, country);

    let holder_link = if attestation.has_second_document {
        HOLDER_LINK_FACE_MATCH
    } else {
        HOLDER_LINK_SAME_DOCUMENT
    };
    (verification_method, holder_link)
}

/// Parses address client data, every element checked against the schema:
///
/// ```asn
/// ZKPassportAppAttest ::= SEQUENCE {
///   version          INTEGER (1),
///   appVersion       UTF8String,
///   attestationType  AttestationType,  -- address(3)
///   attestationData  [2] EXPLICIT AddressAttestation
/// }
/// AddressAttestation ::= SEQUENCE {
///   tier             VerificationTier, -- deviceAttested(2) | selfDeclared(3)
///   addressDigest    OCTET STRING (SIZE(32)),
///   identityDg2Hash  DigestInfo,
///   secondDocument   [0] SEQUENCE { portraitHash DigestInfo, mode FaceMatchMode } OPTIONAL
/// }
/// ```
pub fn parse_address_client_data<let N: u32>(client_data: [u8; N]) -> AddressAttestation {
    let (top_len, mut offset) = expect_element(client_data, 0, 0x30);
    let end = offset + top_len;
    assert(end <= N, "Client data exceeds its buffer");

    let (version_len, version_offset) = expect_element(client_data, offset, 0x02);
    assert((version_len == 1) & (client_data[version_offset] == 1), "Unknown client data version");
    let (app_version_len, app_version_offset) =
        expect_element(client_data, version_offset + 1, 0x0c);
    offset = app_version_offset + app_version_len;

    let (type_len, type_offset) = expect_element(client_data, offset, 0x0a);
    assert(
        (type_len == 1) & (client_data[type_offset] == ATTESTATION_TYPE_ADDRESS),
        "Attestation is not for an address",
    );

    let (choice_len, choice_offset) = expect_element(client_data, type_offset + 1, 0xa2);
    assert(choice_offset + choice_len == end, "Trailing data after the address attestation");
    let (sequence_len, sequence_offset) = expect_element(client_data, choice_offset, 0x30);
    assert(sequence_offset + sequence_len == end, "Malformed address attestation");

    let (tier_len, tier_offset) = expect_element(client_data, sequence_offset, 0x0a);
    assert(tier_len == 1, "Malformed tier");
    let tier = client_data[tier_offset];

    let (digest_len, digest_offset) = expect_element(client_data, tier_offset + 1, 0x04);
    assert(digest_len == 32, "The address digest must be SHA-256");
    let mut statement_digest = [0 as u8; 32];
    for i in 0..32 {
        statement_digest[i] = client_data[digest_offset + i];
    }

    let (identity_dg2_hash, identity_dg2_hash_len, after_identity) =
        read_digest_info(client_data, digest_offset + 32);
    assert(after_identity <= end, "Malformed address attestation");

    let has_second_document = after_identity < end;
    let mut second_portrait_hash = [0 as u8; 64];
    let mut second_portrait_hash_len = 0;
    if has_second_document {
        let (match_len, match_offset) = expect_element(client_data, after_identity, 0xa0);
        assert(match_offset + match_len == end, "Malformed second document match");
        let (inner_len, inner_offset) = expect_element(client_data, match_offset, 0x30);
        assert(inner_offset + inner_len == end, "Malformed second document match");
        let (hash, hash_len, after_hash) = read_digest_info(client_data, inner_offset);
        let (mode_len, mode_offset) = expect_element(client_data, after_hash, 0x0a);
        assert(
            (mode_len == 1) & (client_data[mode_offset] == FACEMATCH_MODE_STRICT),
            "A second document needs a strict face match",
        );
        assert(mode_offset + 1 == end, "Malformed second document match");
        second_portrait_hash = hash;
        second_portrait_hash_len = hash_len;
    }

    AddressAttestation {
        tier,
        statement_digest,
        identity_dg2_hash,
        identity_dg2_hash_len,
        has_second_document,
        second_portrait_hash,
        second_portrait_hash_len,
    }
}

/// Checks the tag at `offset` and returns the element's content length and where its content
/// starts. Lengths take the short form or one or two long-form bytes.
fn expect_element<let N: u32>(data: [u8; N], offset: u32, tag: u8) -> (u32, u32) {
    assert(data[offset] == tag, "Unexpected tag in client data");
    let first = data[offset + 1];
    if (first & 0x80) == 0 {
        (first as u32, offset + 2)
    } else if first == 0x81 {
        (data[offset + 2] as u32, offset + 3)
    } else {
        assert(first == 0x82, "Unsupported length in client data");
        ((data[offset + 2] as u32) * 256 + data[offset + 3] as u32, offset + 4)
    }
}

/// Reads a DigestInfo: SEQUENCE { AlgorithmIdentifier, OCTET STRING }. Returns the digest padded
/// to 64 bytes, its length (SHA-1 to SHA-512) and the offset after the DigestInfo.
fn read_digest_info<let N: u32>(data: [u8; N], offset: u32) -> ([u8; 64], u32, u32) {
    let (info_len, info_offset) = expect_element(data, offset, 0x30);
    let (algorithm_len, algorithm_offset) = expect_element(data, info_offset, 0x30);
    let (digest_len, digest_offset) = expect_element(data, algorithm_offset + algorithm_len, 0x04);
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

mod tests {
    use crate::address::parse_address_client_data;
    use crate::constants::ADDRESS_CLIENT_DATA_MAX_LEN;

    // From the utils package's encodeAddressClientData: a document address with a SHA-256 identity
    // DG2 hash, and a self-declared one with a SHA-1 identity hash and a SHA-512 second portrait
    global DOCUMENT: [u8; 105] = [
        48, 103, 2, 1, 1, 12, 5, 49, 46, 54, 46, 53, 10, 1, 3, 162, 88, 48, 86, 10, 1, 2, 4, 32,
        100, 169, 143, 121, 220, 178, 197, 61, 140, 105, 174, 235, 210, 102, 26, 177, 14, 203, 38,
        118, 222, 173, 18, 47, 12, 22, 96, 221, 203, 212, 185, 72, 48, 47, 48, 11, 6, 9, 96, 134,
        72, 1, 101, 3, 4, 2, 1, 4, 32, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    ];
    global SELF_DECLARED: [u8; 180] = [
        48, 129, 177, 2, 1, 1, 12, 5, 49, 46, 54, 46, 53, 10, 1, 3, 162, 129, 161, 48, 129, 158, 10,
        1, 3, 4, 32, 133, 46, 196, 46, 245, 172, 224, 81, 81, 15, 50, 101, 92, 157, 162, 155, 149,
        235, 87, 240, 102, 74, 92, 168, 237, 21, 152, 168, 229, 19, 58, 186, 48, 31, 48, 7, 6, 5,
        43, 14, 3, 2, 26, 4, 20, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 160,
        86, 48, 84, 48, 79, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 3, 4, 64, 8, 8, 8, 8, 8, 8,
        8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
        8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 10, 1, 2,
    ];

    fn padded<let N: u32>(bytes: [u8; N]) -> [u8; ADDRESS_CLIENT_DATA_MAX_LEN] {
        let mut out = [0 as u8; ADDRESS_CLIENT_DATA_MAX_LEN];
        for i in 0..N {
            out[i] = bytes[i];
        }
        out
    }

    #[test]
    fn test_document_address() {
        let parsed = parse_address_client_data(padded(DOCUMENT));
        assert_eq(parsed.tier, 2);
        assert_eq(
            parsed.statement_digest,
            [
                100, 169, 143, 121, 220, 178, 197, 61, 140, 105, 174, 235, 210, 102, 26, 177, 14,
                203, 38, 118, 222, 173, 18, 47, 12, 22, 96, 221, 203, 212, 185, 72,
            ],
        );
        assert_eq(parsed.identity_dg2_hash_len, 32);
        assert_eq(parsed.identity_dg2_hash[31], 7);
        assert_eq(parsed.identity_dg2_hash[32], 0);
        assert(!parsed.has_second_document);
    }

    #[test]
    fn test_self_declared_address_from_a_second_document() {
        let parsed = parse_address_client_data(padded(SELF_DECLARED));
        assert_eq(parsed.tier, 3);
        assert_eq(parsed.statement_digest[0], 0x85);
        assert_eq(parsed.identity_dg2_hash_len, 20);
        assert(parsed.has_second_document);
        assert_eq(parsed.second_portrait_hash_len, 64);
        assert_eq(parsed.second_portrait_hash[63], 8);
    }

    #[test(should_fail_with = "Attestation is not for an address")]
    fn test_face_match_type_fails() {
        let mut data = padded(DOCUMENT);
        data[14] = 2;
        let _ = parse_address_client_data(data);
    }

    #[test(should_fail_with = "A second document needs a strict face match")]
    fn test_regular_mode_second_document_fails() {
        let mut data = padded(SELF_DECLARED);
        data[179] = 1;
        let _ = parse_address_client_data(data);
    }

    #[test(should_fail_with = "The address digest must be SHA-256")]
    fn test_short_digest_fails() {
        let mut data = padded(DOCUMENT);
        data[23] = 31;
        let _ = parse_address_client_data(data);
    }
}
