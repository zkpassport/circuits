use crate::{
    ADDRESS_METHOD_DOCUMENT_ANDROID, ADDRESS_METHOD_DOCUMENT_IOS,
    ADDRESS_METHOD_SELF_DECLARED_ANDROID, ADDRESS_METHOD_SELF_DECLARED_IOS,
    address_statement_digest, check_canonical_address, HOLDER_LINK_FACE_MATCH,
    HOLDER_LINK_SAME_DOCUMENT,
};
use facematch::constants::{ATTESTATION_TYPE_ADDRESS, FACEMATCH_MODE_STRICT};
use utils::{der, poseidon2_hash_packed, types::DG1Data};

/// The longest address client data: a 64-byte app version and two SHA-512 digests, the hash of
/// the ID's DG2 and the hash of the second document's portrait
pub global ADDRESS_CLIENT_DATA_MAX_LEN: u32 = 288;

/// The verification methods of a platform that attests addresses, one per tier
pub struct Platform {
    document_method: u16,
    self_declared_method: u16,
}

pub global PLATFORM_IOS: Platform = Platform {
    document_method: ADDRESS_METHOD_DOCUMENT_IOS,
    self_declared_method: ADDRESS_METHOD_SELF_DECLARED_IOS,
};
pub global PLATFORM_ANDROID: Platform = Platform {
    document_method: ADDRESS_METHOD_DOCUMENT_ANDROID,
    self_declared_method: ADDRESS_METHOD_SELF_DECLARED_ANDROID,
};

/// How long an address attestation backs a proof: as long as an attested ID's capture does
pub global ADDRESS_ATTESTATION_MAX_AGE_SECONDS: u64 = 30 * 24 * 60 * 60;
/// How far ahead of a proof's date an attestation may be, for the device's clock
pub global ADDRESS_ATTESTATION_MAX_CLOCK_SKEW_SECONDS: u64 = 24 * 60 * 60;

/// The `[2] EXPLICIT` tag that selects `AddressAttestation` in `attestationData`
global ADDRESS_ATTESTATION_TAG: u8 = der::context_tag(2);
/// The `[0]` tag of the optional `secondDocument`
global SECOND_DOCUMENT_TAG: u8 = der::context_tag(0);

/// What a device attests about an address: the ZKPassportAppAttest client data of the address
/// type, whose data is the `[2] AddressAttestation` alternative
pub struct AddressAttestation {
    /// The verification tier: 2 for a document the device read, 3 for a self-declared address
    pub tier: u8,
    /// SHA-256 of the address statement, as `address_statement_digest` computes it
    pub statement_digest: [u8; 32],
    pub identity_dg2_hash: [u8; 64],
    pub identity_dg2_hash_len: u32,
    /// Whether a second document supplied the address, matched to the face by a strict face match
    pub has_second_document: bool,
}

/// Checks attested address client data against the address and the ID that proves identity, and
/// returns the verification method and the holder link the address proof commits to. The client
/// data must already be bound to the device attestation.
///
/// The attestation must name that ID's portrait (its normalized DG2 hash, as `comm_in` opens it),
/// and its statement digest must cover this address, that ID's DG1 and the location reading. A
/// self-declared address carries one reading; a document address carries none.
pub fn check_address_attestation<let N: u32>(
    client_data: [u8; N],
    platform: Platform,
    identity_dg1: DG1Data,
    identity_dg2_hash: Field,
    address: [u8; 256],
    address_len: u32,
    location: [u8; 21],
) -> (u16, u8) {
    let attestation = parse_address_client_data(client_data);
    assert((attestation.tier == 2) | (attestation.tier == 3), "Not an attested address tier");
    let verification_method = if attestation.tier == 2 {
        platform.document_method
    } else {
        platform.self_declared_method
    };

    assert(
        poseidon2_hash_packed(
            attestation.identity_dg2_hash,
            attestation.identity_dg2_hash_len,
        )
            == identity_dg2_hash,
        "The address attestation is for another ID",
    );

    check_canonical_address(address, address_len);

    // A self-declared address carries one location reading; a document address carries none
    if attestation.tier == 2 {
        assert(location == [0; 21], "Only a self-declared address carries a location reading");
    } else {
        assert(location[0] == 1, "A self-declared address needs a location reading");
    }

    assert(
        address_statement_digest(address, address_len, identity_dg1, location)
            == attestation.statement_digest,
        "The address does not match its attestation",
    );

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
///   secondDocument   [0] SEQUENCE { portraitHash DigestInfo, mode FaceMatchMode } OPTIONAL,
///                    -- deviceAttested only
/// }
/// ```
pub fn parse_address_client_data<let N: u32>(client_data: [u8; N]) -> AddressAttestation {
    let (top_len, mut offset) = der::expect(client_data, 0, der::SEQUENCE);
    let end = offset + top_len;
    assert(end <= N, "Client data exceeds its buffer");

    let (version_len, version_offset) = der::expect(client_data, offset, der::INTEGER);
    assert((version_len == 1) & (client_data[version_offset] == 1), "Unknown client data version");

    let (app_version_len, app_version_offset) =
        der::expect(client_data, version_offset + 1, der::UTF8_STRING);
    offset = app_version_offset + app_version_len;

    let (type_len, type_offset) = der::expect(client_data, offset, der::ENUMERATED);
    assert(
        (type_len == 1) & (client_data[type_offset] == ATTESTATION_TYPE_ADDRESS),
        "Attestation is not for an address",
    );

    let (choice_len, choice_offset) =
        der::expect(client_data, type_offset + 1, ADDRESS_ATTESTATION_TAG);
    assert(choice_offset + choice_len == end, "Trailing data after the address attestation");
    let (sequence_len, sequence_offset) = der::expect(client_data, choice_offset, der::SEQUENCE);
    assert(sequence_offset + sequence_len == end, "Malformed address attestation");

    let (tier_len, tier_offset) = der::expect(client_data, sequence_offset, der::ENUMERATED);
    assert(tier_len == 1, "Malformed tier");
    let tier = client_data[tier_offset];

    let (digest_len, digest_offset) = der::expect(client_data, tier_offset + 1, der::OCTET_STRING);
    assert(digest_len == 32, "The address digest must be SHA-256");
    let mut statement_digest = [0 as u8; 32];
    for i in 0..32 {
        statement_digest[i] = client_data[digest_offset + i];
    }

    let (identity_dg2_hash, identity_dg2_hash_len, after_identity) =
        der::read_digest_info(client_data, digest_offset + 32);
    assert(after_identity <= end, "Malformed address attestation");

    let has_second_document = after_identity < end;
    if has_second_document {
        let (match_len, match_offset) =
            der::expect(client_data, after_identity, SECOND_DOCUMENT_TAG);
        assert(match_offset + match_len == end, "Malformed second document match");
        let (inner_len, inner_offset) = der::expect(client_data, match_offset, der::SEQUENCE);
        assert(inner_offset + inner_len == end, "Malformed second document match");

        let (_, _, after_hash) = der::read_digest_info(client_data, inner_offset);
        let (mode_len, mode_offset) = der::expect(client_data, after_hash, der::ENUMERATED);
        assert(
            (mode_len == 1) & (client_data[mode_offset] == FACEMATCH_MODE_STRICT),
            "A second document needs a strict face match",
        );
        assert(mode_offset + 1 == end, "Malformed second document match");
    }
    assert(!has_second_document | (tier == 2), "A self-declared address has no second document");

    AddressAttestation {
        tier,
        statement_digest,
        identity_dg2_hash,
        identity_dg2_hash_len,
        has_second_document,
    }
}

/// Whether an address attested at `attested_at` (seconds) can back a proof dated `current_date`
pub fn is_address_attestation_fresh(attested_at: u64, current_date: u64) -> bool {
    (attested_at <= current_date + ADDRESS_ATTESTATION_MAX_CLOCK_SKEW_SECONDS)
        & (current_date <= attested_at + ADDRESS_ATTESTATION_MAX_AGE_SECONDS)
}

mod tests {
    use crate::attested::{
        ADDRESS_ATTESTATION_MAX_AGE_SECONDS, ADDRESS_ATTESTATION_MAX_CLOCK_SKEW_SECONDS,
        ADDRESS_CLIENT_DATA_MAX_LEN, is_address_attestation_fresh, parse_address_client_data,
    };

    // From the utils package's encodeAddressClientData: a document address with a SHA-256 identity
    // DG2 hash, and an address with a SHA-1 identity hash and a SHA-512 second portrait. The second
    // was encoded as self-declared (tier at byte 24), which a second document now rules out
    global DOCUMENT: [u8; 105] = [
        48, 103, 2, 1, 1, 12, 5, 49, 46, 54, 46, 53, 10, 1, 3, 162, 88, 48, 86, 10, 1, 2, 4, 32,
        100, 169, 143, 121, 220, 178, 197, 61, 140, 105, 174, 235, 210, 102, 26, 177, 14, 203, 38,
        118, 222, 173, 18, 47, 12, 22, 96, 221, 203, 212, 185, 72, 48, 47, 48, 11, 6, 9, 96, 134,
        72, 1, 101, 3, 4, 2, 1, 4, 32, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    ];
    global SECOND_DOCUMENT: [u8; 180] = [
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
    fn test_document_address_from_a_second_document() {
        let mut data = padded(SECOND_DOCUMENT);
        data[24] = 2;
        let parsed = parse_address_client_data(data);

        assert_eq(parsed.tier, 2);
        assert_eq(parsed.statement_digest[0], 0x85);
        assert_eq(parsed.identity_dg2_hash_len, 20);
        assert(parsed.has_second_document);
    }

    #[test]
    fn test_address_attestation_freshness() {
        let now: u64 = 1_765_000_000;

        assert(is_address_attestation_fresh(now - ADDRESS_ATTESTATION_MAX_AGE_SECONDS, now));
        assert(!is_address_attestation_fresh(now - ADDRESS_ATTESTATION_MAX_AGE_SECONDS - 1, now));
        assert(is_address_attestation_fresh(now + ADDRESS_ATTESTATION_MAX_CLOCK_SKEW_SECONDS, now));
        assert(
            !is_address_attestation_fresh(
                now + ADDRESS_ATTESTATION_MAX_CLOCK_SKEW_SECONDS + 1,
                now,
            ),
        );
    }

    #[test(should_fail_with = "A self-declared address has no second document")]
    fn test_self_declared_address_from_a_second_document_fails() {
        let _ = parse_address_client_data(padded(SECOND_DOCUMENT));
    }

    #[test(should_fail_with = "Attestation is not for an address")]
    fn test_face_match_type_fails() {
        let mut data = padded(DOCUMENT);
        data[14] = 2;
        let _ = parse_address_client_data(data);
    }

    #[test(should_fail_with = "A second document needs a strict face match")]
    fn test_regular_mode_second_document_fails() {
        let mut data = padded(SECOND_DOCUMENT);
        data[24] = 2;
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
