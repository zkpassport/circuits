// Expected values come from the utils package: formatAddressCommittedInputs, the address
// commitments and getAddressStatementDigest, for the same inputs
use crate::{
    aadhaar_anchors, ADDRESS_COMMITTED_INPUTS_LEN, ADDRESS_METHOD_AADHAAR, ADDRESS_METHOD_CHIP,
    ADDRESS_METHOD_DOCUMENT_ANDROID, ADDRESS_METHOD_DOCUMENT_IOS,
    ADDRESS_METHOD_SELF_DECLARED_ANDROID, ADDRESS_METHOD_SELF_DECLARED_IOS,
    address_statement_digest, AddressCore, attested_anchors, calculate_param_commitment,
    calculate_param_commitment_sha2, CANONICAL_ADDRESS_MAX_LEN, check_canonical_address,
    check_committed_inputs, committed_inputs, HOLDER_LINK_FACE_MATCH, HOLDER_LINK_SAME_DOCUMENT,
    lines_to_canonical_address, unsafe_format_committed_inputs,
};

// "51147 KÖLN\nHEIDESTRASSE 17", version byte first
global ADDRESS_BYTES: [u8; 28] = [
    0x01, 0x35, 0x31, 0x31, 0x34, 0x37, 0x20, 0x4b, 0xc3, 0x96, 0x4c, 0x4e, 0x0a, 0x48, 0x45, 0x49,
    0x44, 0x45, 0x53, 0x54, 0x52, 0x41, 0x53, 0x53, 0x45, 0x20, 0x31, 0x37,
];

// 50.93, 6.96, 3000 m, 1796206947
global LOCATION: [u8; 21] = [
    0x01, 0x00, 0x4d, 0xb6, 0x88, 0x00, 0x0a, 0x9e, 0xc0, 0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00, 0x00,
    0x00, 0x6b, 0x0f, 0xf1, 0x63,
];

fn address() -> [u8; CANONICAL_ADDRESS_MAX_LEN] {
    let mut address = [0 as u8; CANONICAL_ADDRESS_MAX_LEN];
    for i in 0..28 {
        address[i] = ADDRESS_BYTES[i];
    }
    address
}

fn dg1() -> [u8; 95] {
    let mut dg1 = [0 as u8; 95];
    for i in 0..93 {
        dg1[i] = ((i * 7) % 256) as u8;
    }
    dg1
}

fn attested_core(verification_method: u16, holder_link: u8) -> AddressCore {
    AddressCore { verification_method, holder_link, anchors: attested_anchors(11, 1, 22, 33, 44) }
}

#[test]
fn test_address_methods_have_their_committed_values() {
    assert_eq(ADDRESS_METHOD_CHIP, 100);
    assert_eq(ADDRESS_METHOD_AADHAAR, 101);
    assert_eq(ADDRESS_METHOD_DOCUMENT_IOS, 200);
    assert_eq(ADDRESS_METHOD_DOCUMENT_ANDROID, 201);
    assert_eq(ADDRESS_METHOD_SELF_DECLARED_IOS, 300);
    assert_eq(ADDRESS_METHOD_SELF_DECLARED_ANDROID, 301);
}

#[test]
fn test_core_only_matches_utils() {
    let inputs = committed_inputs(
        attested_core(ADDRESS_METHOD_DOCUMENT_IOS, HOLDER_LINK_SAME_DOCUMENT),
        false,
        address(),
        LOCATION,
    );

    assert_eq(
        calculate_param_commitment(inputs),
        0xf5db25d570d51a030696df715ea05c89c3093d62a5167ef20fbd1008c2ce3cd,
    );
    assert_eq(
        calculate_param_commitment_sha2(inputs),
        0xa8cae44a07a43f4e8d625d8bec5ce66935e25cab8c7bb4c941cc9f58ea8ddc,
    );
}

#[test]
fn test_every_sub_record_matches_utils() {
    let inputs = committed_inputs(
        attested_core(ADDRESS_METHOD_SELF_DECLARED_ANDROID, HOLDER_LINK_FACE_MATCH),
        true,
        address(),
        LOCATION,
    );

    assert_eq(
        calculate_param_commitment(inputs),
        0x1136c116ac95c71495a4515c803cd803aca8649a169d62183542956b6b4c4db3,
    );
    assert_eq(
        calculate_param_commitment_sha2(inputs),
        0xb5655857ce379f673bec7119ff1a87e830f24d2c63e19cb3368cf92e562c40,
    );

    // All three sub-records take 418 bytes; the rest stays zero
    assert(inputs[417] != 0);
    for i in 418..ADDRESS_COMMITTED_INPUTS_LEN {
        assert(inputs[i] == 0);
    }
}

#[test]
fn test_aadhaar_anchors_match_utils() {
    let core = AddressCore {
        verification_method: ADDRESS_METHOD_AADHAAR,
        holder_link: HOLDER_LINK_SAME_DOCUMENT,
        anchors: aadhaar_anchors(0xabcdef),
    };

    let inputs = committed_inputs(core, true, address(), LOCATION);

    assert_eq(
        calculate_param_commitment(inputs),
        0x26693ea28a7d331cce7a5cade82bc308113065d0f03f2754051485bd07d08152,
    );
    assert_eq(
        calculate_param_commitment_sha2(inputs),
        0xc655a04a92a7b456ee07f8ad50f951e7912e8f9037a9bd3210d16a46bf3b8e,
    );
}

#[test]
fn test_statement_digests_match_utils() {
    let attested = address_statement_digest(address(), 28, dg1(), [0; 21]);
    assert_eq(
        attested,
        [
            0xed, 0x9e, 0x43, 0xcb, 0x92, 0xc6, 0xd4, 0x6c, 0xfa, 0xaf, 0xf8, 0xa4, 0x55, 0x69,
            0x26, 0xe8, 0xd2, 0xa2, 0xb9, 0xbf, 0xa7, 0xc0, 0xe3, 0xe1, 0xcc, 0x2e, 0x3b, 0x24,
            0x39, 0xe3, 0xae, 0xff,
        ],
    );

    let self_declared = address_statement_digest(address(), 28, dg1(), LOCATION);
    assert_eq(
        self_declared,
        [
            0x41, 0x09, 0x41, 0xbf, 0x49, 0x68, 0x7c, 0x2f, 0x63, 0xb6, 0x08, 0x41, 0x62, 0xe4,
            0x9c, 0x97, 0xa5, 0x67, 0xd9, 0xf3, 0x48, 0x53, 0x02, 0x46, 0x3a, 0x6f, 0x3d, 0x72,
            0x91, 0x05, 0x6c, 0x9a,
        ],
    );
}

#[test]
fn test_canonical_address_is_checked() {
    check_canonical_address(address(), 28);
}

#[test(should_fail_with = "Address is not zero-padded")]
fn test_address_shorter_than_its_bytes_fails() {
    check_canonical_address(address(), 27);
}

#[test(should_fail_with = "Unknown canonical address version")]
fn test_address_without_version_fails() {
    let mut bytes = address();
    bytes[0] = 2;
    check_canonical_address(bytes, 28);
}

unconstrained fn honest_inputs() -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
    unsafe_format_committed_inputs(
        attested_core(ADDRESS_METHOD_SELF_DECLARED_ANDROID, HOLDER_LINK_FACE_MATCH),
        true,
        address(),
        LOCATION,
    )
}

fn check(inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN]) {
    check_committed_inputs(
        inputs,
        attested_core(ADDRESS_METHOD_SELF_DECLARED_ANDROID, HOLDER_LINK_FACE_MATCH),
        true,
        address(),
        LOCATION,
    );
}

#[test]
fn test_honest_inputs_pass_the_check() {
    // Safety: test
    check(unsafe { honest_inputs() });
}

#[test(should_fail_with = "Sub-record does not match its value")]
fn test_tampered_value_fails() {
    // Safety: test
    let mut inputs = unsafe { honest_inputs() };
    inputs[200] ^= 1;
    check(inputs);
}

#[test(should_fail_with = "Unexpected address sub-record")]
fn test_reordered_sub_records_fail() {
    // Safety: test
    let mut inputs = unsafe { honest_inputs() };
    inputs[135] = 3;
    check(inputs);
}

#[test(should_fail_with = "Committed inputs are not zero after the last sub-record")]
fn test_extra_sub_record_fails() {
    // Safety: test
    let mut inputs = unsafe { honest_inputs() };
    inputs[418] = 4;
    check(inputs);
}

// Fields separated by 255, as in an Aadhaar QR: `count` empty fields, then "12", "", "MG Road"
fn separated_fields(count: u32) -> ([u8; 300], u32) {
    let mut bytes = [0 as u8; 300];
    for i in 0..count {
        bytes[i] = 255;
    }

    let tail = [0x31, 0x32, 0xff, 0xff, 0x4d, 0x47, 0x20, 0x52, 0x6f, 0x61, 0x64];
    for i in 0..tail.len() {
        bytes[count + i] = tail[i];
    }

    (bytes, count + tail.len())
}

#[test]
fn test_lines_drop_empty_fields_and_join_with_line_feeds() {
    let (bytes, len) = separated_fields(3);
    let (address, address_len) = lines_to_canonical_address::<300, 266>(bytes, 0, len, 255);

    let expected = [0x01, 0x31, 0x32, 0x0a, 0x4d, 0x47, 0x20, 0x52, 0x6f, 0x61, 0x64];
    assert_eq(address_len, expected.len());
    for i in 0..CANONICAL_ADDRESS_MAX_LEN {
        assert_eq(address[i], if i < expected.len() { expected[i] } else { 0 });
    }
}

#[test]
fn test_lines_read_past_256_bytes_of_empty_fields() {
    let (bytes, len) = separated_fields(250);
    let (address, address_len) = lines_to_canonical_address::<300, 266>(bytes, 0, len, 255);
    assert_eq(address_len, 11);
    assert_eq(address[3], 0x0a);
}

#[test(should_fail_with = "Address is too long")]
fn test_lines_refuse_more_than_the_read_limit() {
    let (bytes, len) = separated_fields(3);
    let _ = lines_to_canonical_address::<300, 8>(bytes, 0, len, 255);
}

#[test(should_fail_with = "Address is too long")]
fn test_lines_refuse_an_address_over_256_bytes() {
    let bytes = [0x41 as u8; 300];
    let _ = lines_to_canonical_address::<300, 266>(bytes, 0, 260, 255);
}
