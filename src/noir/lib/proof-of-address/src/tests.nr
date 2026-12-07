// Expected values come from the utils package: formatAddressCommittedInputs, the address
// commitments and getAddressStatementDigest, for the same inputs
mod tests {
    use crate::{
        aadhaar_anchors, ADDRESS_COMMITTED_INPUTS_LEN, address_statement_digest, AddressCore,
        AddressRequest, attested_anchors, calculate_param_commitment,
        calculate_param_commitment_sha2, CANONICAL_ADDRESS_MAX_LEN, check_address_country,
        check_canonical_address, check_committed_inputs, committed_inputs, COUNTRY_LIST_LEN,
        HOLDER_LINK_FACE_MATCH, HOLDER_LINK_SAME_DOCUMENT, lines_to_canonical_address,
        unsafe_format_committed_inputs,
    };

    // "51147 KÖLN\nHEIDESTRASSE 17", version byte first
    global ADDRESS_BYTES: [u8; 28] = [
        0x01, 0x35, 0x31, 0x31, 0x34, 0x37, 0x20, 0x4b, 0xc3, 0x96, 0x4c, 0x4e, 0x0a, 0x48, 0x45,
        0x49, 0x44, 0x45, 0x53, 0x54, 0x52, 0x41, 0x53, 0x53, 0x45, 0x20, 0x31, 0x37,
    ];
    // 50.93, 6.96, 3000 m, 1796206947
    global LOCATION: [u8; 21] = [
        0x01, 0x00, 0x4d, 0xb6, 0x88, 0x00, 0x0a, 0x9e, 0xc0, 0x00, 0x00, 0x0b, 0xb8, 0x00, 0x00,
        0x00, 0x00, 0x6b, 0x0f, 0xf1, 0x63,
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

    fn country_list<let N: u32>(codes: [str<3>; N]) -> [u8; COUNTRY_LIST_LEN * 3] {
        let mut list = [0 as u8; COUNTRY_LIST_LEN * 3];
        for i in 0..N {
            let code = codes[i].as_bytes();
            for j in 0..3 {
                list[3 * i + j] = code[j];
            }
        }
        list
    }

    fn no_request() -> AddressRequest {
        AddressRequest {
            disclose: false,
            include_countries: false,
            country_inclusion: [0; COUNTRY_LIST_LEN * 3],
            exclude_countries: false,
            country_exclusion: [0; COUNTRY_LIST_LEN * 3],
        }
    }

    fn everything() -> AddressRequest {
        AddressRequest {
            disclose: true,
            include_countries: true,
            country_inclusion: country_list(["FRA", "DEU"]),
            exclude_countries: true,
            country_exclusion: country_list(["CUB", "IRN", "PRK"]),
        }
    }

    fn attested_core(verification_method: u16, holder_link: u8) -> AddressCore {
        AddressCore {
            verification_method,
            holder_link,
            anchors: attested_anchors(11, 1, 22, 33, 44),
        }
    }

    #[test]
    fn test_core_only_matches_utils() {
        let inputs = committed_inputs(
            attested_core(200, HOLDER_LINK_SAME_DOCUMENT),
            no_request(),
            address(),
            LOCATION,
        );
        assert_eq(
            calculate_param_commitment(inputs),
            0x2fe40fddf741f117078f2c90cb72c7b49f9cf69bd26ee5505be8fc7b5454e5d9,
        );
        assert_eq(
            calculate_param_commitment_sha2(inputs),
            0x9e28e5892f9ac2f700a066c0312958f4afd264f66c7a7c5c6f62637615ed88,
        );
    }

    #[test]
    fn test_every_sub_record_matches_utils() {
        let inputs = committed_inputs(
            attested_core(301, HOLDER_LINK_FACE_MATCH),
            everything(),
            address(),
            LOCATION,
        );
        assert_eq(
            calculate_param_commitment(inputs),
            0x2f8e0b9350adebab27018f8eb50eb1f8a3994ea9beb91849095f7b9334d0ca7e,
        );
        assert_eq(
            calculate_param_commitment_sha2(inputs),
            0xf8443de833489b97a3e34f51b5fe531a81ecc7b99a4b3a17e1d8ad65c08b15,
        );
        // All five sub-records take 1,624 bytes; the rest stays zero
        assert(inputs[1623] != 0);
        for i in 1624..ADDRESS_COMMITTED_INPUTS_LEN {
            assert(inputs[i] == 0);
        }
    }

    #[test]
    fn test_aadhaar_anchors_match_utils() {
        let mut request = no_request();
        request.disclose = true;
        let core = AddressCore {
            verification_method: 101,
            holder_link: HOLDER_LINK_SAME_DOCUMENT,
            anchors: aadhaar_anchors(0xabcdef),
        };
        let inputs = committed_inputs(core, request, address(), LOCATION);
        assert_eq(
            calculate_param_commitment(inputs),
            0x2ef0b0b5325906a8294543caae6a6e542b60084f2d0a36e4c413240c376b3a8,
        );
        assert_eq(
            calculate_param_commitment_sha2(inputs),
            0x8a3c65840a696acce68f2b7d582540d8189d90a20e5225035ce0ee0c631264,
        );
    }

    #[test]
    fn test_statement_digests_match_utils() {
        let attested = address_statement_digest(address(), 28, [0, 0, 0], dg1(), [0; 21]);
        assert_eq(
            attested,
            [
                0x64, 0xa9, 0x8f, 0x79, 0xdc, 0xb2, 0xc5, 0x3d, 0x8c, 0x69, 0xae, 0xeb, 0xd2, 0x66,
                0x1a, 0xb1, 0x0e, 0xcb, 0x26, 0x76, 0xde, 0xad, 0x12, 0x2f, 0x0c, 0x16, 0x60, 0xdd,
                0xcb, 0xd4, 0xb9, 0x48,
            ],
        );
        let self_declared =
            address_statement_digest(address(), 28, "DEU".as_bytes(), dg1(), LOCATION);
        assert_eq(
            self_declared,
            [
                0x02, 0x6c, 0x3f, 0x11, 0x8a, 0x6c, 0xd3, 0xaa, 0x32, 0xf4, 0x81, 0x28, 0xa3, 0x19,
                0x2e, 0x3b, 0xc6, 0x97, 0x39, 0xd9, 0x11, 0xbd, 0x1a, 0x3c, 0x77, 0xde, 0x71, 0x5b,
                0xbb, 0x4b, 0x08, 0xab,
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

    #[test]
    fn test_self_declared_country_in_and_out_of_lists() {
        check_address_country(300, everything(), "DEU".as_bytes());
    }

    #[test(should_fail_with = "Address country lists need a self-declared address")]
    fn test_country_list_at_tier_2_fails() {
        check_address_country(200, everything(), "DEU".as_bytes());
    }

    #[test(should_fail_with = "Address country not in the inclusion list")]
    fn test_country_outside_inclusion_list_fails() {
        check_address_country(301, everything(), "ESP".as_bytes());
    }

    #[test(should_fail_with = "The country is in the list")]
    fn test_country_in_exclusion_list_fails() {
        let mut request = everything();
        request.include_countries = false;
        check_address_country(300, request, "IRN".as_bytes());
    }

    #[test(should_fail_with = "Country list is not sorted in ascending order")]
    fn test_unsorted_exclusion_list_fails() {
        let mut request = everything();
        request.include_countries = false;
        request.country_exclusion = country_list(["PRK", "IRN", "CUB"]);
        check_address_country(300, request, "DEU".as_bytes());
    }

    #[test(should_fail_with = "Address country is empty")]
    fn test_empty_country_fails() {
        check_address_country(300, everything(), [0, 0, 0]);
    }

    #[test]
    fn test_no_list_needs_no_country() {
        check_address_country(200, no_request(), [0, 0, 0]);
    }

    unconstrained fn honest_inputs() -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
        unsafe_format_committed_inputs(
            attested_core(301, HOLDER_LINK_FACE_MATCH),
            everything(),
            address(),
            LOCATION,
        )
    }

    fn check(inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN]) {
        check_committed_inputs(
            inputs,
            attested_core(301, HOLDER_LINK_FACE_MATCH),
            everything(),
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
        inputs[1624] = 6;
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
}
