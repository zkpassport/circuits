use exclusion_check_country::{
    constrain_closest_index, unsafe_get_closest_index, validate_country_list,
};
use inclusion_check_country::{check_country_list_padding, unsafe_get_index};
use poseidon::poseidon2::Poseidon2;
use utils::constants::PROOF_TYPE_ADDRESS;

pub mod chip;
pub mod tests;

/// The committed inputs' fixed size: tag-length-value sub-records, then zeros
pub global ADDRESS_COMMITTED_INPUTS_LEN: u32 = 2048;
/// A canonical address: its version byte, then UTF-8 text
pub global CANONICAL_ADDRESS_MAX_LEN: u32 = 256;
pub global CANONICAL_ADDRESS_VERSION: u8 = 1;
global LINE_FEED: u8 = 0x0a;
/// What the device attests: address length, padded address, country, padded DG1, location
pub global ADDRESS_STATEMENT_LEN: u32 = 2 + CANONICAL_ADDRESS_MAX_LEN + 3 + DG1_LEN + LOCATION_LEN;
pub global DG1_LEN: u32 = 95;
/// Present flag, latitude and longitude in 1e-5 degrees, accuracy in metres, unix time
pub global LOCATION_LEN: u32 = 21;
pub global COUNTRY_LIST_LEN: u32 = 200;
/// Method (2), holder link (1), anchors (129)
pub global CORE_LEN: u32 = 132;
pub global ANCHORS_LEN: u32 = 129;

pub global ADDRESS_CORE: u8 = 1;
pub global ADDRESS_DISCLOSE: u8 = 2;
pub global ADDRESS_COUNTRY_INCLUSION: u8 = 3;
pub global ADDRESS_COUNTRY_EXCLUSION: u8 = 4;
pub global ADDRESS_LOCATION: u8 = 5;

pub global HOLDER_LINK_SAME_DOCUMENT: u8 = 1;
pub global HOLDER_LINK_FACE_MATCH: u8 = 2;

/// What every address proof commits: the method its circuit proved, how the address is tied to
/// the identity, and what the evidence was checked against
pub struct AddressCore {
    pub verification_method: u16,
    pub holder_link: u8,
    pub anchors: [u8; ANCHORS_LEN],
}

/// What the request asks of the address. A country list is all zeros when not asked for.
pub struct AddressRequest {
    pub disclose: bool,
    pub include_countries: bool,
    pub country_inclusion: [u8; COUNTRY_LIST_LEN * 3],
    pub exclude_countries: bool,
    pub country_exclusion: [u8; COUNTRY_LIST_LEN * 3],
}

/// The anchors of a device-attested address, as a face match commits them
pub fn attested_anchors(
    root_key_leaf: Field,
    environment: u8,
    app_id_hash: Field,
    integrity_anchor: Field,
    revocation_root: Field,
) -> [u8; ANCHORS_LEN] {
    let mut anchors = [0 as u8; ANCHORS_LEN];
    let root: [u8; 32] = root_key_leaf.to_be_bytes();
    let app: [u8; 32] = app_id_hash.to_be_bytes();
    let integrity: [u8; 32] = integrity_anchor.to_be_bytes();
    let revocation: [u8; 32] = revocation_root.to_be_bytes();
    for i in 0..32 {
        anchors[i] = root[i];
        anchors[33 + i] = app[i];
        anchors[65 + i] = integrity[i];
        anchors[97 + i] = revocation[i];
    }
    anchors[32] = environment;
    anchors
}

/// The anchors of an Aadhaar address: the certificate registry root its key is in
pub fn aadhaar_anchors(certificate_registry_root: Field) -> [u8; ANCHORS_LEN] {
    let mut anchors = [0 as u8; ANCHORS_LEN];
    let root: [u8; 32] = certificate_registry_root.to_be_bytes();
    for i in 0..32 {
        anchors[i] = root[i];
    }
    anchors
}

/// Whether a verification method is a self-declared address (300-399). Only such an address
/// carries a country, and it always carries one location reading.
pub fn is_self_declared(verification_method: u16) -> bool {
    (verification_method >= 300) & (verification_method < 400)
}

/// Checks a canonical address: its version byte, a length of 2 to 256, zeros after it
pub fn check_canonical_address(address: [u8; CANONICAL_ADDRESS_MAX_LEN], address_len: u32) {
    assert(address[0] == CANONICAL_ADDRESS_VERSION, "Unknown canonical address version");
    assert(
        (address_len >= 2) & (address_len <= CANONICAL_ADDRESS_MAX_LEN),
        "Address length out of range",
    );
    for i in 0..CANONICAL_ADDRESS_MAX_LEN {
        if i >= address_len {
            assert(address[i] == 0, "Address is not zero-padded");
        }
    }
}

/// The canonical address held in `len` bytes from `start`: the lines between separators, empty
/// lines dropped, joined with "\n" and kept as signed. Reads at most `READ` bytes.
pub fn lines_to_canonical_address<let N: u32, let READ: u32>(
    bytes: [u8; N],
    start: u32,
    len: u32,
    separator: u8,
) -> ([u8; CANONICAL_ADDRESS_MAX_LEN], u32) {
    assert(len <= READ, "Address is too long");
    // Writes always happen, to the slot past the address when a byte is dropped: a write inside a
    // branch would merge the whole array at every step
    let mut buffer = [0 as u8; CANONICAL_ADDRESS_MAX_LEN + 1];
    buffer[0] = CANONICAL_ADDRESS_VERSION;
    let mut address_len = 1;
    let mut separated = false;
    for i in 0..READ {
        let in_address = i < len;
        let byte = bytes[if in_address { start + i } else { 0 }];
        let is_separator = byte == separator;
        let kept = in_address & !is_separator;
        let fed = kept & separated & (address_len > 1);
        buffer[if fed & (address_len < CANONICAL_ADDRESS_MAX_LEN) {
            address_len
        } else {
            CANONICAL_ADDRESS_MAX_LEN
        }] = LINE_FEED;
        address_len += fed as u32;
        buffer[if kept & (address_len < CANONICAL_ADDRESS_MAX_LEN) {
            address_len
        } else {
            CANONICAL_ADDRESS_MAX_LEN
        }] = byte;
        address_len += kept as u32;
        separated = if in_address { is_separator } else { separated };
    }
    assert(address_len <= CANONICAL_ADDRESS_MAX_LEN, "Address is too long");
    let mut address = [0 as u8; CANONICAL_ADDRESS_MAX_LEN];
    for i in 0..CANONICAL_ADDRESS_MAX_LEN {
        address[i] = buffer[i];
    }
    (address, address_len)
}

/// SHA-256 over the address statement, the digest the device attests
pub fn address_statement_digest(
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    address_len: u32,
    country: [u8; 3],
    dg1: [u8; DG1_LEN],
    location: [u8; LOCATION_LEN],
) -> [u8; 32] {
    let mut statement = [0 as u8; ADDRESS_STATEMENT_LEN];
    let len_bytes: [u8; 2] = utils::encode_integer_over_bytes(address_len);
    statement[0] = len_bytes[0];
    statement[1] = len_bytes[1];
    let mut offset = 2;
    for i in 0..CANONICAL_ADDRESS_MAX_LEN {
        statement[offset + i] = address[i];
    }
    offset += CANONICAL_ADDRESS_MAX_LEN;
    for i in 0..3 {
        statement[offset + i] = country[i];
    }
    offset += 3;
    for i in 0..DG1_LEN {
        statement[offset + i] = dg1[i];
    }
    offset += DG1_LEN;
    for i in 0..LOCATION_LEN {
        statement[offset + i] = location[i];
    }
    sha256::sha256_var(statement, ADDRESS_STATEMENT_LEN)
}

/// Checks the address country against the requested lists. Only a self-declared address (method
/// 300-399) carries a country, so a request with a list fails at any other tier, as it does for
/// an empty country.
pub fn check_address_country(verification_method: u16, request: AddressRequest, country: [u8; 3]) {
    if request.include_countries | request.exclude_countries {
        assert(
            is_self_declared(verification_method),
            "Address country lists need a self-declared address",
        );
        assert(country != [0, 0, 0], "Address country is empty");
    }
    if request.include_countries {
        let mut list = [[0 as u8; 3].as_str_unchecked(); COUNTRY_LIST_LEN];
        for i in 0..COUNTRY_LIST_LEN {
            list[i] = [
                request.country_inclusion[3 * i],
                request.country_inclusion[3 * i + 1],
                request.country_inclusion[3 * i + 2],
            ]
                .as_str_unchecked();
        }
        check_country_list_padding(list);
        // Safety: the index is checked against the list below
        let index = unsafe { unsafe_get_index(list, country) };
        assert(index != -1, "Address country not in the inclusion list");
        assert_eq(
            list[index as u32].as_bytes(),
            country,
            "Address country not in the inclusion list",
        );
    }
    if request.exclude_countries {
        let mut list = [0 as u32; COUNTRY_LIST_LEN];
        for i in 0..COUNTRY_LIST_LEN {
            list[i] = country_sum([
                request.country_exclusion[3 * i],
                request.country_exclusion[3 * i + 1],
                request.country_exclusion[3 * i + 2],
            ]);
        }
        validate_country_list(list);
        let value = country_sum(country);
        // Safety: the index is constrained against the sorted list
        let closest = unsafe { unsafe_get_closest_index(list, value) };
        constrain_closest_index(list, value, closest);
    }
}

/// The committed inputs: the core, then each requested sub-record and, for a self-declared address,
/// its location reading, in tag order, then zeros. The
/// same bytes as the utils package's formatAddressCommittedInputs. Built unconstrained, then
/// checked by reading, which costs far fewer gates than writing at request-dependent offsets.
pub fn committed_inputs(
    core: AddressCore,
    request: AddressRequest,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
    // Safety: every byte is checked against the core, the request and the values below
    let inputs = unsafe { unsafe_format_committed_inputs(core, request, address, location) };
    check_committed_inputs(inputs, core, request, address, location);
    inputs
}

pub unconstrained fn unsafe_format_committed_inputs(
    core: AddressCore,
    request: AddressRequest,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
    let mut out = [0 as u8; ADDRESS_COMMITTED_INPUTS_LEN];
    let method: [u8; 2] = utils::encode_integer_over_bytes(core.verification_method as u32);
    let mut value = [0 as u8; CORE_LEN];
    value[0] = method[0];
    value[1] = method[1];
    value[2] = core.holder_link;
    for i in 0..ANCHORS_LEN {
        value[3 + i] = core.anchors[i];
    }
    let mut offset = write_record(&mut out, 0, ADDRESS_CORE, value);
    if request.disclose {
        offset = write_record(&mut out, offset, ADDRESS_DISCLOSE, address);
    }
    if request.include_countries {
        offset = write_record(
            &mut out,
            offset,
            ADDRESS_COUNTRY_INCLUSION,
            request.country_inclusion,
        );
    }
    if request.exclude_countries {
        offset = write_record(
            &mut out,
            offset,
            ADDRESS_COUNTRY_EXCLUSION,
            request.country_exclusion,
        );
    }
    if is_self_declared(core.verification_method) {
        let _ = write_record(&mut out, offset, ADDRESS_LOCATION, location);
    }
    out
}

fn check_committed_inputs(
    inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN],
    core: AddressCore,
    request: AddressRequest,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) {
    let method: [u8; 2] = utils::encode_integer_over_bytes(core.verification_method as u32);
    let mut value = [0 as u8; CORE_LEN];
    value[0] = method[0];
    value[1] = method[1];
    value[2] = core.holder_link;
    for i in 0..ANCHORS_LEN {
        value[3 + i] = core.anchors[i];
    }
    let mut offset = check_record(inputs, 0, ADDRESS_CORE, value);
    if request.disclose {
        offset = check_record(inputs, offset, ADDRESS_DISCLOSE, address);
    }
    if request.include_countries {
        offset = check_record(
            inputs,
            offset,
            ADDRESS_COUNTRY_INCLUSION,
            request.country_inclusion,
        );
    }
    if request.exclude_countries {
        offset = check_record(
            inputs,
            offset,
            ADDRESS_COUNTRY_EXCLUSION,
            request.country_exclusion,
        );
    }
    if is_self_declared(core.verification_method) {
        offset = check_record(inputs, offset, ADDRESS_LOCATION, location);
    }
    for i in 0..ADDRESS_COMMITTED_INPUTS_LEN {
        if i >= offset {
            assert(inputs[i] == 0, "Committed inputs are not zero after the last sub-record");
        }
    }
}

/// Poseidon2 over the proof type, the field count and the committed inputs in 31-byte fields
pub fn calculate_param_commitment(inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN]) -> Field {
    let mut params = [0 as Field; 2 + (ADDRESS_COMMITTED_INPUTS_LEN + 30) / 31];
    params[0] = PROOF_TYPE_ADDRESS as Field;
    let packed: [Field; (ADDRESS_COMMITTED_INPUTS_LEN + 30) / 31] =
        utils::pack_be_bytes_into_fields::<ADDRESS_COMMITTED_INPUTS_LEN, _, 31>(inputs);
    params[1] = packed.len() as Field;
    for i in 2..params.len() {
        params[i] = packed[i - 2];
    }
    Poseidon2::hash(params, params.len())
}

/// SHA-256 over the proof type, the byte length and the committed inputs, truncated to 31 bytes
pub fn calculate_param_commitment_sha2(inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN]) -> Field {
    let mut params = [0 as u8; 3 + ADDRESS_COMMITTED_INPUTS_LEN];
    params[0] = PROOF_TYPE_ADDRESS;
    let len_bytes: [u8; 2] = utils::encode_integer_over_bytes(ADDRESS_COMMITTED_INPUTS_LEN);
    params[1] = len_bytes[0];
    params[2] = len_bytes[1];
    for i in 0..ADDRESS_COMMITTED_INPUTS_LEN {
        params[3 + i] = inputs[i];
    }
    let hash = sha256::sha256_var(params, params.len());
    utils::pack_be_bytes_and_truncate_into_field::<32, 31>(hash)
}

unconstrained fn write_record<let N: u32>(
    out: &mut [u8; ADDRESS_COMMITTED_INPUTS_LEN],
    offset: u32,
    tag: u8,
    value: [u8; N],
) -> u32 {
    let len: [u8; 2] = utils::encode_integer_over_bytes(N);
    out[offset] = tag;
    out[offset + 1] = len[0];
    out[offset + 2] = len[1];
    for i in 0..N {
        out[offset + 3 + i] = value[i];
    }
    offset + 3 + N
}

fn check_record<let N: u32>(
    inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN],
    offset: u32,
    tag: u8,
    value: [u8; N],
) -> u32 {
    let len: [u8; 2] = utils::encode_integer_over_bytes(N);
    assert(inputs[offset] == tag, "Unexpected address sub-record");
    assert(
        (inputs[offset + 1] == len[0]) & (inputs[offset + 2] == len[1]),
        "Wrong sub-record length",
    );
    for i in 0..N {
        assert(inputs[offset + 3 + i] == value[i], "Sub-record does not match its value");
    }
    offset + 3 + N
}

fn country_sum(code: [u8; 3]) -> u32 {
    code[0] as u32 * 0x10000 + code[1] as u32 * 0x100 + code[2] as u32
}
