// Code shared by the address circuits. A proof of address shows a residential address, tied to the
// ID that the holder's other proofs come from. Each circuit checks the address's own source (a
// chip, an Aadhaar QR code or a phone's attestation). This library checks the address's format and
// builds what the proof commits to. Two modules hold what one source needs: `attested` reads and
// checks a phone's attestation of an address, and `chip` finds the address in a chip's DG11 and
// checks that eContent signs it.

use poseidon::poseidon2::Poseidon2;
use utils::constants::PROOF_TYPE_ADDRESS;

pub mod attested;
pub mod chip;
pub mod tests;

/// Size of an address proof's committed inputs, the bytes its parameter commitment covers. The
/// three sub-records below take at most 418 bytes.
pub global ADDRESS_COMMITTED_INPUTS_LEN: u32 = 509;

/// A canonical address is a version byte, then the address lines in UTF-8, joined by "\n".
/// encodeAddress in @zkpassport/utils defines it, so every source gives the same bytes for one
/// address. A new version byte marks a change to the line normalization.
pub global CANONICAL_ADDRESS_MAX_LEN: u32 = 256;
pub global CANONICAL_ADDRESS_VERSION: u8 = 1;
global LINE_FEED: u8 = 0x0a;

/// Size of DG1, the machine-readable zone of the holder's ID, zero-padded as every circuit takes it
pub global DG1_LEN: u32 = 95;

/// Size of a location reading, the phone's position when the user approves a request for an
/// address they typed: a present flag (1 byte), latitude and longitude in 1e-5 degrees (4 bytes
/// each, signed), accuracy in metres (4 bytes) and Unix time in seconds (8 bytes). An address from
/// a document has 21 zero bytes in its place.
pub global LOCATION_LEN: u32 = 21;

/// Size of the address statement that a phone attests: address length, padded address, padded DG1
/// of the ID, location reading. getAddressStatementBytes in @zkpassport/utils builds the same bytes.
pub global ADDRESS_STATEMENT_LEN: u32 = 2 + CANONICAL_ADDRESS_MAX_LEN + DG1_LEN + LOCATION_LEN;

/// Keys and roots the evidence was checked against: root key leaf, environment, app id hash,
/// integrity anchor, revocation root. A source fills only the ones it uses.
pub global ANCHORS_LEN: u32 = 32 + 1 + 32 + 32 + 32;

/// Size of the core sub-record: a 2-byte verification method, a 1-byte holder link and the anchors
global CORE_LEN: u32 = 2 + 1 + ANCHORS_LEN;

/// Tag of each sub-record in the committed inputs, one byte
pub global ADDRESS_CORE: u8 = 1;
pub global ADDRESS_DISCLOSE: u8 = 2;
pub global ADDRESS_LOCATION: u8 = 3;

/// How the address is tied to the ID's holder, a one-byte value: the ID itself supplied the
/// address, or a second document did and a face match linked it to the ID. A self-declared address
/// has the first, as the ID's holder declared it
pub global HOLDER_LINK_SAME_DOCUMENT: u8 = 1;
pub global HOLDER_LINK_FACE_MATCH: u8 = 2;

/// How the address was verified, a two-byte value. The hundreds digit is the tier: 1 when the
/// issuer signed the address, 2 when a phone attested that it read it from a document, 3 when a
/// phone attested an address the user declared.
pub global ADDRESS_METHOD_CHIP: u16 = 100;
pub global ADDRESS_METHOD_AADHAAR: u16 = 101;
pub global ADDRESS_METHOD_DOCUMENT_IOS: u16 = 200;
pub global ADDRESS_METHOD_DOCUMENT_ANDROID: u16 = 201;
pub global ADDRESS_METHOD_SELF_DECLARED_IOS: u16 = 300;
pub global ADDRESS_METHOD_SELF_DECLARED_ANDROID: u16 = 301;

/// The sub-record that every address proof commits: the verification method (an ADDRESS_METHOD_*
/// value), how the address is tied to the ID, and the anchors
pub struct AddressCore {
    pub verification_method: u16,
    pub holder_link: u8,
    pub anchors: [u8; ANCHORS_LEN],
}

impl AddressCore {
    fn to_bytes(self) -> [u8; CORE_LEN] {
        let method: [u8; 2] = utils::encode_integer_over_bytes(self.verification_method as u32);
        let mut bytes = [0 as u8; CORE_LEN];

        bytes[0] = method[0];
        bytes[1] = method[1];
        bytes[2] = self.holder_link;
        for i in 0..ANCHORS_LEN {
            bytes[3 + i] = self.anchors[i];
        }

        bytes
    }
}

/// Anchors of an address that a phone attests, in the order a face match proof commits them
pub fn attested_anchors(
    root_key_leaf: Field,
    environment: u8,
    app_id_hash: Field,
    integrity_anchor: Field,
    revocation_root: Field,
) -> [u8; ANCHORS_LEN] {
    let mut anchors = [0 as u8; ANCHORS_LEN];
    let root: [u8; 32] = root_key_leaf.to_be_bytes();
    for i in 0..32 {
        anchors[i] = root[i];
    }

    anchors[32] = environment;

    let mut offset = 33;
    let rest: [[u8; 32]; 3] =
        [app_id_hash.to_be_bytes(), integrity_anchor.to_be_bytes(), revocation_root.to_be_bytes()];
    for value in rest {
        for i in 0..32 {
            anchors[offset + i] = value[i];
        }
        offset += 32;
    }

    anchors
}

/// Anchors of an Aadhaar address: the certificate registry root that holds UIDAI's key
pub fn aadhaar_anchors(certificate_registry_root: Field) -> [u8; ANCHORS_LEN] {
    let mut anchors = [0 as u8; ANCHORS_LEN];
    let root: [u8; 32] = certificate_registry_root.to_be_bytes();
    for i in 0..32 {
        anchors[i] = root[i];
    }

    anchors
}

/// Whether a verification method is a self-declared address, the only kind that carries a
/// location reading
fn is_self_declared(verification_method: u16) -> bool {
    (verification_method == ADDRESS_METHOD_SELF_DECLARED_IOS)
        | (verification_method == ADDRESS_METHOD_SELF_DECLARED_ANDROID)
}

/// Check that an address is canonical: version 1, a length of 2 to 256 bytes, and zero padding, so
/// one address has one padded form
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

/// Canonical address from the address lines inside signed data, such as a chip's DG11 or an Aadhaar
/// QR code: the `len` bytes from `start`, split at `separator`, empty lines dropped, joined by "\n".
/// The line bytes are kept unchanged, so they are the bytes the issuer signed. Reads at most `READ`
/// bytes.
pub fn lines_to_canonical_address<let N: u32, let READ: u32>(
    bytes: [u8; N],
    start: u32,
    len: u32,
    separator: u8,
) -> ([u8; CANONICAL_ADDRESS_MAX_LEN], u32) {
    assert(len <= READ, "Address is too long");

    // Every step writes, to the slot after the address when it drops a byte. A write inside a branch
    // would merge the whole array at every step.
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

/// SHA-256 of the address statement, the digest a phone signs to vouch for an address
pub fn address_statement_digest(
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    address_len: u32,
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
    for i in 0..DG1_LEN {
        statement[offset + i] = dg1[i];
    }

    offset += DG1_LEN;
    for i in 0..LOCATION_LEN {
        statement[offset + i] = location[i];
    }

    sha256::sha256_var(statement, ADDRESS_STATEMENT_LEN)
}

/// The committed inputs, as tag-length-value sub-records then zeros: `core`, the address if the
/// request discloses it, and the location reading of a self-declared address.
/// formatAddressCommittedInputs in @zkpassport/utils builds the same bytes. Building them
/// unconstrained and checking each byte costs fewer gates than writing at request-dependent offsets.
pub fn committed_inputs(
    core: AddressCore,
    disclose: bool,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
    // Safety: every byte is checked against the core, the disclose flag and the values below
    let inputs = unsafe { unsafe_format_committed_inputs(core, disclose, address, location) };
    check_committed_inputs(inputs, core, disclose, address, location);
    inputs
}

unconstrained fn unsafe_format_committed_inputs(
    core: AddressCore,
    disclose: bool,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) -> [u8; ADDRESS_COMMITTED_INPUTS_LEN] {
    let mut out = [0 as u8; ADDRESS_COMMITTED_INPUTS_LEN];
    let mut offset = write_record(&mut out, 0, ADDRESS_CORE, core.to_bytes());

    if disclose {
        offset = write_record(&mut out, offset, ADDRESS_DISCLOSE, address);
    }
    if is_self_declared(core.verification_method) {
        let _ = write_record(&mut out, offset, ADDRESS_LOCATION, location);
    }

    out
}

fn check_committed_inputs(
    inputs: [u8; ADDRESS_COMMITTED_INPUTS_LEN],
    core: AddressCore,
    disclose: bool,
    address: [u8; CANONICAL_ADDRESS_MAX_LEN],
    location: [u8; LOCATION_LEN],
) {
    let mut offset = check_record(inputs, 0, ADDRESS_CORE, core.to_bytes());

    if disclose {
        offset = check_record(inputs, offset, ADDRESS_DISCLOSE, address);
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

/// Parameter commitment of an address proof, hashed with Poseidon2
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

/// Parameter commitment of an address proof for EVM verifiers, hashed with SHA-256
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
