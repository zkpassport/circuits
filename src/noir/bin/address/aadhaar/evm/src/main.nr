// The address an Aadhaar Secure QR code carries, signed by a UIDAI key in the certificate
// registry. The QR code is the one the Aadhaar base proof committed: its commitment is rebuilt from
// the same QR data and must equal comm_in.
use aadhaar::{
    AADHAAR_DELIMITER_COUNT, AADHAAR_MAX_DATA_LENGTH, address_bounds,
    calculate_aadhaar_private_nullifier, CERTIFICATE_TREE_HEIGHT, is_v2, parse_aadhaar_data,
    verify_uidai_key_in_registry,
};
use commitment::nullify;
use common::normalize_dg2_hash;
use data_check_expiry::check_expiry_from_date;
use proof_of_address::{
    aadhaar_anchors, AddressCore, AddressRequest, calculate_param_commitment_sha2,
    check_address_country, check_canonical_address, committed_inputs, HOLDER_LINK_SAME_DOCUMENT,
    lines_to_canonical_address,
};
use sig_check_rsa::verify_signature;
use utils::{
    constants::SHA256_IDENTIFIER,
    get_expiry_date_from_mrz,
    types::{DG1Data, MRZExpiryDate, SaltedValue},
};

global VERIFICATION_METHOD_UIDAI_AADHAAR: u16 = 101;
// 256 bytes of text in at most 11 fields, and the 10 delimiters between them
global ADDRESS_FIELDS_MAX_LEN: u32 = 266;
global DELIMITER: u8 = 255;

fn main(
    comm_in: pub Field,
    current_date: pub u64,
    certificate_registry_root: Field,
    schema_version: u16,
    timestamp: u32,
    certificate_tree_index: Field,
    certificate_tree_hash_path: [Field; CERTIFICATE_TREE_HEIGHT],
    certificate_tags: [Field; 3],
    uidai_cert_expiry: u32,
    uidai_cert_fingerprint: Field,
    revocation_tree_root: Field,
    masterlist_tree_root: Field,
    // Decompressed QR data less its trailing 256-byte signature, zero-padded
    qr_data: [u8; AADHAAR_MAX_DATA_LENGTH],
    qr_data_length: u32,
    delimiter_indices: [u32; AADHAAR_DELIMITER_COUNT],
    signature: [u8; 256],
    pubkey: [u8; 256],
    pubkey_redc_param: [u8; 257],
    dg1_salt: Field,
    expiry_date_salt: Field,
    dg2_hash_salt: Field,
    private_nullifier_salt: Field,
    // @committed
    request: AddressRequest,
    nullifier_secret: Field,
    service_scope: pub Field,
    service_subscope: pub Field,
) -> pub (Field, Field, Field, Field) {
    let aadhaar = parse_aadhaar_data(qr_data, qr_data_length, delimiter_indices);
    assert(
        aadhaar.signed_on <= uidai_cert_expiry as u64,
        "The UIDAI certificate had expired when the QR code was signed",
    );
    verify_uidai_key_in_registry(
        pubkey,
        certificate_registry_root,
        schema_version,
        timestamp,
        certificate_tree_index,
        certificate_tree_hash_path,
        certificate_tags,
        uidai_cert_expiry,
        uidai_cert_fingerprint,
        revocation_tree_root,
        masterlist_tree_root,
    );
    assert(
        verify_signature::<256, 0, AADHAAR_MAX_DATA_LENGTH, 32>(
            pubkey,
            signature,
            pubkey_redc_param,
            65537,
            qr_data,
            qr_data_length,
            0,
        ),
        "Failed to verify the UIDAI signature",
    );

    let (address_start, address_fields_len) = address_bounds(delimiter_indices, is_v2(qr_data));
    let (address, address_len) = lines_to_canonical_address::<AADHAAR_MAX_DATA_LENGTH, ADDRESS_FIELDS_MAX_LEN>(
        qr_data,
        address_start,
        address_fields_len,
        DELIMITER,
    );
    check_canonical_address(address, address_len);
    check_address_country(VERIFICATION_METHOD_UIDAI_AADHAAR, request, [0, 0, 0]);

    let expiry_date: MRZExpiryDate = get_expiry_date_from_mrz(aadhaar.dg1);
    check_expiry_from_date(expiry_date, current_date);

    // The address proof carries no nullifier, as another proof in the bundle does: the private
    // nullifier is handed on as its salted hash only
    let salted_private_nullifier = SaltedValue::from_value(
        private_nullifier_salt,
        calculate_aadhaar_private_nullifier(aadhaar.photo_hash),
    );
    let zero_oprf_proof = commitment::OPRFProof {
        pk: commitment::BabyJubJubPoint { x: 0, y: 0 },
        dlog_e: 0,
        dlog_s: 0,
        response_blinded: commitment::BabyJubJubPoint { x: 0, y: 0 },
        response: commitment::BabyJubJubPoint { x: 0, y: 0 },
        beta: 0,
    };
    let salted_dg1: SaltedValue<DG1Data> = SaltedValue::from_value(dg1_salt, aadhaar.dg1);
    let (nullifier, nullifier_type, oprf_pk_hash) = nullify(
        comm_in,
        salted_dg1,
        SaltedValue::from_value(expiry_date_salt, expiry_date),
        SaltedValue::from_value(dg2_hash_salt, normalize_dg2_hash(aadhaar.photo_hash)),
        SaltedValue::from_value(dg2_hash_salt, SHA256_IDENTIFIER),
        SaltedValue::from_hash(salted_private_nullifier.get_hash()),
        service_scope,
        service_subscope,
        nullifier_secret,
        zero_oprf_proof,
    );

    let core = AddressCore {
        verification_method: VERIFICATION_METHOD_UIDAI_AADHAAR,
        holder_link: HOLDER_LINK_SAME_DOCUMENT,
        anchors: aadhaar_anchors(certificate_registry_root),
    };
    let param_commitment =
        calculate_param_commitment_sha2(committed_inputs(core, request, address, [0; 21]));

    (param_commitment, nullifier_type, nullifier, oprf_pk_hash)
}
