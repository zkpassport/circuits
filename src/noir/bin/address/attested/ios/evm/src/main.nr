use commitment::nullify;
use data_check_expiry::check_expiry_from_date;
use facematch::{
    calculate_attestation_registry_leaf,
    get_tbs_not_before_timestamp,
    ios::{get_app_id_from_credential_tbs, verify_auth_data_and_client_data, verify_environment},
    verify_credential_certificate,
    verify_intermediate_certificate,
};
use facematch::constants::{
    APP_ID_MAX_LEN, ATTESTATION_KEY_TYPE_APPLE, AUTH_DATA_MAX_LEN, CREDENTIAL_TBS_MAX_LEN,
};
use proof_of_address::{
    ADDRESS_METHOD_DOCUMENT_IOS,
    ADDRESS_METHOD_SELF_DECLARED_IOS,
    address_statement_digest,
    AddressCore,
    attested::{
        ADDRESS_CLIENT_DATA_MAX_LEN, is_address_attestation_fresh, parse_address_client_data,
    },
    attested_anchors,
    calculate_param_commitment_sha2,
    check_canonical_address,
    committed_inputs,
    HOLDER_LINK_FACE_MATCH,
    HOLDER_LINK_SAME_DOCUMENT,
};
use utils::{poseidon2_hash_packed, split_array, types::{DG1Data, MRZExpiryDate, SaltedValue}};

// An address a device attested, through App Attest on iOS: read from a document (tier 2) or
// declared by the user (tier 3), tied to the ID that comm_in commits to
fn main(
    comm_in: pub Field,
    current_date: pub u64,
    salted_private_nullifier: SaltedValue<Field>,
    salted_expiry_date: SaltedValue<MRZExpiryDate>,
    salted_dg1: SaltedValue<DG1Data>,
    salted_dg2_hash: SaltedValue<Field>,
    salted_dg2_hash_type: SaltedValue<u32>,
    // @committed
    // The attestation registry leaf of root_key is committed through the parameter commitment
    root_key: [u8; 96],
    intermediate_key: [u8; 96],
    intermediate_tbs: [u8; 500],
    intermediate_sig: [u8; 96],
    credential_tbs: [u8; CREDENTIAL_TBS_MAX_LEN],
    credential_sig: [u8; 96],
    auth_data: [u8; AUTH_DATA_MAX_LEN],
    client_data: [u8; ADDRESS_CLIENT_DATA_MAX_LEN],
    // @committed
    environment: u8, // APP_ATTEST_ENV_DEVELOPMENT (0) or APP_ATTEST_ENV_PRODUCTION (1)
    // @committed
    // The hash of app_id is committed through the parameter commitment
    app_id: [u8; APP_ID_MAX_LEN],
    // @committed
    // The canonical address: its version byte, then UTF-8 text, zero-padded
    address: [u8; 256],
    address_len: u32,
    // @committed
    // One reading for a self-declared address, all zeros for a document address
    location: [u8; 21],
    // @committed
    disclose: bool,
    nullifier_secret: Field,
    service_scope: pub Field,
    service_subscope: pub Field,
) -> pub (Field, Field, Field, Field) {
    check_expiry_from_date(salted_expiry_date.value, current_date);

    let (root_key_x, root_key_y) = split_array(root_key);
    let (intermediate_key_x, intermediate_key_y) = split_array(intermediate_key);
    let root_key_leaf = calculate_attestation_registry_leaf(ATTESTATION_KEY_TYPE_APPLE, root_key);
    assert(
        verify_intermediate_certificate(
            root_key_x,
            root_key_y,
            intermediate_key_x,
            intermediate_key_y,
            intermediate_tbs,
            intermediate_sig,
        ),
        "Failed to verify intermediate certificate",
    );
    assert(
        verify_credential_certificate(
            intermediate_key_x,
            intermediate_key_y,
            credential_tbs,
            credential_sig,
        ),
        "Failed to verify credential certificate",
    );
    assert(
        verify_auth_data_and_client_data(credential_tbs, auth_data, client_data),
        "Failed to verify auth_data and client_data",
    );
    assert(
        verify_environment(environment, auth_data),
        "Failed to verify environment: AAGUID mismatch",
    );

    let (tbs_app_id, app_id_length): ([u8; APP_ID_MAX_LEN], u32) =
        get_app_id_from_credential_tbs(credential_tbs);
    assert(tbs_app_id == app_id, "Failed to verify app_id");

    // The app attests each address on a new key, so the credential certificate dates the attestation
    assert(
        is_address_attestation_fresh(get_tbs_not_before_timestamp(credential_tbs), current_date),
        "The address attestation is too old",
    );

    let attestation = parse_address_client_data(client_data);
    assert((attestation.tier == 2) | (attestation.tier == 3), "Not an attested address tier");
    let verification_method = if attestation.tier == 2 {
        ADDRESS_METHOD_DOCUMENT_IOS
    } else {
        ADDRESS_METHOD_SELF_DECLARED_IOS
    };

    // The attestation names the portrait of the ID that proves identity, so it cannot be moved
    // to another ID
    assert(
        poseidon2_hash_packed(
            attestation.identity_dg2_hash,
            attestation.identity_dg2_hash_len,
        )
            == salted_dg2_hash.value,
        "The address attestation is for another ID",
    );

    check_canonical_address(address, address_len);

    // A self-declared address carries one location reading; a document address carries none
    if attestation.tier == 2 {
        assert(location == [0; 21], "Only a self-declared address carries a location reading");
    } else {
        assert(location[0] == 1, "A self-declared address needs a location reading");
    }

    let statement_digest =
        address_statement_digest(address, address_len, salted_dg1.value, location);
    assert(
        statement_digest == attestation.statement_digest,
        "The address does not match its attestation",
    );

    // Facematch-style disclosure circuits use no OPRF proof: a zero proof skips its verification
    let zero_oprf_proof = commitment::OPRFProof {
        pk: commitment::BabyJubJubPoint { x: 0, y: 0 },
        dlog_e: 0,
        dlog_s: 0,
        response_blinded: commitment::BabyJubJubPoint { x: 0, y: 0 },
        response: commitment::BabyJubJubPoint { x: 0, y: 0 },
        beta: 0,
    };
    let (nullifier, nullifier_type, oprf_pk_hash) = nullify(
        comm_in,
        salted_dg1,
        salted_expiry_date,
        salted_dg2_hash,
        salted_dg2_hash_type,
        salted_private_nullifier,
        service_scope,
        service_subscope,
        nullifier_secret,
        zero_oprf_proof,
    );

    let core = AddressCore {
        verification_method,
        holder_link: if attestation.has_second_document {
            HOLDER_LINK_FACE_MATCH
        } else {
            HOLDER_LINK_SAME_DOCUMENT
        },
        // iOS has no integrity key and no revocation tree, as for a face match
        anchors: attested_anchors(
            root_key_leaf,
            environment,
            poseidon2_hash_packed(app_id, app_id_length),
            0,
            0,
        ),
    };
    let param_commitment =
        calculate_param_commitment_sha2(committed_inputs(core, disclose, address, location));

    (param_commitment, nullifier_type, nullifier, oprf_pk_hash)
}
