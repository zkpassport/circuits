// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
// The address a passport or ID card chip signs in DG11, read from the chip that also proves
// identity: DG11's hash is among the hashes eContent signs, and eContent is the one the private
// nullifier commits to
use commitment::nullify;
use common::calculate_private_nullifier;
use data_check_expiry::check_expiry_from_date;
use proof_of_address::{
    AddressCore,
    AddressRequest,
    calculate_param_commitment_sha2,
    check_address_country,
    check_canonical_address,
    chip::{check_dg11_in_e_content_sha512, dg11_address, DG11_MAX_LEN},
    committed_inputs,
    HOLDER_LINK_SAME_DOCUMENT,
};
use utils::types::{DG1Data, EContentData, MRZExpiryDate, SaltedValue};

fn main(
    comm_in: pub Field,
    current_date: pub u64,
    salted_private_nullifier: SaltedValue<Field>,
    salted_expiry_date: SaltedValue<MRZExpiryDate>,
    salted_dg1: SaltedValue<DG1Data>,
    salted_dg2_hash: SaltedValue<Field>,
    salted_dg2_hash_type: SaltedValue<u32>,
    e_content: EContentData,
    sod_signature: [u8; 256],
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    // @committed
    request: AddressRequest,
    nullifier_secret: Field,
    service_scope: pub Field,
    service_subscope: pub Field,
) -> pub (Field, Field, Field, Field) {
    check_expiry_from_date(salted_expiry_date.value, current_date);

    // The private nullifier the integrity check committed is computed over DG1, eContent and the
    // SOD's signature, so recomputing it authenticates eContent
    assert(
        calculate_private_nullifier(salted_dg1.value, e_content, sod_signature)
            == salted_private_nullifier.value,
        "eContent is not the one the ID was checked with",
    );
    // Safety: the length only bounds the search for DG11's hash, and the bytes past it must be zero
    let e_content_size = unsafe { utils::unsafe_get_asn1_element_length(e_content) };
    check_dg11_in_e_content_sha512(dg11, dg11_len, e_content, e_content_size);

    let (address, address_len) = dg11_address(dg11, dg11_len);
    check_canonical_address(address, address_len);
    check_address_country(VERIFICATION_METHOD_ICAO_CHIP, request, [0, 0, 0]);

    // The address proof carries no nullifier, as another proof in the bundle does: the private
    // nullifier is handed on as its salted hash only
    let hidden_private_nullifier = SaltedValue::from_hash(salted_private_nullifier.get_hash());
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
        hidden_private_nullifier,
        service_scope,
        service_subscope,
        nullifier_secret,
        zero_oprf_proof,
    );

    // The chain from the certificate registry to eContent is proven by the ID's other proofs, so
    // an address from the chip has no anchors of its own
    let core = AddressCore {
        verification_method: VERIFICATION_METHOD_ICAO_CHIP,
        holder_link: HOLDER_LINK_SAME_DOCUMENT,
        anchors: [0; 129],
    };
    let param_commitment =
        calculate_param_commitment_sha2(committed_inputs(core, request, address, [0; 21]));

    (param_commitment, nullifier_type, nullifier, oprf_pk_hash)
}

global VERIFICATION_METHOD_ICAO_CHIP: u16 = 100;
