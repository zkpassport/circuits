// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_dsc;
use sig_check_rsa::verify_signature;
use utils::{ordered_mt::OrderedMerkleTreeProof, types::Alpha3CountryCode};

fn main(
    certificate_registry_root: pub Field,
    schema_version: u16,
    timestamp: u32,
    certificate_tree_index: Field,
    certificate_tree_hash_path: [Field; 16],
    certificate_tags: [Field; 3],
    salt: Field,
    country: Alpha3CountryCode,
    csc_expiry: u32,
    csc_fingerprint: Field,
    revocation_tree_root: Field,
    revocation_proof: OrderedMerkleTreeProof<14>,
    masterlist_tree_root: Field,
    tbs_certificate: [u8; 1000],
    csc_pubkey: [u8; 128],
    csc_pubkey_redc_param: [u8; 129],
    dsc_signature: [u8; 128],
    exponent: u32,
    pss_salt_len: u32,
) -> pub Field {
    // Get the length of tbs_certificate by parsing the ASN.1
    // Safety: This is safe because the length must be correct for the hash and signature to be valid
    let tbs_certificate_len = unsafe { utils::unsafe_get_asn1_element_length(tbs_certificate) };
    assert(
        verify_signature::<128, 1, 1000, 48>(
            csc_pubkey,
            dsc_signature,
            csc_pubkey_redc_param,
            exponent,
            tbs_certificate,
            tbs_certificate_len,
            pss_salt_len,
        ),
        "RSA signature verification failed",
    );
    let comm_out = commit_to_dsc(
        certificate_registry_root,
        schema_version,
        timestamp,
        certificate_tree_index,
        certificate_tree_hash_path,
        certificate_tags,
        country,
        tbs_certificate,
        salt,
        csc_pubkey,
        csc_expiry,
        csc_fingerprint,
        revocation_tree_root,
        revocation_proof,
        masterlist_tree_root,
    );
    comm_out
}
