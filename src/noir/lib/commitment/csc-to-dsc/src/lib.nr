use common::{
    calculate_certificate_root_v1, calculate_revocation_leaf, CertificateTreeLeaf,
    compute_certificate_tree_root_using_hash_path_v1, CSC_CERT_TYPE, hash_salt_country_tbs,
};
use utils::der::get_tbs_serial_number;
use utils::ordered_mt::{ordered_mt_padded_non_membership, OrderedMerkleTreeProof};
use utils::types::Alpha3CountryCode;

/*
# Sub-circuit A: CSC to DSC
# Verifies the CSCA signed the DSC, the CSCA certificate is in the Certificate Registry
# under the published v1 certificate_registry_root, and the DSC is not in its revocation tree.
#
#   state_root                = Poseidon2(certificate_tree_root, revocation_tree_root, masterlist_tree_root)
#   certificate_registry_root = Poseidon2(packed(schema_version[u16 BE] || timestamp[u32 BE]), state_root)
#
# The revocation tree lists a DSC under the fingerprint of the CSCA certificate that signed it. The
# prover picks that certificate among those in the certificate tree with the CSCA's public key, so a
# revoked DSC must be listed under each of them.
#
# The masterlist tree root is bound to the published `certificate_registry_root` via the hash
# above, but its contents are not verified by this sub-circuit at the moment.
*/
pub fn commit_to_dsc<let CSC_KEY_SIZE: u32, let HASH_PATH_SIZE: u32, let REVOCATION_TREE_DEPTH: u32, let TBS_CERT_SIZE: u32>(
    certificate_registry_root: Field,
    schema_version: u16,
    timestamp: u32,
    certificate_tree_index: Field,
    certificate_tree_hash_path: [Field; HASH_PATH_SIZE],
    certificate_tags: [Field; 3],
    country: Alpha3CountryCode,
    tbs_certificate: [u8; TBS_CERT_SIZE],
    salt: Field,
    csc_pubkey: [u8; CSC_KEY_SIZE],
    csc_expiry: u32,
    csc_fingerprint: Field,
    revocation_tree_root: Field,
    revocation_proof: OrderedMerkleTreeProof<REVOCATION_TREE_DEPTH>,
    masterlist_tree_root: Field,
) -> Field {
    // Verify the CSCA exists in the certificate tree and recover the cert tree root.
    let leaf = CertificateTreeLeaf {
        tags: certificate_tags,
        cert_type: CSC_CERT_TYPE,
        country,
        public_key: csc_pubkey,
        expiry: csc_expiry,
        fingerprint: csc_fingerprint,
    };
    let certificate_tree_root = compute_certificate_tree_root_using_hash_path_v1(
        leaf,
        certificate_tree_index,
        certificate_tree_hash_path,
    );
    // Verify the DSC is not revoked.
    ordered_mt_padded_non_membership(
        revocation_tree_root,
        calculate_revocation_leaf(csc_fingerprint, get_tbs_serial_number(tbs_certificate)),
        revocation_proof,
    );
    // Reconstruct the published v1 certificate registry root and assert it matches the public input.
    let computed_root = calculate_certificate_root_v1(
        schema_version,
        timestamp,
        certificate_tree_root,
        revocation_tree_root,
        masterlist_tree_root,
    );
    assert(computed_root == certificate_registry_root, "Certificate registry root mismatch");
    // Output commitment glue
    let comm_out = hash_salt_country_tbs(salt, country, tbs_certificate);
    comm_out
}
