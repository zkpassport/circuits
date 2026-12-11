use super::constants::{ANDROID_LEAF_REVOKED_SERIAL, ANDROID_REVOCATION_TREE_DEPTH};
use poseidon::poseidon2::Poseidon2;
use utils::ordered_mt::{
    ordered_mt_compute_root, ordered_mt_non_membership, OrderedMerkleTreeInclusionProof,
    OrderedMerkleTreeProof,
};

pub type RevocationProof = OrderedMerkleTreeProof<ANDROID_REVOCATION_TREE_DEPTH>;

pub fn get_tree_leaf(leaf_type: Field, value: Field) -> Field {
    Poseidon2::hash([leaf_type, value], 2)
}

/// Asserts that a certificate serial number is not in the tree of revoked attestation
/// certificates. A leaked keybox is revoked by the serial of its attestation certificate.
pub fn assert_serial_not_revoked(revocation_root: Field, serial: Field, proof: RevocationProof) {
    ordered_mt_non_membership(
        revocation_root,
        get_tree_leaf(ANDROID_LEAF_REVOKED_SERIAL, serial),
        proof,
    );
}

/// Whether the tree holds `value` as a leaf of `leaf_type` at `leaf_index`
pub fn is_in_tree(
    revocation_root: Field,
    leaf_type: Field,
    value: Field,
    leaf_index: Field,
    sibling_path: [Field; ANDROID_REVOCATION_TREE_DEPTH],
) -> bool {
    let root = ordered_mt_compute_root(
        OrderedMerkleTreeInclusionProof {
            leaf: get_tree_leaf(leaf_type, value),
            leaf_index,
            sibling_path,
        },
    );
    root == revocation_root
}
