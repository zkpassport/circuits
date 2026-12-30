use poseidon::poseidon2::Poseidon2;

pub struct OrderedMerkleTreeInclusionProof<let DEPTH: u32> {
    pub leaf: Field,
    pub leaf_index: Field,
    pub sibling_path: [Field; DEPTH],
}

/// The two adjacent leaves of an ordered Merkle tree that a value falls strictly between
pub struct OrderedMerkleTreeProof<let DEPTH: u32> {
    pub left: OrderedMerkleTreeInclusionProof<DEPTH>,
    pub right: OrderedMerkleTreeInclusionProof<DEPTH>,
}

impl<let DEPTH: u32> OrderedMerkleTreeProof<DEPTH> {
    pub fn new(
        left: OrderedMerkleTreeInclusionProof<DEPTH>,
        right: OrderedMerkleTreeInclusionProof<DEPTH>,
    ) -> Self {
        Self { left, right }
    }
}

/// Computes the root a leaf hashes up to along its sibling path (Poseidon2, binary tree)
pub fn ordered_mt_compute_root<let DEPTH: u32>(
    inclusion_proof: OrderedMerkleTreeInclusionProof<DEPTH>,
) -> Field {
    let path_in_bits: [bool; DEPTH] = inclusion_proof.leaf_index.to_be_bits::<DEPTH>();

    let mut current = inclusion_proof.leaf;
    for i in 0..DEPTH {
        let (left, right) = if path_in_bits[DEPTH - i - 1] {
            (inclusion_proof.sibling_path[i], current)
        } else {
            (current, inclusion_proof.sibling_path[i])
        };

        current = Poseidon2::hash([left, right], 2);
    }
    current
}

pub fn ordered_mt_verify_inclusion<let DEPTH: u32>(
    root: Field,
    inclusion_proof: OrderedMerkleTreeInclusionProof<DEPTH>,
) {
    assert(ordered_mt_compute_root(inclusion_proof) == root);
}

/// Asserts that `leaf` is not in the ordered tree: the proof gives two leaves adjacent in the
/// tree with `left < leaf < right`. The tree must hold sentinel leaves at both ends.
pub fn ordered_mt_non_membership<let DEPTH: u32>(
    root: Field,
    leaf: Field,
    proof: OrderedMerkleTreeProof<DEPTH>,
) {
    ordered_mt_verify_inclusion(root, proof.left);
    ordered_mt_verify_inclusion(root, proof.right);

    assert(proof.left.leaf.lt(leaf));
    assert(leaf.lt(proof.right.leaf));

    assert(proof.left.leaf_index + 1 == proof.right.leaf_index);
}

/// Asserts that `leaf` is not in an ordered tree without sentinels, whose leaves start at index 0
/// and are followed by zeros. `right` is the first leaf above it, or the first zero when there is
/// none. `left` is the one before `right`, and is ignored when `right` is at index 0.
pub fn ordered_mt_padded_non_membership<let DEPTH: u32>(
    root: Field,
    leaf: Field,
    proof: OrderedMerkleTreeProof<DEPTH>,
) {
    ordered_mt_verify_inclusion(root, proof.right);
    assert(
        (proof.right.leaf == 0) | leaf.lt(proof.right.leaf),
        "The leaf is not below the right one",
    );

    let left_root = ordered_mt_compute_root(proof.left);
    if proof.right.leaf_index != 0 {
        assert(left_root == root, "The left place is not in the tree");
        // Between two zeros there is nothing to compare the leaf with
        assert(proof.left.leaf != 0, "The left place is unused");
        assert(proof.left.leaf.lt(leaf), "The leaf is not above the left one");
        assert(
            proof.left.leaf_index + 1 == proof.right.leaf_index,
            "The two places are not adjacent",
        );
    }
}

mod tests {
    use super::{
        ordered_mt_compute_root, ordered_mt_padded_non_membership, OrderedMerkleTreeInclusionProof,
        OrderedMerkleTreeProof,
    };
    use poseidon::poseidon2::Poseidon2;

    global LEAVES: [Field; 8] = [10, 20, 30, 0, 0, 0, 0, 0];

    fn hash_pairs<let N: u32>(nodes: [Field; 2 * N]) -> [Field; N] {
        let mut parents = [0; N];
        for i in 0..N {
            parents[i] = Poseidon2::hash([nodes[2 * i], nodes[2 * i + 1]], 2);
        }
        parents
    }

    fn place(leaves: [Field; 8], index: u32) -> OrderedMerkleTreeInclusionProof<3> {
        let pairs: [Field; 4] = hash_pairs(leaves);
        let halves: [Field; 2] = hash_pairs(pairs);
        OrderedMerkleTreeInclusionProof {
            leaf: leaves[index],
            leaf_index: index as Field,
            sibling_path: [leaves[index ^ 1], pairs[(index / 2) ^ 1], halves[(index / 4) ^ 1]],
        }
    }

    fn check(leaves: [Field; 8], leaf: Field, left: u32, right: u32) {
        ordered_mt_padded_non_membership(
            ordered_mt_compute_root(place(leaves, 0)),
            leaf,
            OrderedMerkleTreeProof::new(place(leaves, left), place(leaves, right)),
        );
    }

    #[test]
    fn test_leaf_between_two_others_is_not_in_the_tree() {
        check(LEAVES, 15, 0, 1);
        check(LEAVES, 25, 1, 2);
    }

    #[test]
    fn test_leaf_before_the_first_is_not_in_the_tree() {
        check(LEAVES, 5, 0, 0);
    }

    #[test]
    fn test_leaf_after_the_last_is_not_in_the_tree() {
        check(LEAVES, 35, 2, 3);
    }

    #[test]
    fn test_no_leaf_is_in_an_empty_tree() {
        check([0; 8], 15, 0, 0);
    }

    #[test]
    fn test_left_place_is_ignored_when_the_right_one_is_the_first() {
        let unused =
            OrderedMerkleTreeInclusionProof { leaf: 0, leaf_index: 0, sibling_path: [0; 3] };
        ordered_mt_padded_non_membership(
            ordered_mt_compute_root(place(LEAVES, 0)),
            5,
            OrderedMerkleTreeProof::new(unused, place(LEAVES, 0)),
        );
    }

    #[test(should_fail_with = "The leaf is not below the right one")]
    fn test_first_leaf_is_in_the_tree() {
        check(LEAVES, 10, 0, 0);
    }

    #[test(should_fail_with = "The leaf is not below the right one")]
    fn test_leaf_is_in_the_tree_when_it_is_the_right_place() {
        check(LEAVES, 20, 0, 1);
    }

    #[test(should_fail_with = "The leaf is not above the left one")]
    fn test_leaf_is_in_the_tree_when_it_is_the_left_place() {
        check(LEAVES, 20, 1, 2);
    }

    #[test(should_fail_with = "The leaf is not above the left one")]
    fn test_last_leaf_is_in_the_tree() {
        check(LEAVES, 30, 2, 3);
    }

    #[test(should_fail_with = "The two places are not adjacent")]
    fn test_places_around_the_leaf_must_be_adjacent() {
        check(LEAVES, 20, 0, 2);
    }

    #[test(should_fail_with = "The left place is unused")]
    fn test_two_unused_places_prove_nothing() {
        check(LEAVES, 20, 4, 5);
    }

    #[test(should_fail_with = "The two places are not adjacent")]
    fn test_unused_place_proves_nothing_next_to_a_smaller_leaf() {
        check(LEAVES, 20, 0, 3);
    }

    #[test(should_fail)]
    fn test_right_place_must_be_in_the_tree() {
        let mut right = place(LEAVES, 2);
        right.leaf = 25;
        ordered_mt_padded_non_membership(
            ordered_mt_compute_root(place(LEAVES, 0)),
            22,
            OrderedMerkleTreeProof::new(place(LEAVES, 1), right),
        );
    }

    #[test(should_fail_with = "The left place is not in the tree")]
    fn test_left_place_must_be_in_the_tree() {
        let mut left = place(LEAVES, 1);
        left.leaf = 19;
        ordered_mt_padded_non_membership(
            ordered_mt_compute_root(place(LEAVES, 0)),
            20,
            OrderedMerkleTreeProof::new(left, place(LEAVES, 2)),
        );
    }
}
