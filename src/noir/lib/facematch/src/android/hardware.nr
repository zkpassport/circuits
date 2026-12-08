use super::AndroidKeyDescription;
use super::constants::{
    ANDROID_BOOT_KEY_ALLOWLIST_DEPTH, KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
    VERIFIED_BOOT_STATE_SELF_SIGNED, VERIFIED_BOOT_STATE_VERIFIED,
};
use poseidon::poseidon2::Poseidon2;
use utils::{
    ordered_mt::{ordered_mt_compute_root, OrderedMerkleTreeInclusionProof},
    poseidon2_hash_packed,
};

pub fn get_boot_key_allowlist_leaf(verified_boot_key: [u8; 32]) -> Field {
    poseidon2_hash_packed(verified_boot_key, 32)
}

/// Asserts that key attestation alone vouches for the device: the key lives in a TEE or
/// StrongBox, the bootloader is locked, and the OS booted verified, either with the OEM key or
/// with a user-installed key on the allowlist.
pub fn verify_hardware_device_state<let APP_ID_MAX_LEN: u32>(
    key_description: AndroidKeyDescription<APP_ID_MAX_LEN>,
    boot_key_allowlist_root: Field,
    boot_key_index: Field,
    boot_key_path: [Field; ANDROID_BOOT_KEY_ALLOWLIST_DEPTH],
) {
    assert(
        key_description.attestation_security_level >= KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        "Key attestation must come from a TEE or StrongBox",
    );
    assert(
        key_description.keymint_security_level >= KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        "Attested key must live in a TEE or StrongBox",
    );
    assert(key_description.device_locked, "Bootloader must be locked");

    let state = key_description.verified_boot_state;
    assert(
        (state == VERIFIED_BOOT_STATE_VERIFIED) | (state == VERIFIED_BOOT_STATE_SELF_SIGNED),
        "OS must pass verified boot",
    );
    if state == VERIFIED_BOOT_STATE_SELF_SIGNED {
        let root = ordered_mt_compute_root(
            OrderedMerkleTreeInclusionProof {
                leaf: get_boot_key_allowlist_leaf(key_description.verified_boot_key),
                leaf_index: boot_key_index,
                sibling_path: boot_key_path,
            },
        );
        assert(root == boot_key_allowlist_root, "Verified boot key is not on the allowlist");
    }
}

/// The integrity anchor of the parameter commitment: the boot key allowlist and the digest of
/// the APK signing certificate, which a verifier checks against the values it accepts.
pub fn calculate_hardware_integrity_anchor(
    boot_key_allowlist_root: Field,
    app_signing_digest: [u8; 32],
) -> Field {
    Poseidon2::hash(
        [boot_key_allowlist_root, poseidon2_hash_packed(app_signing_digest, 32)],
        2,
    )
}
