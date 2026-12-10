use crate::constants::{APP_ATTEST_ENV_DEVELOPMENT, APP_ATTEST_ENV_PRODUCTION};
use super::AndroidKeyDescription;
use super::constants::{
    ANDROID_LEAF_APP_SIGNER_DEVELOPMENT, ANDROID_LEAF_APP_SIGNER_PRODUCTION,
    ANDROID_LEAF_VERIFIED_BOOT_KEY, ANDROID_REVOCATION_TREE_DEPTH,
    KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT, VERIFIED_BOOT_STATE_SELF_SIGNED,
    VERIFIED_BOOT_STATE_VERIFIED,
};
use super::revocation::is_in_tree;
use utils::poseidon2_hash_packed;

/// Asserts that key attestation alone vouches for the device: the key lives in a TEE or
/// StrongBox, the bootloader is locked, and the OS booted verified, either with the OEM key or
/// with a user-installed key the tree lists.
pub fn verify_hardware_device_state<let APP_ID_MAX_LEN: u32>(
    key_description: AndroidKeyDescription<APP_ID_MAX_LEN>,
    revocation_root: Field,
    boot_key_index: Field,
    boot_key_path: [Field; ANDROID_REVOCATION_TREE_DEPTH],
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
        assert(
            is_in_tree(
                revocation_root,
                ANDROID_LEAF_VERIFIED_BOOT_KEY,
                poseidon2_hash_packed(key_description.verified_boot_key, 32),
                boot_key_index,
                boot_key_path,
            ),
            "Verified boot key is not on the allowlist",
        );
    }
}

/// Asserts that the certificate the attested app is signed with is one the tree lists for the
/// claimed environment, so a development build can not claim production.
pub fn verify_app_signer(
    app_signing_digest: [u8; 32],
    environment: u8,
    revocation_root: Field,
    app_signer_index: Field,
    app_signer_path: [Field; ANDROID_REVOCATION_TREE_DEPTH],
) {
    assert(
        (environment == APP_ATTEST_ENV_PRODUCTION) | (environment == APP_ATTEST_ENV_DEVELOPMENT),
        "Unknown environment",
    );
    let leaf_type = if environment == APP_ATTEST_ENV_PRODUCTION {
        ANDROID_LEAF_APP_SIGNER_PRODUCTION
    } else {
        ANDROID_LEAF_APP_SIGNER_DEVELOPMENT
    };
    assert(
        is_in_tree(
            revocation_root,
            leaf_type,
            poseidon2_hash_packed(app_signing_digest, 32),
            app_signer_index,
            app_signer_path,
        ),
        "App signing certificate is not accepted for this environment",
    );
}
