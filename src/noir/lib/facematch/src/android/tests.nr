// Auto-generated regression tests for the Android FaceMatch app-identity parser.
// The real credential TBS below is captured from the `android_strict_mode_dev`
// facematch fixture; its attestationApplicationId (in softwareEnforced) is
// "app.zkpassport.zkpassport".
use crate::constants::{APP_ATTEST_ENV_DEVELOPMENT, APP_ATTEST_ENV_PRODUCTION};
use super::constants::{
    ANDROID_LEAF_APP_SIGNER_DEVELOPMENT, ANDROID_LEAF_REVOKED_SERIAL,
    ANDROID_LEAF_VERIFIED_BOOT_KEY, ANDROID_REVOCATION_TREE_DEPTH, KM_SECURITY_LEVEL_STRONGBOX,
    VERIFIED_BOOT_STATE_VERIFIED,
};
use super::{get_app_id_from_credential_tbs, get_key_description, get_tbs_serial_number};
use super::hardware::{get_app_signer_value, verify_app_signer, verify_hardware_device_state};
use super::revocation::{assert_serial_not_revoked, get_tree_leaf, RevocationProof};
use poseidon::poseidon2::Poseidon2;
use utils::{ordered_mt::OrderedMerkleTreeInclusionProof, poseidon2_hash_packed};

global REAL_CREDENTIAL_TBS: [u8; 1000] = [
    48, 130, 2, 94, 160, 3, 2, 1, 2, 2, 1, 1, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 48, 63,
    49, 18, 48, 16, 6, 3, 85, 4, 10, 19, 9, 83, 116, 114, 111, 110, 103, 66, 111, 120, 49, 41, 48,
    39, 6, 3, 85, 4, 3, 19, 32, 50, 49, 52, 51, 102, 57, 50, 48, 98, 56, 54, 101, 51, 52, 98, 100,
    100, 54, 53, 99, 99, 54, 97, 101, 100, 101, 50, 48, 55, 101, 48, 102, 48, 30, 23, 13, 55, 48,
    48, 49, 48, 49, 48, 48, 48, 48, 48, 48, 90, 23, 13, 52, 56, 48, 49, 48, 49, 48, 48, 48, 48, 48,
    48, 90, 48, 31, 49, 29, 48, 27, 6, 3, 85, 4, 3, 19, 20, 65, 110, 100, 114, 111, 105, 100, 32,
    75, 101, 121, 115, 116, 111, 114, 101, 32, 75, 101, 121, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206,
    61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 76, 142, 161, 132, 148, 71, 101,
    172, 205, 118, 196, 252, 134, 68, 108, 217, 41, 187, 27, 245, 211, 127, 239, 23, 90, 158, 82,
    131, 76, 230, 52, 132, 218, 17, 82, 102, 252, 97, 145, 180, 238, 160, 223, 173, 161, 228, 153,
    42, 43, 235, 77, 179, 74, 99, 166, 229, 117, 224, 235, 44, 248, 2, 249, 83, 163, 130, 1, 105,
    48, 130, 1, 101, 48, 14, 6, 3, 85, 29, 15, 1, 1, 255, 4, 4, 3, 2, 7, 128, 48, 130, 1, 81, 6, 10,
    43, 6, 1, 4, 1, 214, 121, 2, 1, 17, 4, 130, 1, 65, 48, 130, 1, 61, 2, 2, 1, 44, 10, 1, 2, 2, 2,
    1, 44, 10, 1, 2, 4, 36, 100, 98, 57, 48, 48, 97, 49, 97, 45, 97, 55, 50, 99, 45, 52, 55, 49, 98,
    45, 56, 98, 54, 102, 45, 55, 53, 51, 49, 100, 48, 57, 100, 50, 55, 97, 102, 4, 0, 48, 91, 191,
    133, 61, 8, 2, 6, 1, 153, 227, 140, 96, 168, 191, 133, 69, 75, 4, 73, 48, 71, 49, 33, 48, 31, 4,
    25, 97, 112, 112, 46, 122, 107, 112, 97, 115, 115, 112, 111, 114, 116, 46, 122, 107, 112, 97,
    115, 115, 112, 111, 114, 116, 2, 2, 3, 135, 49, 34, 4, 32, 250, 198, 23, 69, 220, 9, 3, 120,
    111, 185, 237, 230, 42, 150, 43, 57, 159, 115, 72, 240, 187, 111, 137, 155, 131, 50, 102, 117,
    145, 3, 59, 156, 48, 129, 167, 161, 8, 49, 6, 2, 1, 2, 2, 1, 3, 162, 3, 2, 1, 3, 163, 4, 2, 2,
    1, 0, 165, 8, 49, 6, 2, 1, 4, 2, 1, 6, 170, 3, 2, 1, 1, 191, 131, 119, 2, 5, 0, 191, 133, 62, 3,
    2, 1, 0, 191, 133, 64, 76, 48, 74, 4, 32, 0, 63, 26, 222, 157, 71, 110, 97, 43, 0, 242, 152, 62,
    106, 215, 220, 209, 94, 106, 128, 204, 45, 187, 0, 141, 167, 214, 131, 158, 215, 58, 143, 1, 1,
    255, 10, 1, 0, 4, 32, 127, 211, 148, 157, 174, 28, 18, 161, 19, 217, 129, 202, 208, 201, 188,
    37, 85, 14, 231, 194, 41, 247, 184, 251, 176, 151, 50, 164, 224, 109, 74, 2, 191, 133, 65, 5, 2,
    3, 2, 34, 224, 191, 133, 66, 5, 2, 3, 3, 22, 169, 191, 133, 78, 6, 2, 4, 1, 52, 218, 9, 191,
    133, 79, 6, 2, 4, 1, 52, 218, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

// Byte offset of the attacker-controllable attestationChallenge *content* within the
// TBS above (KeyDescription field 5, which precedes softwareEnforced).
global CHALLENGE_CONTENT_OFFSET: u32 = 309;

// A fully-formed attestationApplicationId marker (BF 85 45 ... package "spoofed"),
// 26 bytes, small enough to fit inside the 36-byte attestationChallenge. A pre-fix
// flat forward scan from the extension OID would encounter this before the genuine
// tag in softwareEnforced and return "spoofed"; the structural walk skips the
// challenge entirely and must ignore it.
global PLANTED_SPOOF_MARKER: [u8; 26] = [
    0xBF, 0x85, 0x45, 0x16, // attestationApplicationId [709], len 22
    0x04, 0x14, //             OCTET STRING, len 20
    0x30, 0x12, //             AttestationApplicationId SEQUENCE, len 18
    0x31, 0x0E, //             packages SET, len 14
    0x30, 0x0C, //             AttestationPackageInfo SEQUENCE, len 12
    0x04, 0x07, 0x73, 0x70, 0x6F, 0x6F, 0x66, 0x65, 0x64, // packageName OCTET "spoofed"
    0x02, 0x01, 0x01, //       version INTEGER 1
    0x31, 0x00, //             signatureDigests SET, empty
];

// Offsets in the TBS above of the end of the attestation extension OID, and of the two-byte
// lengths that enclose that extension: TBSCertificate, [3] extensions, extensions SEQUENCE and
// the extension SEQUENCE.
global ATTESTATION_OID_END_OFFSET: u32 = 285;
global ENCLOSING_LENGTH_OFFSETS: [u32; 4] = [2, 247, 251, 271];

// The TBS above with `critical_flag` written between the attestation extension OID and its
// value, as some StrongBox chips do, and the enclosing lengths grown to fit.
fn with_critical_flag(critical_flag: [u8; 3]) -> [u8; 1000] {
    let mut tbs = [0u8; 1000];
    for i in 0..1000 - 3 {
        if i < ATTESTATION_OID_END_OFFSET {
            tbs[i] = REAL_CREDENTIAL_TBS[i];
        } else {
            tbs[i + 3] = REAL_CREDENTIAL_TBS[i];
        }
    }
    for i in 0..3 {
        tbs[ATTESTATION_OID_END_OFFSET + i] = critical_flag[i];
    }
    for i in 0..ENCLOSING_LENGTH_OFFSETS.len() {
        let offset = ENCLOSING_LENGTH_OFFSETS[i];
        let length = (tbs[offset] as u32) * 256 + (tbs[offset + 1] as u32) + 3;
        tbs[offset] = (length / 256) as u8;
        tbs[offset + 1] = (length % 256) as u8;
    }
    tbs
}

fn expected_app_id() -> ([u8; 32], u32) {
    let s = "app.zkpassport.zkpassport".as_bytes();
    let mut e = [0u8; 32];
    for i in 0..s.len() {
        e[i] = s[i];
    }
    (e, s.len())
}

// Happy path: the genuine app id is read from a real attestation certificate.
#[test]
fn test_get_app_id_real_cert() {
    let (app_id, len): ([u8; 32], u32) = get_app_id_from_credential_tbs(REAL_CREDENTIAL_TBS);
    let (expected, expected_len) = expected_app_id();
    assert(len == expected_len, "app id length mismatch");
    assert(app_id == expected, "app id mismatch");
}

// Regression (facematch Android app-identity finding): a spoof marker planted inside
// the attacker-controlled attestationChallenge must NOT be picked up. The structural
// walk reads the app id from softwareEnforced, so the genuine id is returned and the
// planted "spoofed" is ignored. Pre-fix, the flat scan returned "spoofed".
#[test]
fn test_get_app_id_ignores_planted_challenge() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    for i in 0..PLANTED_SPOOF_MARKER.len() {
        tbs[CHALLENGE_CONTENT_OFFSET + i] = PLANTED_SPOOF_MARKER[i];
    }
    let (app_id, len): ([u8; 32], u32) = get_app_id_from_credential_tbs(tbs);
    let (expected, expected_len) = expected_app_id();
    assert(len == expected_len, "planted challenge changed the app id length");
    assert(app_id == expected, "planted challenge spoofed the app id");
}

// The FCNT M08's StrongBox writes the default critical flag of the attestation extension
#[test]
fn test_get_app_id_with_explicit_critical_flag() {
    let (app_id, len): ([u8; 32], u32) =
        get_app_id_from_credential_tbs(with_critical_flag([0x01, 0x01, 0x00]));
    let (expected, expected_len) = expected_app_id();
    assert(len == expected_len, "critical flag changed the app id length");
    assert(app_id == expected, "critical flag changed the app id");
}

#[test(should_fail_with = "critical flag must be a one-byte BOOLEAN")]
fn test_get_app_id_rejects_malformed_critical_flag() {
    let _: ([u8; 32], u32) = get_app_id_from_credential_tbs(with_critical_flag([0x01, 0x02, 0x00]));
}

#[test]
fn test_get_tbs_serial_number_real_cert() {
    assert(get_tbs_serial_number(REAL_CREDENTIAL_TBS) == 1);
}

global REAL_VERIFIED_BOOT_KEY: [u8; 32] = [
    0, 63, 26, 222, 157, 71, 110, 97, 43, 0, 242, 152, 62, 106, 215, 220, 209, 94, 106, 128, 204,
    45, 187, 0, 141, 167, 214, 131, 158, 215, 58, 143,
];
global REAL_APP_SIGNING_DIGEST: [u8; 32] = [
    250, 198, 23, 69, 220, 9, 3, 120, 111, 185, 237, 230, 42, 150, 43, 57, 159, 115, 72, 240, 187,
    111, 137, 155, 131, 50, 102, 117, 145, 3, 59, 156,
];
global REAL_KEY_CREATION_TIMESTAMP: u64 = 1760459251;
// Offsets within REAL_CREDENTIAL_TBS of the deviceLocked and verifiedBootState values
global DEVICE_LOCKED_OFFSET: u32 = 534;
global VERIFIED_BOOT_STATE_OFFSET: u32 = 537;

#[test]
fn test_get_key_description_real_cert() {
    let description = get_key_description::<_, 32>(REAL_CREDENTIAL_TBS);
    assert(description.attestation_security_level == KM_SECURITY_LEVEL_STRONGBOX);
    assert(description.keymint_security_level == KM_SECURITY_LEVEL_STRONGBOX);
    assert(description.verified_boot_key == REAL_VERIFIED_BOOT_KEY);
    assert(description.device_locked);
    assert(description.verified_boot_state == VERIFIED_BOOT_STATE_VERIFIED);
    assert(description.key_creation_timestamp == REAL_KEY_CREATION_TIMESTAMP);
    assert(description.app_signing_digest == REAL_APP_SIGNING_DIGEST);
    let (expected, expected_len) = expected_app_id();
    assert(description.app_id == expected);
    assert(description.app_id_length == expected_len);
}

#[test]
fn test_hardware_device_state_accepts_locked_oem_device() {
    let description = get_key_description::<_, 32>(REAL_CREDENTIAL_TBS);
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

#[test(should_fail_with = "Bootloader must be locked")]
fn test_hardware_device_state_rejects_unlocked_bootloader() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    tbs[DEVICE_LOCKED_OFFSET] = 0;
    let description = get_key_description::<_, 32>(tbs);
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

#[test(should_fail_with = "OS must pass verified boot")]
fn test_hardware_device_state_rejects_unverified_os() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    tbs[VERIFIED_BOOT_STATE_OFFSET] = 2;
    let description = get_key_description::<_, 32>(tbs);
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

#[test(should_fail_with = "Attested key must live in a TEE or StrongBox")]
fn test_hardware_device_state_rejects_software_key() {
    let mut description = get_key_description::<_, 32>(REAL_CREDENTIAL_TBS);
    description.keymint_security_level = 0;
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

// KeyMint's own enum has a software level of 100 above the two hardware ones
#[test(should_fail_with = "Attested key must live in a TEE or StrongBox")]
fn test_hardware_device_state_rejects_unknown_security_level() {
    let mut description = get_key_description::<_, 32>(REAL_CREDENTIAL_TBS);
    description.keymint_security_level = 100;
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

#[test(should_fail_with = "Key attestation must come from a TEE or StrongBox")]
fn test_hardware_device_state_rejects_software_attestation() {
    let mut description = get_key_description::<_, 32>(REAL_CREDENTIAL_TBS);
    description.attestation_security_level = 0;
    verify_hardware_device_state(description, 0, 0, [0; ANDROID_REVOCATION_TREE_DEPTH]);
}

// Root of a tree whose only leaf, at index 0 with zero siblings, is `value` typed `leaf_type`
fn root_with_value(leaf_type: Field, value: Field) -> Field {
    let mut current = get_tree_leaf(leaf_type, value);
    for _ in 0..ANDROID_REVOCATION_TREE_DEPTH {
        current = Poseidon2::hash([current, 0], 2);
    }
    current
}

fn root_with(leaf_type: Field, value: [u8; 32]) -> Field {
    root_with_value(leaf_type, poseidon2_hash_packed(value, 32))
}

global APP_ID_HASH: Field = 1234;

fn root_with_signer(leaf_type: Field) -> Field {
    root_with_value(
        leaf_type,
        get_app_signer_value(APP_ID_HASH, REAL_APP_SIGNING_DIGEST),
    )
}

#[test]
fn test_hardware_device_state_accepts_allowlisted_self_signed_os() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    tbs[VERIFIED_BOOT_STATE_OFFSET] = 1;
    let description = get_key_description::<_, 32>(tbs);
    verify_hardware_device_state(
        description,
        root_with(ANDROID_LEAF_VERIFIED_BOOT_KEY, REAL_VERIFIED_BOOT_KEY),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test(should_fail_with = "Verified boot key is not on the allowlist")]
fn test_hardware_device_state_rejects_unknown_self_signed_os() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    tbs[VERIFIED_BOOT_STATE_OFFSET] = 1;
    let description = get_key_description::<_, 32>(tbs);
    verify_hardware_device_state(
        description,
        root_with(ANDROID_LEAF_VERIFIED_BOOT_KEY, [1; 32]),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

// A boot key must be listed as one: the same key listed as an app signer does not count
#[test(should_fail_with = "Verified boot key is not on the allowlist")]
fn test_hardware_device_state_rejects_boot_key_listed_under_another_type() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    tbs[VERIFIED_BOOT_STATE_OFFSET] = 1;
    let description = get_key_description::<_, 32>(tbs);
    verify_hardware_device_state(
        description,
        root_with(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT, REAL_VERIFIED_BOOT_KEY),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test]
fn test_app_signer_accepted_for_its_environment() {
    verify_app_signer(
        APP_ID_HASH,
        REAL_APP_SIGNING_DIGEST,
        APP_ATTEST_ENV_DEVELOPMENT,
        root_with_signer(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test(should_fail_with = "App signing certificate is not accepted for this environment")]
fn test_development_app_signer_rejected_for_production() {
    verify_app_signer(
        APP_ID_HASH,
        REAL_APP_SIGNING_DIGEST,
        APP_ATTEST_ENV_PRODUCTION,
        root_with_signer(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test(should_fail_with = "App signing certificate is not accepted for this environment")]
fn test_unknown_app_signer_rejected() {
    verify_app_signer(
        APP_ID_HASH,
        [7; 32],
        APP_ATTEST_ENV_DEVELOPMENT,
        root_with_signer(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test(should_fail_with = "App signing certificate is not accepted for this environment")]
fn test_app_signer_rejected_for_another_package() {
    verify_app_signer(
        APP_ID_HASH + 1,
        REAL_APP_SIGNING_DIGEST,
        APP_ATTEST_ENV_DEVELOPMENT,
        root_with_signer(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

#[test(should_fail_with = "Unknown environment")]
fn test_app_signer_rejects_unknown_environment() {
    verify_app_signer(
        APP_ID_HASH,
        REAL_APP_SIGNING_DIGEST,
        2,
        root_with_signer(ANDROID_LEAF_APP_SIGNER_DEVELOPMENT),
        0,
        [0; ANDROID_REVOCATION_TREE_DEPTH],
    );
}

// A rootOfTrust planted in the attacker-chosen attestationChallenge, claiming an unlocked
// device, must not be read in place of the genuine one in hardwareEnforced
#[test]
fn test_get_key_description_ignores_planted_root_of_trust() {
    let mut tbs = REAL_CREDENTIAL_TBS;
    let planted: [u8; 8] = [0xBF, 0x85, 0x40, 0x05, 0x30, 0x03, 0x01, 0x01];
    for i in 0..planted.len() {
        tbs[CHALLENGE_CONTENT_OFFSET + i] = planted[i];
    }
    let description = get_key_description::<_, 32>(tbs);
    assert(description.device_locked);
    assert(description.verified_boot_key == REAL_VERIFIED_BOOT_KEY);
}

// An ordered tree holding the sentinels 0 and -1 around the revoked serials 5 and 9
fn revocation_tree() -> (Field, [[Field; ANDROID_REVOCATION_TREE_DEPTH]; 4], [Field; 4]) {
    let five = get_tree_leaf(ANDROID_LEAF_REVOKED_SERIAL, 5);
    let nine = get_tree_leaf(ANDROID_LEAF_REVOKED_SERIAL, 9);
    let leaves: [Field; 4] = if five.lt(nine) {
        [0, five, nine, -1]
    } else {
        [0, nine, five, -1]
    };
    let mut zero = 0;
    let mut zeros = [0; ANDROID_REVOCATION_TREE_DEPTH];
    for i in 0..ANDROID_REVOCATION_TREE_DEPTH {
        zeros[i] = zero;
        zero = Poseidon2::hash([zero, zero], 2);
    }
    let a = Poseidon2::hash([leaves[0], leaves[1]], 2);
    let b = Poseidon2::hash([leaves[2], leaves[3]], 2);
    let mut root = Poseidon2::hash([a, b], 2);
    for i in 2..ANDROID_REVOCATION_TREE_DEPTH {
        root = Poseidon2::hash([root, zeros[i]], 2);
    }
    let mut paths = [zeros; 4];
    for j in 0..4 {
        paths[j][0] = leaves[j ^ 1];
        paths[j][1] = if j < 2 { b } else { a };
    }
    (root, paths, leaves)
}

fn revocation_proof(left_index: u32) -> (Field, RevocationProof) {
    let (root, paths, leaves) = revocation_tree();
    let proof = RevocationProof::new(
        OrderedMerkleTreeInclusionProof {
            leaf: leaves[left_index],
            leaf_index: left_index as Field,
            sibling_path: paths[left_index],
        },
        OrderedMerkleTreeInclusionProof {
            leaf: leaves[left_index + 1],
            leaf_index: (left_index + 1) as Field,
            sibling_path: paths[left_index + 1],
        },
    );
    (root, proof)
}

// Index of the leaf just below where `serial` would sit in the tree
fn left_neighbour(serial: Field) -> u32 {
    let (_, _, leaves) = revocation_tree();
    let leaf = get_tree_leaf(ANDROID_LEAF_REVOKED_SERIAL, serial);
    let mut index = 0;
    for i in 0..3 {
        if leaves[i].lt(leaf) {
            index = i;
        }
    }
    index
}

#[test]
fn test_serial_not_revoked() {
    let (root, proof) = revocation_proof(left_neighbour(7));
    assert_serial_not_revoked(root, 7, proof);
}

#[test(should_fail)]
fn test_revoked_serial_rejected() {
    let (root, proof) = revocation_proof(left_neighbour(5));
    assert_serial_not_revoked(root, 5, proof);
}

#[test(should_fail)]
fn test_revocation_proof_with_gap_rejected() {
    let (root, paths, leaves) = revocation_tree();
    let proof = RevocationProof::new(
        OrderedMerkleTreeInclusionProof { leaf: leaves[0], leaf_index: 0, sibling_path: paths[0] },
        OrderedMerkleTreeInclusionProof { leaf: leaves[2], leaf_index: 2, sibling_path: paths[2] },
    );
    assert_serial_not_revoked(root, 5, proof);
}

global EMPTY_REVOCATION_ROOT: Field =
    0x23157e6435e936c4698498358363acb2a9a811908c4806e1087677338e1c5525;

#[test]
fn test_serial_not_revoked_in_empty_revocation_tree() {
    let upper = [
        0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1,
        0x0e34ac2c09f45a503d2908bcb12f1cbae5fa4065759c88d501c097506a8b2290,
        0x21f9172d72fdcdafc312eee05cf5092980dda821da5b760a9fb8dbdf607c8a20,
        0x2373ea368857ec7af97e7b470d705848e2bf93ed7bef142a490f2119bcf82d8e,
        0x120157cfaaa49ce3da30f8b47879114977c24b266d58b0ac18b325d878aafddf,
        0x01c28fe1059ae0237b72334700697bdf465e03df03986fe05200cadeda66bd76,
        0x2d78ed82f93b61ba718b17c2dfe5b52375b4d37cbbed6f1fc98b47614b0cf21b,
        0x067243231eddf4222f3911defbba7705aff06ed45960b27f6f91319196ef97e1,
        0x1849b85f3c693693e732dfc4577217acc18295193bede09ce8b97ad910310972,
        0x2a775ea761d20435b31fa2c33ff07663e24542ffb9e7b293dfce3042eb104686,
        0x0f320b0703439a8114f81593de99cd0b8f3b9bf854601abb5b2ea0e8a3dda4a7,
        0x0d07f6e7a8a0e9199d6d92801fff867002ff5b4808962f9da2ba5ce1bdd26a73,
        0x1c4954081e324939350febc2b918a293ebcdaead01be95ec02fcbe8d2c1635d1,
        0x0197f2171ef99c2d053ee1fb5ff5ab288d56b9b41b4716c9214a4d97facc4c4a,
        0x2b9cdd484c5ba1e4d6efcc3f18734b5ac4c4a0b9102e2aeb48521a661d3feee9,
        0x14f44d672eb357739e42463497f9fdac46623af863eea4d947ca00a497dcdeb3,
        0x071d7627ae3b2eabda8a810227bf04206370ac78dbf6c372380182dbd3711fe3,
        0x2fdc08d9fe075ac58cb8c00f98697861a13b3ab6f9d41a4e768f75e477475bf5,
        0x20165fe405652104dceaeeca92950aa5adc571b8cafe192878cba58ff1be49c5,
    ];
    let mut left_path = [0; 20];
    let mut right_path = [0; 20];
    left_path[0] = 0x2523648240000001ba344d80000000086121000000000013a700000000000012;
    for i in 1..20 {
        left_path[i] = upper[i - 1];
        right_path[i] = upper[i - 1];
    }
    let proof = RevocationProof::new(
        OrderedMerkleTreeInclusionProof { leaf: 0, leaf_index: 0, sibling_path: left_path },
        OrderedMerkleTreeInclusionProof {
            leaf: 0x2523648240000001ba344d80000000086121000000000013a700000000000012,
            leaf_index: 1,
            sibling_path: right_path,
        },
    );
    assert_serial_not_revoked(
        EMPTY_REVOCATION_ROOT,
        get_tbs_serial_number(REAL_CREDENTIAL_TBS),
        proof,
    );
}
