// TODO: Only accept GENERATED
pub global ANDROID_KEY_ORIGIN_GENERATED: u8 = 0;
pub global ANDROID_KEY_ORIGIN_DERIVED: u8 = 1;
pub global ANDROID_KEY_ORIGIN_IMPORTED: u8 = 2;
pub global ANDROID_KEY_ORIGIN_UNKNOWN: u8 = 3;
pub global ANDROID_KEY_ORIGIN_SECURELY_IMPORTED: u8 = 4;

// OID_ANDROID_KEY_ATTESTATION: 1.3.6.1.4.1.11129.2.1.17 (DER encoded: 060A2B06010401D679020111)
pub global OID_ANDROID_KEY_ATTESTATION: [u8; 12] =
    [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];

// Where the key lives and the attestation is produced: 0 is software, which is not accepted
// The secure world of the main processor (TEE)
pub global KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT: u8 = 1;
// A dedicated secure chip
pub global KM_SECURITY_LEVEL_STRONGBOX: u8 = 2;

// Tags of the authorization list entries read from the KeyDescription: context-specific,
// constructed, with the tag number in the two bytes that follow
// creationDateTime [701]
pub global TAG_CREATION_DATE_TIME: [u8; 3] = [0xBF, 0x85, 0x3D];
// rootOfTrust [704]
pub global TAG_ROOT_OF_TRUST: [u8; 3] = [0xBF, 0x85, 0x40];
// attestationApplicationId [709]
pub global TAG_ATTESTATION_APPLICATION_ID: [u8; 3] = [0xBF, 0x85, 0x45];

// The bootloader verified the OS with the key the OEM fused into the device
pub global VERIFIED_BOOT_STATE_VERIFIED: u8 = 0;
// The bootloader verified the OS with a key the user installed, as GrapheneOS does on Pixels;
// the key must then be on the boot key allowlist
pub global VERIFIED_BOOT_STATE_SELF_SIGNED: u8 = 1;

// One ordered tree, published in the attestation revocation registry, holds everything a
// verifier has to agree on for Android: the attestation certificate serial numbers Google lists
// as revoked, the verified boot keys accepted for a user-installed OS, and the certificates the
// app is signed with. A leaf is Poseidon2(type, value), so a value of one type never stands for
// another.
pub global ANDROID_REVOCATION_TREE_DEPTH: u32 = 20;
pub global ANDROID_LEAF_REVOKED_SERIAL: Field = 1;
pub global ANDROID_LEAF_VERIFIED_BOOT_KEY: Field = 2;
pub global ANDROID_LEAF_APP_SIGNER_PRODUCTION: Field = 3;
pub global ANDROID_LEAF_APP_SIGNER_DEVELOPMENT: Field = 4;

// The packed Poseidon2 hash of the Play Integrity public key, which the circuits committed as the
// integrity key hash while they verified a Play Integrity token. Verifiers built for those circuits
// expect it, so it stays in the parameter commitment.
pub global ANDROID_INTEGRITY_PUBLIC_KEY_HASH: Field =
    8544227306600425492560068004835614964118871262589609739238120993689090208159;
