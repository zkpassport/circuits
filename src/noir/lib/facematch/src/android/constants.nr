// TODO: Only accept GENERATED
pub global ANDROID_KEY_ORIGIN_GENERATED: u8 = 0;
pub global ANDROID_KEY_ORIGIN_DERIVED: u8 = 1;
pub global ANDROID_KEY_ORIGIN_IMPORTED: u8 = 2;
pub global ANDROID_KEY_ORIGIN_UNKNOWN: u8 = 3;
pub global ANDROID_KEY_ORIGIN_SECURELY_IMPORTED: u8 = 4;

// OID_ANDROID_KEY_ATTESTATION: 1.3.6.1.4.1.11129.2.1.17 (DER encoded: 060A2B06010401D679020111)
pub global OID_ANDROID_KEY_ATTESTATION: [u8; 12] =
    [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11];

pub global KM_SECURITY_LEVEL_TRUSTED_ENVIRONMENT: u8 = 1;
pub global KM_SECURITY_LEVEL_STRONGBOX: u8 = 2;

// The bootloader verified the OS with the key the OEM fused into the device
pub global VERIFIED_BOOT_STATE_VERIFIED: u8 = 0;
// The bootloader verified the OS with a key the user installed, as GrapheneOS does on Pixels;
// the key must then be on the boot key allowlist
pub global VERIFIED_BOOT_STATE_SELF_SIGNED: u8 = 1;

pub global ANDROID_BOOT_KEY_ALLOWLIST_DEPTH: u32 = 8;

// Ordered tree of the attestation certificate serial numbers Google lists as revoked
pub global ANDROID_REVOCATION_TREE_DEPTH: u32 = 20;
