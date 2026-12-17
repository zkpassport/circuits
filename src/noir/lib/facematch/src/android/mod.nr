use crate::constants::APP_ID_MAX_LEN;
use data_check_tbs_pubkey::verify_ecdsa_pubkey_in_tbs;
use sha256;
use sha512::sha384;
use sig_check_ecdsa::{verify_nist_p256, verify_nist_p384};
use utils::{
    check_zero_padding, find_subarray_index, find_subarray_index_strict, get_array_slice,
    poseidon2_hash_packed, unsafe_get_asn1_element_length,
};
use utils::der::{self, read_length};

pub mod constants;
pub mod hardware;
pub mod revocation;
use constants::{
    ANDROID_KEY_ORIGIN_GENERATED, OID_ANDROID_KEY_ATTESTATION, TAG_ATTESTATION_APPLICATION_ID,
    TAG_CREATION_DATE_TIME, TAG_ROOT_OF_TRUST,
};
pub mod tests;

/// Advance from a TLV's tag octet (at `pos`) to the start of its content (descend into
/// a constructed element).
fn enter_element<let N: u32>(tbs: [u8; N], pos: u32) -> u32 {
    let (_, consumed) = read_length(tbs, pos + 1);
    pos + 1 + consumed
}

/// Advance from a TLV's tag octet (at `pos`) past the whole element (skip it entirely).
/// Assumes a single-byte tag.
fn skip_element<let N: u32>(tbs: [u8; N], pos: u32) -> u32 {
    let (len, consumed) = read_length(tbs, pos + 1);
    pos + 1 + consumed + len
}

/// Number of identifier (tag) octets at `pos`: 1 for the low-tag form, or 1 + the
/// base-128 octets of the high-tag form (low 5 bits == 0x1F) that authorization entries
/// use (e.g. attestationApplicationId [709] = BF 85 45).
fn tag_length<let N: u32>(tbs: [u8; N], pos: u32) -> u32 {
    let mut len: u32 = 1;
    if (tbs[pos] & der::HIGH_TAG_NUMBER) == der::HIGH_TAG_NUMBER {
        let mut done: bool = false;
        for i in 0..4 {
            if !done {
                len += 1;
                if (tbs[pos + 1 + i] & 0x80) == 0 {
                    done = true;
                }
            }
        }
    }
    len
}

/// Advance past a whole TLV whose tag may be multi-byte (a context-specific
/// authorization entry): skip the identifier octets, then the length field and content.
fn skip_tagged_element<let N: u32>(tbs: [u8; N], pos: u32) -> u32 {
    let tl: u32 = tag_length(tbs, pos);
    let (len, consumed) = read_length(tbs, pos + tl);
    pos + tl + consumed + len
}

/// Bounds of the two authorization lists of the Android KeyDescription, and the security
/// levels it reports for the attestation and for the key.
struct KeyDescriptionLayout {
    attestation_security_level: u8,
    keymint_security_level: u8,
    software_enforced_start: u32,
    software_enforced_end: u32,
    hardware_enforced_start: u32,
    hardware_enforced_end: u32,
}

fn read_enumerated<let N: u32>(tbs: [u8; N], pos: u32) -> u8 {
    assert(
        (tbs[pos] == der::ENUMERATED) & (tbs[pos + 1] == 0x01),
        "expected a one-byte ENUMERATED",
    );
    tbs[pos + 2]
}

/// Walks the KeyDescription structurally. The attestation OID is anchored on its first
/// occurrence and the attacker-chosen `attestationChallenge` is skipped by length, so no
/// field can be read from bytes the app controls.
/// Framing: optional 01 critical BOOLEAN -> 04 extension OCTET STRING -> 30 KeyDescription ->
/// attestationVersion, attestationSecurityLevel, keyMintVersion, keyMintSecurityLevel,
/// attestationChallenge, uniqueId, softwareEnforced, hardwareEnforced.
fn get_key_description_layout<let TBS_MAX_LEN: u32>(
    tbs: [u8; TBS_MAX_LEN],
) -> KeyDescriptionLayout {
    let oid_offset = find_subarray_index_strict(OID_ANDROID_KEY_ATTESTATION, tbs);
    assert(
        oid_offset < TBS_MAX_LEN,
        "Android Key Attestation OID not found in credential certificate",
    );

    let mut p: u32 = oid_offset + OID_ANDROID_KEY_ATTESTATION.len();
    // DER leaves out the default critical flag, but some StrongBox chips write it (01 01 00)
    if tbs[p] == der::BOOLEAN {
        assert(tbs[p + 1] == 0x01, "critical flag must be a one-byte BOOLEAN");
        p += 3;
    }
    p = der::expect(tbs, p, der::OCTET_STRING).1;
    let (description_len, description_consumed) = read_length(tbs, p + 1);
    let description_end = p + 1 + description_consumed + description_len;
    assert(description_end <= TBS_MAX_LEN, "KeyDescription exceeds certificate bounds");
    p = der::expect(tbs, p, der::SEQUENCE).1;

    p = skip_element(tbs, p);
    let attestation_security_level = read_enumerated(tbs, p);
    p = skip_element(tbs, p);
    p = skip_element(tbs, p);
    let keymint_security_level = read_enumerated(tbs, p);
    p = skip_element(tbs, p);
    p = skip_element(tbs, p);
    p = skip_element(tbs, p);

    assert(tbs[p] == der::SEQUENCE, "softwareEnforced SEQUENCE not found");
    let (sw_len, sw_consumed) = read_length(tbs, p + 1);
    let software_enforced_start = p + 1 + sw_consumed;
    let software_enforced_end = software_enforced_start + sw_len;
    assert(software_enforced_end <= description_end, "softwareEnforced exceeds KeyDescription");

    p = software_enforced_end;
    assert(tbs[p] == der::SEQUENCE, "hardwareEnforced SEQUENCE not found");
    let (hw_len, hw_consumed) = read_length(tbs, p + 1);
    let hardware_enforced_start = p + 1 + hw_consumed;
    let hardware_enforced_end = hardware_enforced_start + hw_len;
    assert(hardware_enforced_end <= description_end, "hardwareEnforced exceeds KeyDescription");

    KeyDescriptionLayout {
        attestation_security_level,
        keymint_security_level,
        software_enforced_start,
        software_enforced_end,
        hardware_enforced_start,
        hardware_enforced_end,
    }
}

/// Finds the entry with a three-byte context tag in an authorization list, stepping from tag
/// to tag by length so a value that merely contains the tag bytes is never matched.
/// Returns the position of the entry's content.
fn find_authorization_entry<let N: u32>(tbs: [u8; N], start: u32, end: u32, tag: [u8; 3]) -> u32 {
    let MAX_ENTRIES: u32 = 48;
    let mut p = start;
    let mut content_offset: u32 = N;
    let mut found: bool = false;
    for _ in 0..MAX_ENTRIES {
        if !found & (p + 3 <= end) {
            if (tbs[p] == tag[0]) & (tbs[p + 1] == tag[1]) & (tbs[p + 2] == tag[2]) {
                let (len, consumed) = read_length(tbs, p + 3);
                content_offset = p + 3 + consumed;
                assert(content_offset + len <= end, "authorization entry exceeds its list");
                found = true;
            } else {
                p = skip_tagged_element(tbs, p);
            }
        }
    }
    assert(found, "authorization entry not found");
    content_offset
}

/// Reads the attestationApplicationId [709] from softwareEnforced, where Keystore records the
/// package name and the digest of the certificate the APK is signed with.
/// Framing: OCTET STRING -> SEQUENCE -> SET OF AttestationPackageInfo -> SEQUENCE ->
/// packageName OCTET STRING, then the SET OF signatureDigests.
fn get_attestation_application_id<let TBS_MAX_LEN: u32, let APP_ID_MAX_LEN: u32>(
    tbs: [u8; TBS_MAX_LEN],
    layout: KeyDescriptionLayout,
) -> ([u8; APP_ID_MAX_LEN], u32, [u8; 32]) {
    let mut q = find_authorization_entry(
        tbs,
        layout.software_enforced_start,
        layout.software_enforced_end,
        TAG_ATTESTATION_APPLICATION_ID,
    );
    q = der::expect(tbs, q, der::OCTET_STRING).1;
    q = der::expect(tbs, q, der::SEQUENCE).1;
    let packages_offset = q;
    q = der::expect(tbs, q, der::SET).1;
    q = der::expect(tbs, q, der::SEQUENCE).1;
    assert(tbs[q] == der::OCTET_STRING, "packageName OCTET STRING not found");
    let (app_id_length, app_id_len_bytes) = read_length(tbs, q + 1);
    let app_id_offset = q + 1 + app_id_len_bytes;
    assert(app_id_offset + app_id_length <= TBS_MAX_LEN, "App ID exceeds certificate bounds");
    assert(app_id_length <= APP_ID_MAX_LEN, "App ID length exceeds maximum allowed length");

    let mut app_id = [0u8; APP_ID_MAX_LEN];
    for i in 0..APP_ID_MAX_LEN {
        if i < app_id_length {
            app_id[i] = tbs[app_id_offset + i];
        }
    }

    let mut d = skip_element(tbs, packages_offset);
    d = der::expect(tbs, d, der::SET).1;
    assert(
        (tbs[d] == der::OCTET_STRING) & (tbs[d + 1] == 32),
        "signature digest must be a SHA-256 digest",
    );
    assert(d + 2 + 32 <= layout.software_enforced_end, "signature digest exceeds softwareEnforced");
    let mut signing_digest = [0u8; 32];
    for i in 0..32 {
        signing_digest[i] = tbs[d + 2 + i];
    }

    (app_id, app_id_length, signing_digest)
}

pub fn get_app_id_from_credential_tbs<let TBS_MAX_LEN: u32, let APP_ID_MAX_LEN: u32>(
    tbs: [u8; TBS_MAX_LEN],
) -> ([u8; APP_ID_MAX_LEN], u32) {
    let layout = get_key_description_layout(tbs);
    let (app_id, app_id_length, _) = get_attestation_application_id(tbs, layout);
    (app_id, app_id_length)
}

/// What the Android key attestation says about the device and the app, read from the
/// credential certificate. `device_locked` and `verified_boot_*` come from hardwareEnforced;
/// the package name, signing digest and key creation time from softwareEnforced, which the OS
/// fills in, so they hold only once the boot state shows the OS is genuine.
pub struct AndroidKeyDescription<let APP_ID_MAX_LEN: u32> {
    pub attestation_security_level: u8,
    pub keymint_security_level: u8,
    pub verified_boot_key: [u8; 32],
    pub device_locked: bool,
    pub verified_boot_state: u8,
    /// Unix seconds
    pub key_creation_timestamp: u64,
    pub app_id: [u8; APP_ID_MAX_LEN],
    pub app_id_length: u32,
    pub app_signing_digest: [u8; 32],
}

/// Reads creationDateTime [701], milliseconds since the epoch, as unix seconds
fn read_creation_timestamp<let N: u32>(tbs: [u8; N], pos: u32) -> u64 {
    assert(tbs[pos] == der::INTEGER, "creationDateTime INTEGER not found");
    let len = tbs[pos + 1] as u32;
    assert((len >= 1) & (len <= 8), "creationDateTime too long");
    assert(tbs[pos + 2] < 0x80, "creationDateTime must be positive");
    let mut millis: u64 = 0;
    for i in 0..8 {
        if i < len {
            millis = millis * 256 + tbs[pos + 2 + i] as u64;
        }
    }
    millis / 1000
}

pub fn get_key_description<let TBS_MAX_LEN: u32, let APP_ID_MAX_LEN: u32>(
    tbs: [u8; TBS_MAX_LEN],
) -> AndroidKeyDescription<APP_ID_MAX_LEN> {
    let layout = get_key_description_layout(tbs);
    let (app_id, app_id_length, app_signing_digest) = get_attestation_application_id(tbs, layout);

    // rootOfTrust [704]: SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN,
    // verifiedBootState ENUMERATED, verifiedBootHash OCTET STRING }
    let mut r = find_authorization_entry(
        tbs,
        layout.hardware_enforced_start,
        layout.hardware_enforced_end,
        TAG_ROOT_OF_TRUST,
    );
    r = der::expect(tbs, r, der::SEQUENCE).1;
    assert((tbs[r] == der::OCTET_STRING) & (tbs[r + 1] == 32), "verifiedBootKey must be 32 bytes");
    let mut verified_boot_key = [0u8; 32];
    for i in 0..32 {
        verified_boot_key[i] = tbs[r + 2 + i];
    }
    r += 34;
    assert((tbs[r] == der::BOOLEAN) & (tbs[r + 1] == 0x01), "deviceLocked BOOLEAN not found");
    let device_locked = tbs[r + 2] != 0;
    r += 3;
    let verified_boot_state = read_enumerated(tbs, r);
    assert(r + 3 <= layout.hardware_enforced_end, "rootOfTrust exceeds hardwareEnforced");

    let creation_offset = find_authorization_entry(
        tbs,
        layout.software_enforced_start,
        layout.software_enforced_end,
        TAG_CREATION_DATE_TIME,
    );
    let key_creation_timestamp = read_creation_timestamp(tbs, creation_offset);

    AndroidKeyDescription {
        attestation_security_level: layout.attestation_security_level,
        keymint_security_level: layout.keymint_security_level,
        verified_boot_key,
        device_locked,
        verified_boot_state,
        key_creation_timestamp,
        app_id,
        app_id_length,
        app_signing_digest,
    }
}

/// Reads the serial number of a certificate from its TBS, as an integer. Serials are at most
/// 20 octets (RFC 5280), plus a leading zero when the top bit is set, so they fit in a Field.
pub fn get_tbs_serial_number<let TBS_MAX_LEN: u32>(tbs: [u8; TBS_MAX_LEN]) -> Field {
    let mut p = der::expect(tbs, 0, der::SEQUENCE).1;
    if tbs[p] == der::context_tag(0) {
        p = skip_element(tbs, p);
    }
    assert(tbs[p] == der::INTEGER, "serialNumber INTEGER not found");
    let len = tbs[p + 1] as u32;
    assert((len >= 1) & (len <= 21), "serialNumber too long");
    assert((len < 21) | (tbs[p + 2] == 0), "serialNumber too long");
    let mut serial: Field = 0;
    for i in 0..21 {
        if i < len {
            serial = serial * 256 + tbs[p + 2 + i] as Field;
        }
    }
    serial
}

// NOTE: unlike the hardened `get_app_id_from_credential_tbs`, this still uses non-strict
// `find_subarray_index` + a flat forward scan over a window that includes the
// attacker-controlled attestationChallenge. NOT currently exploitable: no circuit `main`
// calls it (the `// TODO: Only accept GENERATED` in constants.nr is unwired). If it is
// ever wired into an acceptance path, harden it like `get_app_id`: strict OID anchor +
// structural walk into softwareEnforced before searching for the tag.
pub fn get_key_origin_from_credential_tbs<let TBS_MAX_LEN: u32>(tbs: [u8; TBS_MAX_LEN]) -> u8 {
    // Find Android Key Attestation extension OID in the TBS certificate
    let oid_offset = find_subarray_index(OID_ANDROID_KEY_ATTESTATION, tbs);
    assert(
        oid_offset < TBS_MAX_LEN,
        "Android Key Attestation OID not found in credential certificate",
    );

    // Look for the key origin in the TBS certificate
    let key_origin_offset = oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + 1;
    assert(key_origin_offset < TBS_MAX_LEN, "Key origin not found in credential certificate");

    // Read the key origin
    let mut key_origin_offset = TBS_MAX_LEN; // Default to not found
    let mut found_key_origin = false;
    // There are lot of possible extensions in the TBS certificate, so we need to search for the key origin
    // in a large distance
    let KEY_ORIGIN_SEARCH_DISTANCE = 400;
    // Search for the key origin tag pattern (BF 85 3E) within the extension
    for i in 0..KEY_ORIGIN_SEARCH_DISTANCE {
        if (oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 2 < TBS_MAX_LEN)
            & !found_key_origin {
            if (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i] == 0xBF)
                & (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 1] == 0x85)
                & (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 2] == 0x3E)
                // The length should be 3 bytes (the tag of an integer, length of the integer, and the integer itself)
                & (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 3] == 0x03)
                & (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 4] == der::INTEGER)
                // The integer should only be 1 byte as it's a small enum
                & (tbs[oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 5] == 0x01) {
                key_origin_offset = oid_offset + OID_ANDROID_KEY_ATTESTATION.len() + i + 6;
                found_key_origin = true;
            }
        }
    }
    assert(found_key_origin, "Key origin not found in credential certificate");
    assert(key_origin_offset < TBS_MAX_LEN, "Key origin offset out of bounds");

    // Read the key origin as an integer
    let key_origin = tbs[key_origin_offset];
    key_origin
}
