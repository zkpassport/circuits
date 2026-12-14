import * as fs from "fs"
import * as path from "path"
import { exec, execSync } from "child_process"
import { compileCircuit } from "../utils"
import { CERTIFICATE_MERKLE_TREE_HEIGHT } from "@zkpassport/utils"
import { sign } from "crypto"

// Function to ensure directory exists
function ensureDirectoryExistence(filePath: string) {
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true })
  } catch (e) {}
}

const SIGNED_ATTRIBUTES_SIZE = 256

const generatedCircuits: {
  name: string
  path: string
}[] = []

function getHashAlgorithmByteSize(
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
) {
  if (hash_algorithm === "sha1") {
    return 20
  } else if (hash_algorithm === "sha224") {
    return 28
  } else if (hash_algorithm === "sha256") {
    return 32
  } else if (hash_algorithm === "sha384") {
    return 48
  } else if (hash_algorithm === "sha512") {
    return 64
  }
}

function getHashAlgorithmIdentifier(
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
) {
  return `${hash_algorithm.toUpperCase()}_IDENTIFIER`
}

function getHashAlgorithmDigestLength(
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
) {
  return `${hash_algorithm.toUpperCase()}_DIGEST_LENGTH`
}

const NARGO_TEMPLATE = (
  name: string,
  dependencies: {
    name: string
    path: string
  }[],
) => `[package]
name = "${name}"
type = "bin"
authors = ["Theo Madzou", "Michael Elliot"]
compiler_version = ">=1.0.0"

[dependencies]
${dependencies.map(({ name, path }) => `${name} = { path = "${path}" }`).join("\n")}
`

const STATIC_CIRCUITS = [
  { name: "compare_age", path: "./src/noir/bin/compare/age/standard" },
  { name: "compare_age_evm", path: "./src/noir/bin/compare/age/evm" },
  { name: "compare_expiry", path: "./src/noir/bin/compare/expiry/standard" },
  { name: "compare_expiry_evm", path: "./src/noir/bin/compare/expiry/evm" },
  { name: "compare_birthdate", path: "./src/noir/bin/compare/birthdate/standard" },
  { name: "compare_birthdate_evm", path: "./src/noir/bin/compare/birthdate/evm" },
  { name: "disclose_bytes", path: "./src/noir/bin/disclose/bytes/standard" },
  { name: "disclose_bytes_evm", path: "./src/noir/bin/disclose/bytes/evm" },
  { name: "bind", path: "./src/noir/bin/bind/standard" },
  { name: "bind_evm", path: "./src/noir/bin/bind/evm" },
  {
    name: "exclusion_check_issuing_country",
    path: "./src/noir/bin/exclusion-check/issuing-country/standard",
  },
  {
    name: "exclusion_check_issuing_country_evm",
    path: "./src/noir/bin/exclusion-check/issuing-country/evm",
  },
  {
    name: "inclusion_check_issuing_country",
    path: "./src/noir/bin/inclusion-check/issuing-country/standard",
  },
  {
    name: "inclusion_check_issuing_country_evm",
    path: "./src/noir/bin/inclusion-check/issuing-country/evm",
  },
  {
    name: "exclusion_check_nationality",
    path: "./src/noir/bin/exclusion-check/nationality/standard",
  },
  {
    name: "exclusion_check_nationality_evm",
    path: "./src/noir/bin/exclusion-check/nationality/evm",
  },
  {
    name: "inclusion_check_nationality",
    path: "./src/noir/bin/inclusion-check/nationality/standard",
  },
  {
    name: "inclusion_check_nationality_evm",
    path: "./src/noir/bin/inclusion-check/nationality/evm",
  },
  {
    name: "exclusion_check_sanctions",
    path: "./src/noir/bin/exclusion-check/sanctions/standard",
  },
  {
    name: "exclusion_check_sanctions_evm",
    path: "./src/noir/bin/exclusion-check/sanctions/evm",
  },
  {
    name: "facematch_ios",
    path: "./src/noir/bin/facematch/ios/standard",
  },
  {
    name: "facematch_ios_evm",
    path: "./src/noir/bin/facematch/ios/evm",
  },
  {
    name: "attested_id_ios",
    path: "./src/noir/bin/attested_id/ios/standard",
  },
  {
    name: "attested_id_ios_evm",
    path: "./src/noir/bin/attested_id/ios/evm",
  },
  {
    name: "address_attested_ios",
    path: "./src/noir/bin/address/attested/ios/standard",
  },
  {
    name: "address_attested_ios_evm",
    path: "./src/noir/bin/address/attested/ios/evm",
  },
  {
    name: "aadhaar_id",
    path: "./src/noir/bin/aadhaar/standard",
  },
  {
    name: "address_aadhaar",
    path: "./src/noir/bin/address/aadhaar/standard",
  },
  {
    name: "address_aadhaar_evm",
    path: "./src/noir/bin/address/aadhaar/evm",
  },
  {
    name: "oprf_auth",
    path: "./src/noir/bin/oprf-auth",
  },
]

const LIB_CIRCUITS = [
  "src/noir/lib/bind",
  "src/noir/lib/commitment/common",
  "src/noir/lib/commitment/csc-to-dsc",
  "src/noir/lib/commitment/dsc-to-id",
  "src/noir/lib/commitment/integrity-to-disclosure",
  "src/noir/lib/commitment/attested-to-disclosure",
  "src/noir/lib/commitment/scoped-nullifier",
  "src/noir/lib/compare/age",
  "src/noir/lib/compare/date",
  "src/noir/lib/data-check/expiry",
  "src/noir/lib/data-check/integrity",
  "src/noir/lib/data-check/tbs-pubkey",
  "src/noir/lib/disclose",
  "src/noir/lib/exclusion-check/country",
  "src/noir/lib/inclusion-check/country",
  "src/noir/lib/sig-check/common",
  "src/noir/lib/sig-check/ecdsa",
  "src/noir/lib/sig-check/rsa",
  "src/noir/lib/utils",
  "src/noir/lib/exclusion-check/sanctions",
  "src/noir/lib/facematch",
  "src/noir/lib/aadhaar",
  "src/noir/lib/proof-of-address",
]

const WORKSPACE_NARGO_TEMPLATE = (dependencies: string[]) => `[workspace]
members = [${STATIC_CIRCUITS.map(
  ({ path }) => `
    "${path.replace("./", "")}"`,
).join(",")},${dependencies
  .map(
    (path) => `
    "${path.replace("./", "")}"`,
  )
  .join(",")},

    "${LIB_CIRCUITS.join('",\n    "')}"
]
`

const DSC_ECDSA_TEMPLATE = (
  curve_family: string,
  curve_name: string,
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_dsc;
use sig_check_common::${hash_algorithm}_and_check_data_to_sign;
use sig_check_ecdsa::verify_${curve_family}_${curve_name};
use utils::{split_array, types::Alpha3CountryCode};

${unconstrained ? "unconstrained " : ""}fn main(
    certificate_registry_root: pub Field,
    schema_version: u16,
    timestamp: u32,
    certificate_tree_index: Field,
    certificate_tree_hash_path: [Field; ${CERTIFICATE_MERKLE_TREE_HEIGHT}],
    certificate_tags: [Field; 3],
    salt: Field,
    country: Alpha3CountryCode,
    csc_pubkey_x: [u8; ${Math.ceil(bit_size / 8)}],
    csc_pubkey_y: [u8; ${Math.ceil(bit_size / 8)}],
    csc_expiry: u32,
    csc_fingerprint: Field,
    revocation_tree_root: Field,
    masterlist_tree_root: Field,
    dsc_signature: [u8; ${Math.ceil(bit_size / 8) * 2}],
    tbs_certificate: [u8; ${tbs_max_len}],
) -> pub Field {
    // Get the length of tbs_certificate by parsing the ASN.1
    // Safety: This is safe because the length must be correct for the hash and signature to be valid
    let tbs_certificate_len =
        unsafe { utils::unsafe_get_asn1_element_length(tbs_certificate) };
    let (r, s) = split_array(dsc_signature);
    let msg_hash = ${hash_algorithm}_and_check_data_to_sign(tbs_certificate, tbs_certificate_len);
    assert(verify_${curve_family}_${curve_name}(csc_pubkey_x, csc_pubkey_y, r, s, msg_hash), "ECDSA signature verification failed");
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
        csc_pubkey_x.concat(csc_pubkey_y),
        csc_expiry,
        csc_fingerprint,
        revocation_tree_root,
        masterlist_tree_root,
    );
    comm_out
}
`

const DSC_RSA_TEMPLATE = (
  rsa_type: "pss" | "pkcs",
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_dsc;
use sig_check_rsa::verify_signature;
use utils::types::Alpha3CountryCode;

${unconstrained ? "unconstrained " : ""}fn main(
    certificate_registry_root: pub Field,
    schema_version: u16,
    timestamp: u32,
    certificate_tree_index: Field,
    certificate_tree_hash_path: [Field; ${CERTIFICATE_MERKLE_TREE_HEIGHT}],
    certificate_tags: [Field; 3],
    salt: Field,
    country: Alpha3CountryCode,
    csc_expiry: u32,
    csc_fingerprint: Field,
    revocation_tree_root: Field,
    masterlist_tree_root: Field,
    tbs_certificate: [u8; ${tbs_max_len}],
    csc_pubkey: [u8; ${Math.ceil(bit_size / 8)}],
    csc_pubkey_redc_param: [u8; ${Math.ceil(bit_size / 8) + 1}],
    dsc_signature: [u8; ${Math.ceil(bit_size / 8)}],
    exponent: u32,
    ${rsa_type === "pss" ? "pss_salt_len: u32," : ""}
) -> pub Field {
    // Get the length of tbs_certificate by parsing the ASN.1
    // Safety: This is safe because the length must be correct for the hash and signature to be valid
    let tbs_certificate_len =
        unsafe { utils::unsafe_get_asn1_element_length(tbs_certificate) };
    assert(verify_signature::<${Math.ceil(bit_size / 8)}, ${
      rsa_type === "pss" ? 1 : 0
    }, ${tbs_max_len}, ${getHashAlgorithmByteSize(hash_algorithm)}>(
        csc_pubkey,
        dsc_signature,
        csc_pubkey_redc_param,
        exponent,
        tbs_certificate,
        tbs_certificate_len,
        ${rsa_type === "pss" ? `pss_salt_len` : "0"},
    ), "RSA signature verification failed");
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
        masterlist_tree_root,
    );
    comm_out
}
`

const ID_DATA_ECDSA_TEMPLATE = (
  curve_family: string,
  curve_name: string,
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_id;
use data_check_tbs_pubkey::verify_ecdsa_pubkey_in_tbs;
use sig_check_common::${hash_algorithm}_and_check_data_to_sign;
use sig_check_ecdsa::verify_${curve_family}_${curve_name};
use utils::{split_array, types::{DG1Data, EContentData, SignedAttrsData}};

${unconstrained ? "unconstrained " : ""}fn main(
    comm_in: pub Field,
    salt_in: Field,
    salt_out: Field,
    dg1: DG1Data,
    dsc_pubkey_x: [u8; ${Math.ceil(bit_size / 8)}],
    dsc_pubkey_y: [u8; ${Math.ceil(bit_size / 8)}],
    sod_signature: [u8; ${Math.ceil(bit_size / 8) * 2}],
    tbs_certificate: [u8; ${tbs_max_len}],
    signed_attributes: SignedAttrsData,
    e_content: EContentData,
) -> pub Field {
    // Get the length of signed_attributes by parsing the ASN.1
    // Safety: This is safe because the length must be correct for the hash and signature to be valid
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    let (r, s) = split_array(sod_signature);
    let msg_hash = ${hash_algorithm}_and_check_data_to_sign(signed_attributes, signed_attributes_size);
    verify_ecdsa_pubkey_in_tbs(
        dsc_pubkey_x,
        dsc_pubkey_y,
        tbs_certificate,
    );
    assert(verify_${curve_family}_${curve_name}(dsc_pubkey_x, dsc_pubkey_y, r, s, msg_hash), "ECDSA signature verification failed");
    let comm_out = commit_to_id(
        comm_in,
        salt_in,
        salt_out,
        dg1,
        tbs_certificate,
        sod_signature,
        signed_attributes,
        signed_attributes_size as Field,
        e_content,
    );
    comm_out
}
`

const ID_DATA_RSA_TEMPLATE = (
  rsa_type: "pss" | "pkcs",
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_id;
use data_check_tbs_pubkey::verify_rsa_pubkey_in_tbs;
use sig_check_rsa::verify_signature;
use utils::types::{DG1Data, EContentData, SignedAttrsData};

${unconstrained ? "unconstrained " : ""}fn main(
    comm_in: pub Field,
    salt_in: Field,
    salt_out: Field,
    dg1: DG1Data,
    dsc_pubkey: [u8; ${Math.ceil(bit_size / 8)}],
    dsc_pubkey_redc_param: [u8; ${Math.ceil(bit_size / 8) + 1}],
    sod_signature: [u8; ${Math.ceil(bit_size / 8)}],
    tbs_certificate: [u8; ${tbs_max_len}],
    signed_attributes: SignedAttrsData,
    exponent: u32,
    e_content: EContentData,
    ${rsa_type === "pss" ? "pss_salt_len: u32," : ""}
) -> pub Field {
    verify_rsa_pubkey_in_tbs(dsc_pubkey, exponent, tbs_certificate);
    // Get the length of signed_attributes by parsing the ASN.1
    // Safety: This is safe because the length must be correct for the hash and signature to be valid
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    assert(verify_signature::<${Math.ceil(bit_size / 8)}, ${
      rsa_type === "pss" ? 1 : 0
    }, ${SIGNED_ATTRIBUTES_SIZE}, ${getHashAlgorithmByteSize(hash_algorithm)}>(
        dsc_pubkey,
        sod_signature,
        dsc_pubkey_redc_param,
        exponent,
        signed_attributes,
        signed_attributes_size,
        ${rsa_type === "pss" ? `pss_salt_len` : "0"},
    ), "RSA signature verification failed");
    let comm_out = commit_to_id(
        comm_in,
        salt_in,
        salt_out,
        dg1,
        tbs_certificate,
        sod_signature,
        signed_attributes,
        signed_attributes_size as Field,
        e_content,
    );
    comm_out
}
`

const ADDRESS_CHIP_TEMPLATE = (
  dg_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  signature_size: number,
  evm: boolean = false,
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
// The address a passport or ID card chip signs in DG11, read from the chip that also proves
// identity: DG11's hash is among the hashes eContent signs, and eContent is the one the private
// nullifier commits to

use commitment::nullify;
use common::calculate_private_nullifier;
use data_check_expiry::check_expiry_from_date;
use proof_of_address::{
    ADDRESS_METHOD_CHIP, AddressCore, check_canonical_address,
    chip::{check_dg11_in_e_content_${dg_hash_algorithm}, DG11_MAX_LEN, dg11_address},
    ${evm ? "calculate_param_commitment_sha2" : "calculate_param_commitment"}, committed_inputs, HOLDER_LINK_SAME_DOCUMENT,
};
use utils::types::{DG1Data, EContentData, MRZExpiryDate, SaltedValue};

${unconstrained ? "unconstrained " : ""}fn main(
    comm_in: pub Field,
    current_date: pub u64,
    salted_private_nullifier: SaltedValue<Field>,
    salted_expiry_date: SaltedValue<MRZExpiryDate>,
    salted_dg1: SaltedValue<DG1Data>,
    salted_dg2_hash: SaltedValue<Field>,
    salted_dg2_hash_type: SaltedValue<u32>,
    e_content: EContentData,
    sod_signature: [u8; ${signature_size}],
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    // @committed
    disclose: bool,
    service_scope: pub Field,
    service_subscope: pub Field,
) -> pub (Field, Field, Field, Field) {
    check_expiry_from_date(salted_expiry_date.value, current_date);

    // The private nullifier the integrity check committed is computed over DG1, eContent and the
    // SOD's signature, so recomputing it authenticates eContent
    assert(
        calculate_private_nullifier(salted_dg1.value, e_content, sod_signature)
            == salted_private_nullifier.value,
        "eContent is not the one the ID was checked with",
    );

    // Safety: the length only bounds the search for DG11's hash, and the bytes past it must be zero
    let e_content_size = unsafe { utils::unsafe_get_asn1_element_length(e_content) };
    check_dg11_in_e_content_${dg_hash_algorithm}(dg11, dg11_len, e_content, e_content_size);

    let (address, address_len) = dg11_address(dg11, dg11_len);
    check_canonical_address(address, address_len);

    // The address proof carries no nullifier, as another proof in the bundle does: the private
    // nullifier is handed on as its salted hash only
    let hidden_private_nullifier = SaltedValue::from_hash(salted_private_nullifier.get_hash());
    let zero_oprf_proof = commitment::OPRFProof {
        pk: commitment::BabyJubJubPoint { x: 0, y: 0 },
        dlog_e: 0,
        dlog_s: 0,
        response_blinded: commitment::BabyJubJubPoint { x: 0, y: 0 },
        response: commitment::BabyJubJubPoint { x: 0, y: 0 },
        beta: 0,
    };
    let (nullifier, nullifier_type, oprf_pk_hash) = nullify(
        comm_in,
        salted_dg1,
        salted_expiry_date,
        salted_dg2_hash,
        salted_dg2_hash_type,
        hidden_private_nullifier,
        service_scope,
        service_subscope,
        0,
        zero_oprf_proof,
    );

    // The chain from the certificate registry to eContent is proven by the ID's other proofs, so
    // an address from the chip has no anchors of its own
    let core = AddressCore {
        verification_method: ADDRESS_METHOD_CHIP,
        holder_link: HOLDER_LINK_SAME_DOCUMENT,
        anchors: [0; 129],
    };
    let param_commitment = ${evm ? "calculate_param_commitment_sha2" : "calculate_param_commitment"}(
        committed_inputs(core, disclose, address, [0; 21]),
    );

    (param_commitment, nullifier_type, nullifier, oprf_pk_hash)
}
`

const DATA_INTEGRITY_CHECK_TEMPLATE = (
  signed_attributes_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  dg_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
use commitment::commit_to_disclosure;
use utils::constants::VERIFICATION_METHOD_ICAO_CHIP;
use data_check_integrity::{check_dg1_${dg_hash_algorithm}, check_signed_attributes_${signed_attributes_hash_algorithm}, get_dg2_hash_from_econtent};
use utils::{types::{DG1Data, EContentData, SignedAttrsData, SaltedValue}, constants::{${getHashAlgorithmIdentifier(
  dg_hash_algorithm,
)}, ${getHashAlgorithmDigestLength(dg_hash_algorithm)}}};

${unconstrained ? "unconstrained " : ""}fn main(
    comm_in: pub Field,
    salt_in: Field,
    salted_dg1: SaltedValue<DG1Data>,
    expiry_date_salt: Field,
    dg2_hash_salt: Field,
    signed_attributes: SignedAttrsData,
    e_content: EContentData,
    salted_private_nullifier: SaltedValue<Field>,
) -> pub (Field, Field) {
    // Get the length of e_content by parsing the ASN.1
    // Safety: This is safe because the length must be correct for econtent to hash to
    // the expected digest in signed attributes as checked below in check_signed_attributes_${dg_hash_algorithm}
    let e_content_size =
        unsafe { utils::unsafe_get_asn1_element_length(e_content) };
    // Check the integrity of the data
    check_dg1_${dg_hash_algorithm}(salted_dg1.value, e_content, e_content_size);
    // Get the length of signed_attributes by parsing the ASN.1
    // Safety: This is safe because the length was checked in the ID data circuit and the whole signed attributes
    // was committed over in that same circuit
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    check_signed_attributes_${signed_attributes_hash_algorithm}(
        signed_attributes,
        e_content,
        e_content_size,
    );

    // Get the hash of DG2 from eContent
    let dg2_hash = get_dg2_hash_from_econtent(e_content, e_content_size);

    let comm_out = commit_to_disclosure::<${getHashAlgorithmDigestLength(dg_hash_algorithm)}>(
        comm_in,
        salt_in,
        salted_dg1,
        expiry_date_salt,
        SaltedValue::from_value(dg2_hash_salt, dg2_hash),
        SaltedValue::from_value(dg2_hash_salt, ${getHashAlgorithmIdentifier(dg_hash_algorithm)}),
        signed_attributes,
        signed_attributes_size as Field,
        e_content,
        salted_private_nullifier,
    );
    // The chip's signatures verified the data: every proof built on this one carries the scheme
    (comm_out, VERIFICATION_METHOD_ICAO_CHIP)
}
`

const FACEMATCH_ANDROID_TEMPLATE = (
  root_signature_algorithm: "rsa" | "ecdsa",
  intermediate_signature_algorithms: {
    signature_algorithm: "rsa" | "ecdsa"
    bit_size: number
    hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  }[],
  evm: boolean = false,
  unconstrained: boolean = false,
  attested: boolean = false,
  // An address attestation instead of a face match: the disclosure circuit for an address the
  // device read from a document or the user declared
  address: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
${
  address
    ? `// An address attested on Android through key attestation and Play Integrity: read from a
// document (tier 2) or declared by the user (tier 3), tied to the ID that comm_in commits to

`
    : ""
}${
  attested
    ? `// Attested ID (Android): the base proof of a Tier 2 verification on Android. In place of the
// three chip base proofs, it verifies that a genuine device running the unmodified app attested,
// through Android key attestation, the DG1 it read together with the portrait it matched against
// a live face in strict mode. It outputs the same commitment as the integrity check circuit.
use commitment::{calculate_attested_digest, commit_to_disclosure_attested};`
    : `use commitment::nullify;
use data_check_expiry::check_expiry_from_date;`
}
use data_check_tbs_pubkey::{verify_ecdsa_pubkey_in_tbs, verify_rsa_pubkey_in_tbs};
use facematch::{
    android::{get_app_id_from_credential_tbs, constants::INTEGRITY_TOKEN_MAX_LENGTH, token::{is_integrity_token_fresh, verify_integrity_token, verify_nonce, verify_integrity_token_signature, parse_integrity_token}, get_tbs_serial_number, revocation::{assert_serial_not_revoked, RevocationProof}}, calculate_attestation_registry_leaf,
    get_client_data_hash, prepare_client_data_hash_for_signature, ${address ? "" : "get_facematch_mode_from_client_data, "}get_tbs_hash_sha256,
    get_tbs_hash_sha384, ${attested ? "get_dg2_hash_from_client_data" : address ? "" : "verify_dg2_hash_in_client_data"}
};
use facematch::constants::{
    APP_ID_MAX_LEN, ATTESTATION_KEY_TYPE_GOOGLE, ${address ? "" : "CLIENT_DATA_MAX_LEN,"} CREDENTIAL_TBS_MAX_LEN,${attested ? " FACEMATCH_MODE_STRICT," : ""}
};
${address ? `use proof_of_address::{AddressCore, attested::{ADDRESS_CLIENT_DATA_MAX_LEN, check_address_attestation, is_address_attestation_fresh, PLATFORM_ANDROID}, attested_anchors, ${evm ? "calculate_param_commitment_sha2" : "calculate_param_commitment"}, committed_inputs};` : `use facematch::param_commit::${attested ? (evm ? "calculate_attested_id_param_commitment_sha2" : "calculate_attested_id_param_commitment") : "{calculate_param_commitment, calculate_param_commitment_sha2}"};`}
use sig_check_ecdsa::{verify_nist_p256_blackbox as verify_nist_p256, verify_nist_p384};
use sig_check_rsa::verify_signature;
use utils::{poseidon2_hash_packed, split_array, ${attested ? "constants::{VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID, SHA256_IDENTIFIER}, types::{DG1Data, SaltedValue}" : "types::{DG1Data, SaltedValue, MRZExpiryDate}"}, unsafe_get_asn1_element_length};

${unconstrained ? "unconstrained " : ""}fn main(
    ${
      attested
        ? `// The integrity token's timestamp (seconds), public so the outer proof can check the
    // attestation is recent
    current_date: pub u64,
    salted_dg1: SaltedValue<DG1Data>,
    expiry_date_salt: Field,
    dg2_hash_salt: Field,
    private_nullifier_salt: Field,
    // SHA-256 of the portrait the face was matched against
    portrait_hash: [u8; 32],`
        : `comm_in: pub Field,
    current_date: pub u64,
    salted_private_nullifier: SaltedValue<Field>,
    salted_expiry_date: SaltedValue<MRZExpiryDate>,
    salted_dg1: SaltedValue<DG1Data>,
    salted_dg2_hash: SaltedValue<Field>,
    salted_dg2_hash_type: SaltedValue<u32>,`
    }
    // @committed
    // Hash of root_key (the attestation registry leaf) is commitment to (via parameter commitment) and can be verified outside the circuit
    ${
      root_signature_algorithm === "rsa"
        ? `
    // There are only two possible root keys, one RSA (old) and one ECDSA P384 (new)
    // c.f. https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate
    root_key: [u8; 512],
    root_key_redc_param: [u8; 513],
    `
        : `
    // There are only two possible root keys, one RSA (old) and one ECDSA P384 (new)
    // c.f. https://developer.android.com/privacy-and-security/security-key-attestation#root_certificate
    root_key: [u8; 96],
    `
    }
    // Intermediate certificates from up (root) to bottom (leaf/credential) of the chain
    ${intermediate_signature_algorithms
      .map(
        ({ signature_algorithm, hash_algorithm, bit_size }, index) => `
    intermediate_${index + 1}_key: [u8; ${signature_algorithm === "rsa" ? Math.ceil(bit_size / 8) : Math.ceil(bit_size / 4)}],
    ${
      signature_algorithm === "rsa"
        ? `
    intermediate_${index + 1}_key_redc_param: [u8; ${Math.ceil(bit_size / 8) + 1}],
    `
        : ``
    }
    intermediate_${index + 1}_tbs: [u8; ${signature_algorithm === "rsa" ? 1000 : 700}],
    // ${index === 0 ? "RSA" : intermediate_signature_algorithms[index - 1].signature_algorithm} signature from the ${index === 0 ? "root" : `intermediate certificate #${index}`} over the intermediate certificate #${index + 1} TBS
    intermediate_${index + 1}_sig: [u8; ${index === 0 ? (root_signature_algorithm === "rsa" ? 512 : 96) : intermediate_signature_algorithms[index - 1].signature_algorithm === "rsa" ? Math.ceil(intermediate_signature_algorithms[index - 1].bit_size / 8) : Math.ceil(intermediate_signature_algorithms[index - 1].bit_size / 4)}],
    // Shows the serial number of intermediate certificate #${index + 1} is not in the revocation tree
    intermediate_${index + 1}_revocation_proof: RevocationProof,
    `,
      )
      .join("")}
    // @committed
    // The root of the tree of revoked attestation certificate serial numbers is committed to
    // (via parameter commitment) and can be verified outside the circuit
    revocation_root: Field,
    // This is the leaf certificate derived from the private key in the KeyStore
    // so we have control over the signature algorithm used (i.e P-256 with SHA256)
    // so client_data_sig will always be P-256 with SHA256
    credential_key: [u8; 64],
    credential_tbs: [u8; CREDENTIAL_TBS_MAX_LEN],
    // ${intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].signature_algorithm} signature from the third intermediate certificate over the credential certificate TBS
    credential_sig: [u8; ${intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].signature_algorithm === "rsa" ? Math.ceil(intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].bit_size / 8) : Math.ceil(intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].bit_size / 4)}],
    client_data: [u8; ${address ? "ADDRESS_CLIENT_DATA_MAX_LEN" : "CLIENT_DATA_MAX_LEN"}],
    // P-256 signature from the credential (i.e. leaf) certificate over the client data TBS
    client_data_sig: [u8; 64],
    // @committed
    // environment is committed to (via parameter commitment) and can be verified outside the circuit
    environment: u8, // APP_ATTEST_ENV_DEVELOPMENT (0) or APP_ATTEST_ENV_PRODUCTION (1)
    // @committed
    // Hash of app_id is committed to (via parameter commitment) and can be verified outside the circuit
    app_id: [u8; APP_ID_MAX_LEN],
    ${
      attested
        ? ""
        : address
          ? `// @committed
    // The canonical address: its version byte, then UTF-8 text, zero-padded
    address: [u8; 256],
    address_len: u32,
    // @committed
    // One reading for a self-declared address, all zeros for a document address
    location: [u8; 21],
    // @committed
    disclose: bool,`
          : `// @committed
    // facematch_mode is commitment to (via parameter commitment) and can be verified outside the circuit
    facematch_mode: u8, // FACEMATCH_MODE_REGULAR (1) or FACEMATCH_MODE_STRICT (2)`
    }
    // The bytes of the JSON integrity token from Play Integrity API
    integrity_token: [u8; INTEGRITY_TOKEN_MAX_LENGTH],
    // The signature over the integrity token (ECDSA P-256 with SHA-256)
    integrity_token_signature: [u8; 64],
    // @committed
    // Hash of play_integrity_public_key is committed to (via parameter commitment) and can be verified outside the circuit
    // Play Integrity's public key behind the signature over the integrity token
    play_integrity_public_key: [u8; 64],
    ${
      attested
        ? `) -> pub (Field, Field, Field) {`
        : `nullifier_secret: Field,
    service_scope: pub Field,
    service_subscope: pub Field,
) -> pub (Field, Field, Field, Field) {
    // Check the ID is not expired
    check_expiry_from_date(salted_expiry_date.value, current_date);`
    }

    ${intermediate_signature_algorithms
      .map(({ signature_algorithm, hash_algorithm, bit_size }, index) =>
        signature_algorithm === "ecdsa"
          ? `
    let (intermediate_${index + 1}_key_x, intermediate_${index + 1}_key_y) = split_array(intermediate_${index + 1}_key);
    `
          : ``,
      )
      .join("")}

    let root_key_leaf = calculate_attestation_registry_leaf(ATTESTATION_KEY_TYPE_GOOGLE, root_key);

    // Verify the intermediate certificate was signed by the root key
    // and the intermediate public key is in the intermediate certificate TBS
    ${
      intermediate_signature_algorithms[0].signature_algorithm === "ecdsa"
        ? `
    verify_ecdsa_pubkey_in_tbs(intermediate_1_key_x, intermediate_1_key_y, intermediate_1_tbs);
    `
        : `
    verify_rsa_pubkey_in_tbs(intermediate_1_key, 65537, intermediate_1_tbs);
    `
    }
    let intermediate_1_tbs_len = unsafe { unsafe_get_asn1_element_length(intermediate_1_tbs) };
    ${
      root_signature_algorithm === "rsa"
        ? `
    assert(verify_signature::<_, 0, _, 32>(root_key, intermediate_1_sig, root_key_redc_param, 65537, intermediate_1_tbs, intermediate_1_tbs_len, 0), "Failed to verify intermediate certificate");
    `
        : `
    let (root_key_x, root_key_y) = split_array(root_key);
    let intermediate_1_tbs_hash = get_tbs_hash_sha384(intermediate_1_tbs);
    let (intermediate_1_sig_r, intermediate_1_sig_s) = split_array(intermediate_1_sig);
    assert(verify_nist_p384(root_key_x, root_key_y, intermediate_1_sig_r, intermediate_1_sig_s, intermediate_1_tbs_hash), "Failed to verify intermediate certificate");
    `
    }

    ${intermediate_signature_algorithms
      .map(({ signature_algorithm, hash_algorithm, bit_size }, index) => {
        if (index === 0) {
          return ``
        }
        let result =
          signature_algorithm === "ecdsa"
            ? `
      let (intermediate_${index + 1}_key_x, intermediate_${index + 1}_key_y) = split_array(intermediate_${index + 1}_key);
      verify_ecdsa_pubkey_in_tbs(intermediate_${index + 1}_key_x, intermediate_${index + 1}_key_y, intermediate_${index + 1}_tbs);
      let (intermediate_${index + 1}_sig_r, intermediate_${index + 1}_sig_s) = split_array(intermediate_${index + 1}_sig);
      let intermediate_${index + 1}_tbs_hash = get_tbs_hash_${intermediate_signature_algorithms[index - 1].hash_algorithm}(intermediate_${index + 1}_tbs);
      `
            : `
      verify_rsa_pubkey_in_tbs(intermediate_${index + 1}_key, 65537, intermediate_${index + 1}_tbs);
      let (intermediate_${index + 1}_sig_r, intermediate_${index + 1}_sig_s) = split_array(intermediate_${index + 1}_sig);
      let intermediate_${index + 1}_tbs_hash = get_tbs_hash_${intermediate_signature_algorithms[index - 1].hash_algorithm}(intermediate_${index + 1}_tbs);
      `
        if (intermediate_signature_algorithms[index - 1].signature_algorithm === "ecdsa") {
          result += `
        assert(verify_nist_p${intermediate_signature_algorithms[index - 1].bit_size}(intermediate_${index}_key_x, intermediate_${index}_key_y, intermediate_${index + 1}_sig_r, intermediate_${index + 1}_sig_s, intermediate_${index + 1}_tbs_hash), "Failed to verify intermediate certificate");
        `
        } else {
          result += `
        let intermediate_${index + 1}_tbs_len = unsafe { unsafe_get_asn1_element_length(intermediate_${index + 1}_tbs) };
        assert(verify_signature::<_, 0, _, ${getHashAlgorithmByteSize(intermediate_signature_algorithms[index - 1].hash_algorithm)}>(intermediate_${index}_key, intermediate_${index + 1}_sig, intermediate_${index}_key_redc_param, 65537, intermediate_${index + 1}_tbs, intermediate_${index + 1}_tbs_len, 0), "Failed to verify intermediate certificate");
        `
        }
        return result
      })
      .join("")}

    let (credential_key_x, credential_key_y) = split_array(credential_key);
    verify_ecdsa_pubkey_in_tbs(credential_key_x, credential_key_y, credential_tbs);
    ${
      intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1]
        .signature_algorithm === "ecdsa"
        ? `
    let (credential_sig_r, credential_sig_s) = split_array(credential_sig);
    `
        : ``
    }
    let credential_tbs_hash = get_tbs_hash_${intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].hash_algorithm}(credential_tbs);
    ${
      intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1]
        .signature_algorithm === "ecdsa"
        ? `
    assert(
         verify_nist_p${intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].bit_size}(intermediate_${intermediate_signature_algorithms.length}_key_x, intermediate_${intermediate_signature_algorithms.length}_key_y, credential_sig_r, credential_sig_s, credential_tbs_hash),
        "Failed to verify credential certificate",
    );
    `
        : `
    let credential_tbs_len = unsafe { unsafe_get_asn1_element_length(credential_tbs) };
    assert(verify_signature::<_, 0, _, ${getHashAlgorithmByteSize(intermediate_signature_algorithms[intermediate_signature_algorithms.length - 1].hash_algorithm)}>(intermediate_${intermediate_signature_algorithms.length}_key, credential_sig, intermediate_${intermediate_signature_algorithms.length}_key_redc_param, 65537, credential_tbs, credential_tbs_len, 0), "Failed to verify credential certificate");
    `
    }

    let (client_data_sig_r, client_data_sig_s) = split_array(client_data_sig);
    let client_data_len = unsafe { unsafe_get_asn1_element_length(client_data) };
    let client_data_hash = get_client_data_hash(client_data, client_data_len);
    assert(
        verify_nist_p256(credential_key_x, credential_key_y, client_data_sig_r, client_data_sig_s, prepare_client_data_hash_for_signature(client_data_hash)),
        "Failed to verify client data hash",
    );

    ${intermediate_signature_algorithms
      .map(
        (_, index) => `
    assert_serial_not_revoked(revocation_root, get_tbs_serial_number(intermediate_${index + 1}_tbs), intermediate_${index + 1}_revocation_proof);
    `,
      )
      .join("")}

    // Verify the app ID in the credential certificate TBS matches the expected app ID
    let (tbs_app_id, app_id_length): ([u8; APP_ID_MAX_LEN], u32) =
        get_app_id_from_credential_tbs(credential_tbs);
    assert(tbs_app_id == app_id, "Failed to verify app_id");

    ${
      attested
        ? `// The face match is the only thing binding a camera-read ID to a person, so it must be strict
    let facematch_mode = FACEMATCH_MODE_STRICT;
    assert(
        get_facematch_mode_from_client_data(client_data) == facematch_mode,
        "Tier 2 requires a strict face match",
    );

    // The device attests one digest in the DG2 hash slot: SHA-256 over the DG1 it read and
    // the hash of the portrait it matched. Recomputing it binds both to this proof.
    let (attested_digest, attested_digest_len) = get_dg2_hash_from_client_data(client_data);
    assert(attested_digest_len == 32, "Attested digest must be a SHA-256 digest");
    let expected_digest = calculate_attested_digest(salted_dg1.value, portrait_hash);
    for i in 0..32 {
        assert(attested_digest[i] == expected_digest[i], "Attested digest does not match DG1 and portrait");
    }`
        : address
          ? `let (verification_method, holder_link) = check_address_attestation(
        client_data,
        PLATFORM_ANDROID,
        salted_dg1.value,
        salted_dg2_hash.value,
        address,
        address_len,
        location,
    );`
          : `// Verify the facematch mode in client_data matches the expected facematch mode
    assert(
        get_facematch_mode_from_client_data(client_data) == facematch_mode,
        "Failed to verify facematch_mode in client_data",
    );

    // Verify the normalized dg2_hash in client_data matches the expected normalized dg2_hash
    assert(
        verify_dg2_hash_in_client_data(salted_dg2_hash.value, client_data),
        "Failed to verify dg2_hash in client_data",
    );`
    }

    // Verify the integrity token
    let parsed_integrity_token = parse_integrity_token(integrity_token);
    let integrity_token_response = verify_integrity_token(parsed_integrity_token, app_id, app_id_length);
    assert(
        integrity_token_response.environment == environment,
        "Failed to verify integrity token environment",
    );
    ${
      attested
        ? `// The date is the integrity token's, issued with the attestation, so the outer proof's
    // recency check measures the face match, not when this proof was made
    assert(current_date == integrity_token_response.timestamp, "Date is not the integrity token's");
`
        : `assert(
        is_integrity_token_fresh(integrity_token_response.timestamp, current_date),
        "Integrity token is too old for the current date",
    );
`
    }${
      address
        ? `    // The integrity token is issued with the attestation, so it dates the address attestation
    assert(
        is_address_attestation_fresh(integrity_token_response.timestamp, current_date),
        "The address attestation is too old",
    );
`
        : ""
    }
    // Verify the signature over the integrity token
    let (play_integrity_public_key_x, play_integrity_public_key_y) = split_array(play_integrity_public_key);
    assert(
        verify_integrity_token_signature(integrity_token, play_integrity_public_key_x, play_integrity_public_key_y, integrity_token_signature),
        "Failed to verify integrity token signature",
    );

    // Verify the nonce
    assert(
        verify_nonce(integrity_token_response.nonce, client_data_hash, client_data_sig),
        "Failed to verify nonce from integrity token",
    );

    ${
      attested
        ? `let (comm_out, _private_nullifier) = commit_to_disclosure_attested(
        salted_dg1,
        expiry_date_salt,
        dg2_hash_salt,
        SaltedValue::from_value(dg2_hash_salt, SHA256_IDENTIFIER),
        private_nullifier_salt,
        expected_digest,
    );`
        : `// Facematch circuit does not use OPRF proof. Pass a zero OPRF proof so nullify skips OPRF verification.
    let zero_oprf_proof = commitment::OPRFProof {
        pk: commitment::BabyJubJubPoint { x: 0, y: 0 },
        dlog_e: 0,
        dlog_s: 0,
        response_blinded: commitment::BabyJubJubPoint { x: 0, y: 0 },
        response: commitment::BabyJubJubPoint { x: 0, y: 0 },
        beta: 0,
    };
    let (nullifier, nullifier_type, oprf_pk_hash) = nullify(
        comm_in,
        salted_dg1,
        salted_expiry_date,
        salted_dg2_hash,
        salted_dg2_hash_type,
        salted_private_nullifier,
        service_scope,
        service_subscope,
        nullifier_secret,
        zero_oprf_proof,
    );`
    }

    let app_id_hash = poseidon2_hash_packed(app_id, app_id_length);
    let play_integrity_public_key_hash = poseidon2_hash_packed(play_integrity_public_key, play_integrity_public_key.len());
    ${
      address
        ? `let core = AddressCore {
        verification_method,
        holder_link,
        anchors: attested_anchors(root_key_leaf, environment, app_id_hash, play_integrity_public_key_hash, revocation_root),
    };
    let param_commitment =
        ${evm ? "calculate_param_commitment_sha2" : "calculate_param_commitment"}(committed_inputs(core, disclose, address, location));`
        : `let param_commitment =
        ${attested ? (evm ? "calculate_attested_id_param_commitment_sha2" : "calculate_attested_id_param_commitment") : evm ? "calculate_param_commitment_sha2" : "calculate_param_commitment"}(root_key_leaf, environment, app_id_hash, play_integrity_public_key_hash, facematch_mode, revocation_root);`
    }

    ${attested ? "(comm_out, param_commitment, VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID)" : "(param_commitment, nullifier_type, nullifier, oprf_pk_hash)"}
}
`

const OUTER_CIRCUIT_TEMPLATE = (
  disclosure_proofs_count: number,
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
/*
############################################################
# Outer Circuit
############################################################
# Wraps ${
  disclosure_proofs_count + 3
} subproofs (3 base proofs + ${disclosure_proofs_count} disclosure proofs) into a single proof
# by verifying them recursively
############################################################

# Inputs/Outputs
############################################################
certificate_registry_root -> The published Certificate Registry root (v1: H(packed(schema_version || timestamp), state_root))
circuit_registry_root -> The root of the circuit registry merkle tree
current_date -> The current date as a string, e.g. 20241103 (used by the integrity check subproof)
service_scope -> The service scope
service_subscope -> The service subscope
param_commitments -> The commitments over the parameters of the disclosure circuits
nullifier_type -> The type of the nullifier
scoped_nullifier -> The scoped nullifier
verification_method -> What verified the ID (VERIFICATION_METHOD_* in utils): 1xx when the issuer signed it, 2xx when a device attested a camera read of it
csc_to_dsc_proof -> The proof of the CSC to DSC circuit
dsc_to_id_data_proof -> The proof of the DSC to ID Data circuit
integrity_check_proof -> The proof of the integrity check circuit
disclosure_proofs -> The proofs of the disclosure circuits
*/

use common::compute_merkle_root;
use outer_lib::{
    CSCtoDSCProof, DisclosureProof, DSCtoIDDataProof, IntegrityCheckProof, poseidon2_hash,
    prepare_disclosure_inputs, prepare_integrity_check_inputs,
};
use std::verify_proof_with_type;
use utils::constants::{NON_SALTED_MOCK_NULLIFIER, NONE_NULLIFIER, SALTED_MOCK_NULLIFIER, SALTED_NULLIFIER};
global PROOF_TYPE_HONK_ZK: u32 = 6;

fn verify_subproofs(
    // Root of the Certificate Registry (v1 composed root)
    certificate_registry_root: Field,
    // Root of the circuit registry merkle tree
    circuit_registry_root: Field,
    // Current date and time as a unix timestamp
    current_date: u64,
    // The commitments over the parameters of the disclosure circuits
    param_commitments: [Field; ${disclosure_proofs_count}],
    // The nullifier service scope (a Pederson hash of the domain)
    service_scope: Field,
    // The service sub-scope
    service_subscope: Field,
    // The type of the nullifier
    nullifier_type: Field,
    // The scoped nullifier: H(private_nullifier,service_scope,service_subscope)
    scoped_nullifier: Field,
    // The hash of the OPRF public key used for salted nullifiers (0 if non-salted)
    oprf_pk_hash: Field,
    // What verified the ID, as the base proof output it
    verification_method: Field,
    csc_to_dsc_proof: CSCtoDSCProof,
    dsc_to_id_data_proof: DSCtoIDDataProof,
    integrity_check_proof: IntegrityCheckProof,
    disclosure_proofs: [DisclosureProof; ${disclosure_proofs_count}],
) {
    // Verify that all subproofs vkey hashes exist in the circuit tree
    // This way we know for sure that the proofs were generated with valid circuits
    assert_eq(
        circuit_registry_root,
        compute_merkle_root(
            csc_to_dsc_proof.key_hash,
            csc_to_dsc_proof.tree_index,
            csc_to_dsc_proof.tree_hash_path,
        ),
        "CSC to DSC proof vkey hash not found in circuit tree",
    );
    assert_eq(
        circuit_registry_root,
        compute_merkle_root(
            dsc_to_id_data_proof.key_hash,
            dsc_to_id_data_proof.tree_index,
            dsc_to_id_data_proof.tree_hash_path,
        ),
        "DSC to ID Data proof vkey hash not found in circuit tree",
    );
    assert_eq(
        circuit_registry_root,
        compute_merkle_root(
            integrity_check_proof.key_hash,
            integrity_check_proof.tree_index,
            integrity_check_proof.tree_hash_path,
        ),
        "Integrity check proof vkey hash not found in circuit tree",
    );
    for i in 0..disclosure_proofs.len() {
        assert_eq(
            circuit_registry_root,
            compute_merkle_root(
                disclosure_proofs[i].key_hash,
                disclosure_proofs[i].tree_index,
                disclosure_proofs[i].tree_hash_path,
            ),
            "Disclosure proof vkey hash not found in circuit tree",
        );
    }

    // Verify that the vkey hashes are correct
    assert_eq(poseidon2_hash(csc_to_dsc_proof.vkey), csc_to_dsc_proof.key_hash, "CSC to DSC proof vkey hash mismatch");
    assert_eq(poseidon2_hash(dsc_to_id_data_proof.vkey), dsc_to_id_data_proof.key_hash, "DSC to ID Data proof vkey hash mismatch");
    assert_eq(poseidon2_hash(integrity_check_proof.vkey), integrity_check_proof.key_hash, "Integrity check proof vkey hash mismatch");
    for i in 0..disclosure_proofs.len() {
        assert_eq(poseidon2_hash(disclosure_proofs[i].vkey), disclosure_proofs[i].key_hash, "Disclosure proof vkey hash mismatch");
    }

    // Only NONE proofs (or NON_SALTED_MOCK for ZKR IDs) may have a zero scoped nullifier
    assert(
        (scoped_nullifier != 0)
            | (nullifier_type == NONE_NULLIFIER)
            | (nullifier_type == NON_SALTED_MOCK_NULLIFIER),
        "Scoped nullifier must be non-zero unless the nullifier type is NONE",
    );
    assert(
        (scoped_nullifier == 0) | (nullifier_type != NONE_NULLIFIER),
        "Scoped nullifier must be zero when the nullifier type is NONE",
    );
    // oprf_pk_hash is only meaningful for salted nullifiers
    assert(
        (nullifier_type == SALTED_NULLIFIER)
            | (nullifier_type == SALTED_MOCK_NULLIFIER)
            | (oprf_pk_hash == 0),
        "oprf_pk_hash must be zero unless the nullifier is salted",
    );

    verify_proof_with_type(
        csc_to_dsc_proof.vkey,
        csc_to_dsc_proof.proof,
        [
            certificate_registry_root,
            csc_to_dsc_proof.public_inputs[0], // comm_out
        ],
        csc_to_dsc_proof.key_hash,
        PROOF_TYPE_HONK_ZK,
    );

    // Commitment out from CSC to DSC circuit == commitment in from DSC to ID Data circuit
    assert_eq(csc_to_dsc_proof.public_inputs[0], dsc_to_id_data_proof.public_inputs[0], "Commitment out from CSC to DSC circuit != commitment in from DSC to ID Data circuit");

    verify_proof_with_type(
        dsc_to_id_data_proof.vkey,
        dsc_to_id_data_proof.proof,
        [
            dsc_to_id_data_proof.public_inputs[0], // comm_in
            dsc_to_id_data_proof.public_inputs[1], // comm_out
        ],
        dsc_to_id_data_proof.key_hash,
        PROOF_TYPE_HONK_ZK,
    );

    // Commitment out from DSC to ID Data circuit == commitment in from integrity check circuit
    assert_eq(dsc_to_id_data_proof.public_inputs[1], integrity_check_proof.public_inputs[0], "Commitment out from DSC to ID Data circuit != commitment in from integrity check circuit");

    verify_proof_with_type(
        integrity_check_proof.vkey,
        integrity_check_proof.proof,
        prepare_integrity_check_inputs(
            integrity_check_proof.public_inputs[0], // comm_in
            integrity_check_proof.public_inputs[1], // comm_out
            integrity_check_proof.public_inputs[2], // verification_method
        ),
        integrity_check_proof.key_hash,
        PROOF_TYPE_HONK_ZK,
    );

    assert_eq(integrity_check_proof.public_inputs[2], verification_method, "Verification method from integrity check circuit != expected verification method");

    let mut found_valid_scoped_nullifier = false;

    for i in 0..disclosure_proofs.len() {
        // Commitment out from integrity check circuit == commitment in from disclosure circuit
        assert_eq(integrity_check_proof.public_inputs[1], disclosure_proofs[i].public_inputs[0], "Commitment out from integrity check circuit != commitment in from disclosure circuit");
        // Each disclosure subproof must either non-participate (== 0, or NONE for the nullifier type)
        // OR agree with the top-level value, for scoped_nullifier, nullifier_type, and oprf_pk_hash.
        // This allows circuits like facematch (which always emits 0 and NONE) to coexist with salted-participating circuits.
        assert((disclosure_proofs[i].public_inputs[1] == 0) | (disclosure_proofs[i].public_inputs[1] == scoped_nullifier), "Disclosure proof scoped nullifier must be either 0 or the expected scoped nullifier");
        assert((disclosure_proofs[i].public_inputs[2] == NONE_NULLIFIER) | (disclosure_proofs[i].public_inputs[2] == nullifier_type), "Disclosure proof nullifier type must be either NONE or the expected nullifier type");
        assert((disclosure_proofs[i].public_inputs[3] == 0) | (disclosure_proofs[i].public_inputs[3] == oprf_pk_hash), "Disclosure proof oprf_pk_hash must be either 0 or the expected oprf_pk_hash");
        // But at least one disclosure proof must have the expected scoped nullifier
        if (!found_valid_scoped_nullifier & (disclosure_proofs[i].public_inputs[1] == scoped_nullifier)) {
            found_valid_scoped_nullifier = true;
        }

        verify_proof_with_type(
            disclosure_proofs[i].vkey,
            disclosure_proofs[i].proof,
            prepare_disclosure_inputs(
                disclosure_proofs[i].public_inputs[0], // comm_in
                current_date,
                param_commitments[i],
                service_scope,
                service_subscope,
                disclosure_proofs[i].public_inputs[2], // nullifier_type (per-subproof: NONE or matches top-level)
                disclosure_proofs[i].public_inputs[1], // scoped nullifier (per-subproof: 0 or matches top-level)
                disclosure_proofs[i].public_inputs[3], // oprf_pk_hash (per-subproof: 0 or matches top-level)
            ),
            disclosure_proofs[i].key_hash,
            PROOF_TYPE_HONK_ZK,
        );
    }

    assert(found_valid_scoped_nullifier, "Incorrect scoped nullifier provided");
}

${unconstrained ? "unconstrained " : ""}fn main(
    // Root of the Certificate Registry (v1 composed root)
    certificate_registry_root: pub Field,
    // Root of the circuit registry merkle tree
    circuit_registry_root: pub Field,
    current_date: pub u64,
    service_scope: pub Field,
    service_subscope: pub Field,
    param_commitments: pub [Field; ${disclosure_proofs_count}],
    nullifier_type: pub Field,
    scoped_nullifier: pub Field,
    oprf_pk_hash: pub Field,
    verification_method: pub Field,
    csc_to_dsc_proof: CSCtoDSCProof,
    dsc_to_id_data_proof: DSCtoIDDataProof,
    integrity_check_proof: IntegrityCheckProof,
    disclosure_proofs: [DisclosureProof; ${disclosure_proofs_count}],
) {
    verify_subproofs(
        certificate_registry_root,
        circuit_registry_root,
        current_date,
        param_commitments,
        service_scope,
        service_subscope,
        nullifier_type,
        scoped_nullifier,
        oprf_pk_hash,
        verification_method,
        csc_to_dsc_proof,
        dsc_to_id_data_proof,
        integrity_check_proof,
        disclosure_proofs,
    );
}
`

const OUTER_ATTESTED_CIRCUIT_TEMPLATE = (
  disclosure_proofs_count: number,
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
/*
############################################################
# Outer Circuit, Tier 2 (attested ID, iOS or Android)
############################################################
# Wraps ${disclosure_proofs_count + 1} subproofs (the attested ID base proof + ${disclosure_proofs_count} disclosure proofs)
# into a single proof by verifying them recursively. The attested ID proof stands in for the three
# chip base proofs; its device attestation parameters are the first parameter commitment, which
# the verifier must check (the circuit cannot know which attestation root keys are genuine).
# Both platforms' attested ID proofs have the same public inputs (the attestation's date,
# comm_out, the parameter commitment and the verification method), so one circuit wraps either.
############################################################

# Inputs/Outputs
############################################################
certificate_registry_root -> Unused by a camera-read ID; kept so the public inputs keep the chip outer's layout
circuit_registry_root -> The root of the circuit registry merkle tree
current_date -> The current date as a unix timestamp
service_scope -> The service scope
service_subscope -> The service subscope
param_commitments -> The attested ID proof's parameter commitment, then those of the disclosure circuits
nullifier_type -> The type of the nullifier
scoped_nullifier -> The scoped nullifier
oprf_pk_hash -> The hash of the OPRF public key used for salted nullifiers (0 if non-salted)
verification_method -> VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS or _ANDROID, as the attested ID proof outputs
attested_id_proof -> The proof of the attested ID circuit
disclosure_proofs -> The proofs of the disclosure circuits
*/

use common::compute_merkle_root;
use outer_lib::{AttestedIdProof, DisclosureProof, poseidon2_hash, prepare_disclosure_inputs};
use std::verify_proof_with_type;
use utils::constants::{
    VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID, VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS, NON_SALTED_MOCK_NULLIFIER, NONE_NULLIFIER,
    SALTED_MOCK_NULLIFIER, SALTED_NULLIFIER,
};
global PROOF_TYPE_HONK_ZK: u32 = 6;
// How old the attestation may be, and how far ahead of the outer proof's date for clock skew
global ATTESTED_ID_PROOF_MAX_AGE_SECONDS: u64 = 30 * 24 * 60 * 60;
global ATTESTED_ID_PROOF_MAX_SKEW_SECONDS: u64 = 24 * 60 * 60;

${unconstrained ? "unconstrained " : ""}fn main(
    certificate_registry_root: pub Field,
    circuit_registry_root: pub Field,
    current_date: pub u64,
    service_scope: pub Field,
    service_subscope: pub Field,
    param_commitments: pub [Field; ${disclosure_proofs_count + 1}],
    nullifier_type: pub Field,
    scoped_nullifier: pub Field,
    oprf_pk_hash: pub Field,
    verification_method: pub Field,
    attested_id_proof: AttestedIdProof<4>,
    disclosure_proofs: [DisclosureProof; ${disclosure_proofs_count}],
) {
    let _ = certificate_registry_root;

    assert_eq(
        circuit_registry_root,
        compute_merkle_root(
            attested_id_proof.key_hash,
            attested_id_proof.tree_index,
            attested_id_proof.tree_hash_path,
        ),
        "Attested ID proof vkey hash not found in circuit tree",
    );
    for i in 0..disclosure_proofs.len() {
        assert_eq(
            circuit_registry_root,
            compute_merkle_root(
                disclosure_proofs[i].key_hash,
                disclosure_proofs[i].tree_index,
                disclosure_proofs[i].tree_hash_path,
            ),
            "Disclosure proof vkey hash not found in circuit tree",
        );
    }
    assert_eq(poseidon2_hash(attested_id_proof.vkey), attested_id_proof.key_hash, "Attested ID proof vkey hash mismatch");
    for i in 0..disclosure_proofs.len() {
        assert_eq(poseidon2_hash(disclosure_proofs[i].vkey), disclosure_proofs[i].key_hash, "Disclosure proof vkey hash mismatch");
    }

    assert(
        (scoped_nullifier != 0)
            | (nullifier_type == NONE_NULLIFIER)
            | (nullifier_type == NON_SALTED_MOCK_NULLIFIER),
        "Scoped nullifier must be non-zero unless the nullifier type is NONE",
    );
    assert(
        (scoped_nullifier == 0) | (nullifier_type != NONE_NULLIFIER),
        "Scoped nullifier must be zero when the nullifier type is NONE",
    );
    assert(
        (nullifier_type == SALTED_NULLIFIER)
            | (nullifier_type == SALTED_MOCK_NULLIFIER)
            | (oprf_pk_hash == 0),
        "oprf_pk_hash must be zero unless the nullifier is salted",
    );

    // A scheme only the attested ID circuits output, which also keeps any other circuit with as
    // many public inputs out of the base proof's place; it must equal the base proof's, below
    assert(
        (verification_method == VERIFICATION_METHOD_ATTESTED_CAPTURE_IOS)
            | (verification_method == VERIFICATION_METHOD_ATTESTED_CAPTURE_ANDROID),
        "Not a Tier 2 verification method",
    );
    // The attestation's date: the integrity token's on Android, the App Attest credential
    // certificate's notBefore on iOS (a fresh key is attested for every face match)
    let attested_date = attested_id_proof.public_inputs[0] as u64;
    let comm_out = attested_id_proof.public_inputs[1];
    let attested_param_commitment = attested_id_proof.public_inputs[2];
    let attested_scheme = attested_id_proof.public_inputs[3];
    assert(
        (attested_date <= current_date + ATTESTED_ID_PROOF_MAX_SKEW_SECONDS)
            & (current_date <= attested_date + ATTESTED_ID_PROOF_MAX_AGE_SECONDS),
        "Attested ID proof is not recent",
    );
    assert_eq(attested_scheme, verification_method, "Verification method from attested ID circuit != expected verification method");
    assert_eq(attested_param_commitment, param_commitments[0], "Attested ID parameter commitment != first parameter commitment");

    verify_proof_with_type(
        attested_id_proof.vkey,
        attested_id_proof.proof,
        attested_id_proof.public_inputs,
        attested_id_proof.key_hash,
        PROOF_TYPE_HONK_ZK,
    );

    let mut found_valid_scoped_nullifier = false;
    for i in 0..disclosure_proofs.len() {
        assert_eq(comm_out, disclosure_proofs[i].public_inputs[0], "Commitment out from attested ID circuit != commitment in from disclosure circuit");
        assert((disclosure_proofs[i].public_inputs[1] == 0) | (disclosure_proofs[i].public_inputs[1] == scoped_nullifier), "Disclosure proof scoped nullifier must be either 0 or the expected scoped nullifier");
        assert((disclosure_proofs[i].public_inputs[2] == NONE_NULLIFIER) | (disclosure_proofs[i].public_inputs[2] == nullifier_type), "Disclosure proof nullifier type must be either NONE or the expected nullifier type");
        assert((disclosure_proofs[i].public_inputs[3] == 0) | (disclosure_proofs[i].public_inputs[3] == oprf_pk_hash), "Disclosure proof oprf_pk_hash must be either 0 or the expected oprf_pk_hash");
        if (!found_valid_scoped_nullifier & (disclosure_proofs[i].public_inputs[1] == scoped_nullifier)) {
            found_valid_scoped_nullifier = true;
        }

        verify_proof_with_type(
            disclosure_proofs[i].vkey,
            disclosure_proofs[i].proof,
            prepare_disclosure_inputs(
                disclosure_proofs[i].public_inputs[0],
                current_date,
                param_commitments[i + 1],
                service_scope,
                service_subscope,
                disclosure_proofs[i].public_inputs[2],
                disclosure_proofs[i].public_inputs[1],
                disclosure_proofs[i].public_inputs[3],
            ),
            disclosure_proofs[i].key_hash,
            PROOF_TYPE_HONK_ZK,
        );
    }

    assert(found_valid_scoped_nullifier, "Incorrect scoped nullifier provided");
}
`

const OUTER_AADHAAR_CIRCUIT_TEMPLATE = (
  disclosure_proofs_count: number,
  unconstrained: boolean = false,
) => `// This is an auto-generated file, to change the code please edit: src/ts/scripts/circuit-builder.ts
// Outer circuit for an aadhaar_id proof and ${disclosure_proofs_count} disclosure proofs. The verifier must require a face
// match among them, as anyone with a copy of the QR code could otherwise prove with it.

use common::compute_merkle_root;
use outer_lib::{AadhaarIdProof, DisclosureProof, poseidon2_hash, prepare_disclosure_inputs};
use std::verify_proof_with_type;
use utils::constants::{
    VERIFICATION_METHOD_UIDAI_AADHAAR, NON_SALTED_MOCK_NULLIFIER, NONE_NULLIFIER, SALTED_MOCK_NULLIFIER,
    SALTED_NULLIFIER,
};
global PROOF_TYPE_HONK_ZK: u32 = 6;

${unconstrained ? "unconstrained " : ""}fn main(
    certificate_registry_root: pub Field,
    circuit_registry_root: pub Field,
    current_date: pub u64,
    service_scope: pub Field,
    service_subscope: pub Field,
    param_commitments: pub [Field; ${disclosure_proofs_count}],
    nullifier_type: pub Field,
    scoped_nullifier: pub Field,
    oprf_pk_hash: pub Field,
    verification_method: pub Field,
    aadhaar_id_proof: AadhaarIdProof,
    disclosure_proofs: [DisclosureProof; ${disclosure_proofs_count}],
) {
    assert_eq(
        circuit_registry_root,
        compute_merkle_root(
            aadhaar_id_proof.key_hash,
            aadhaar_id_proof.tree_index,
            aadhaar_id_proof.tree_hash_path,
        ),
        "Aadhaar ID proof vkey hash not found in circuit tree",
    );
    for i in 0..disclosure_proofs.len() {
        assert_eq(
            circuit_registry_root,
            compute_merkle_root(
                disclosure_proofs[i].key_hash,
                disclosure_proofs[i].tree_index,
                disclosure_proofs[i].tree_hash_path,
            ),
            "Disclosure proof vkey hash not found in circuit tree",
        );
    }
    assert_eq(poseidon2_hash(aadhaar_id_proof.vkey), aadhaar_id_proof.key_hash, "Aadhaar ID proof vkey hash mismatch");
    for i in 0..disclosure_proofs.len() {
        assert_eq(poseidon2_hash(disclosure_proofs[i].vkey), disclosure_proofs[i].key_hash, "Disclosure proof vkey hash mismatch");
    }

    assert(
        (scoped_nullifier != 0)
            | (nullifier_type == NONE_NULLIFIER)
            | (nullifier_type == NON_SALTED_MOCK_NULLIFIER),
        "Scoped nullifier must be non-zero unless the nullifier type is NONE",
    );
    assert(
        (scoped_nullifier == 0) | (nullifier_type != NONE_NULLIFIER),
        "Scoped nullifier must be zero when the nullifier type is NONE",
    );
    assert(
        (nullifier_type == SALTED_NULLIFIER)
            | (nullifier_type == SALTED_MOCK_NULLIFIER)
            | (oprf_pk_hash == 0),
        "oprf_pk_hash must be zero unless the nullifier is salted",
    );

    assert_eq(verification_method, VERIFICATION_METHOD_UIDAI_AADHAAR, "Not the Aadhaar verification method");
    assert_eq(
        aadhaar_id_proof.public_inputs[0],
        certificate_registry_root,
        "Certificate registry root from Aadhaar ID circuit != expected certificate registry root",
    );
    let comm_out = aadhaar_id_proof.public_inputs[1];
    assert_eq(aadhaar_id_proof.public_inputs[2], verification_method, "Verification method from Aadhaar ID circuit != expected verification method");

    verify_proof_with_type(
        aadhaar_id_proof.vkey,
        aadhaar_id_proof.proof,
        aadhaar_id_proof.public_inputs,
        aadhaar_id_proof.key_hash,
        PROOF_TYPE_HONK_ZK,
    );

    let mut found_valid_scoped_nullifier = false;
    for i in 0..disclosure_proofs.len() {
        assert_eq(comm_out, disclosure_proofs[i].public_inputs[0], "Commitment out from Aadhaar ID circuit != commitment in from disclosure circuit");
        assert((disclosure_proofs[i].public_inputs[1] == 0) | (disclosure_proofs[i].public_inputs[1] == scoped_nullifier), "Disclosure proof scoped nullifier must be either 0 or the expected scoped nullifier");
        assert((disclosure_proofs[i].public_inputs[2] == NONE_NULLIFIER) | (disclosure_proofs[i].public_inputs[2] == nullifier_type), "Disclosure proof nullifier type must be either NONE or the expected nullifier type");
        assert((disclosure_proofs[i].public_inputs[3] == 0) | (disclosure_proofs[i].public_inputs[3] == oprf_pk_hash), "Disclosure proof oprf_pk_hash must be either 0 or the expected oprf_pk_hash");
        if (!found_valid_scoped_nullifier & (disclosure_proofs[i].public_inputs[1] == scoped_nullifier)) {
            found_valid_scoped_nullifier = true;
        }

        verify_proof_with_type(
            disclosure_proofs[i].vkey,
            disclosure_proofs[i].proof,
            prepare_disclosure_inputs(
                disclosure_proofs[i].public_inputs[0],
                current_date,
                param_commitments[i],
                service_scope,
                service_subscope,
                disclosure_proofs[i].public_inputs[2],
                disclosure_proofs[i].public_inputs[1],
                disclosure_proofs[i].public_inputs[3],
            ),
            disclosure_proofs[i].key_hash,
            PROOF_TYPE_HONK_ZK,
        );
    }

    assert(found_valid_scoped_nullifier, "Incorrect scoped nullifier provided");
}
`

function generateDscEcdsaCircuit(
  curve_family: string,
  curve_name: string,
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) {
  const noirFile = DSC_ECDSA_TEMPLATE(
    curve_family,
    curve_name,
    bit_size,
    tbs_max_len,
    hash_algorithm,
    unconstrained,
  )
  const name = `sig_check_dsc_tbs_${tbs_max_len}_ecdsa_${curve_family}_${curve_name}_${hash_algorithm}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "sig_check_ecdsa", path: "../../../../../../../../lib/sig-check/ecdsa" },
    { name: "utils", path: "../../../../../../../../lib/utils" },
    { name: "commitment", path: "../../../../../../../../lib/commitment/csc-to-dsc" },
    { name: "sig_check_common", path: "../../../../../../../../lib/sig-check/common" },
  ])
  const folderPath = `./src/noir/bin/sig-check/dsc/tbs_${tbs_max_len}/ecdsa/${curve_family}/${curve_name}/${hash_algorithm}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateDscRsaCircuit(
  rsa_type: "pss" | "pkcs",
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) {
  const noirFile = DSC_RSA_TEMPLATE(rsa_type, bit_size, tbs_max_len, hash_algorithm, unconstrained)
  const name = `sig_check_dsc_tbs_${tbs_max_len}_rsa_${rsa_type}_${bit_size}_${hash_algorithm}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "sig_check_rsa", path: "../../../../../../../../lib/sig-check/rsa" },
    { name: "utils", path: "../../../../../../../../lib/utils" },
    { name: "commitment", path: "../../../../../../../../lib/commitment/csc-to-dsc" },
  ])
  const folderPath = `./src/noir/bin/sig-check/dsc/tbs_${tbs_max_len}/rsa/${rsa_type}/${bit_size}/${hash_algorithm}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateIdDataEcdsaCircuit(
  curve_family: string,
  curve_name: string,
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) {
  const noirFile = ID_DATA_ECDSA_TEMPLATE(
    curve_family,
    curve_name,
    bit_size,
    tbs_max_len,
    hash_algorithm,
    unconstrained,
  )
  const name = `sig_check_id_data_tbs_${tbs_max_len}_ecdsa_${curve_family}_${curve_name}_${hash_algorithm}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "sig_check_ecdsa", path: "../../../../../../../../lib/sig-check/ecdsa" },
    { name: "utils", path: "../../../../../../../../lib/utils" },
    { name: "data_check_tbs_pubkey", path: "../../../../../../../../lib/data-check/tbs-pubkey" },
    { name: "commitment", path: "../../../../../../../../lib/commitment/dsc-to-id" },
    { name: "sig_check_common", path: "../../../../../../../../lib/sig-check/common" },
  ])
  const folderPath = `./src/noir/bin/sig-check/id-data/tbs_${tbs_max_len}/ecdsa/${curve_family}/${curve_name}/${hash_algorithm}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateIdDataRsaCircuit(
  rsa_type: "pss" | "pkcs",
  bit_size: number,
  tbs_max_len: number,
  hash_algorithm: "sha1" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) {
  const noirFile = ID_DATA_RSA_TEMPLATE(
    rsa_type,
    bit_size,
    tbs_max_len,
    hash_algorithm,
    unconstrained,
  )
  const name = `sig_check_id_data_tbs_${tbs_max_len}_rsa_${rsa_type}_${bit_size}_${hash_algorithm}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "sig_check_rsa", path: "../../../../../../../../lib/sig-check/rsa" },
    { name: "utils", path: "../../../../../../../../lib/utils" },
    { name: "data_check_tbs_pubkey", path: "../../../../../../../../lib/data-check/tbs-pubkey" },
    { name: "commitment", path: "../../../../../../../../lib/commitment/dsc-to-id" },
  ])
  const folderPath = `./src/noir/bin/sig-check/id-data/tbs_${tbs_max_len}/rsa/${rsa_type}/${bit_size}/${hash_algorithm}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateDataIntegrityCheckCircuit(
  signed_attributes_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  dg_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  unconstrained: boolean = false,
) {
  const noirFile = DATA_INTEGRITY_CHECK_TEMPLATE(
    signed_attributes_hash_algorithm,
    dg_hash_algorithm,
    unconstrained,
  )
  const name = `data_check_integrity_sa_${signed_attributes_hash_algorithm}_dg_${dg_hash_algorithm}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "data_check_integrity", path: "../../../../../lib/data-check/integrity" },
    { name: "commitment", path: "../../../../../lib/commitment/integrity-to-disclosure" },
    { name: "utils", path: "../../../../../lib/utils" },
  ])
  const folderPath = `./src/noir/bin/data-check/integrity/sa_${signed_attributes_hash_algorithm}/dg_${dg_hash_algorithm}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateFaceMatchAndroidCircuit(
  root_signature_algorithm: "rsa" | "ecdsa",
  intermediate_signature_algorithms: {
    signature_algorithm: "rsa" | "ecdsa"
    bit_size: number
    hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  }[],
  evm: boolean = false,
  unconstrained: boolean = false,
) {
  const noirFile = FACEMATCH_ANDROID_TEMPLATE(
    root_signature_algorithm,
    intermediate_signature_algorithms,
    evm,
    unconstrained,
  )
  const intermediate_certificates_count = intermediate_signature_algorithms.length
  const intermediate_certificates_str = intermediate_signature_algorithms
    .map(
      ({ signature_algorithm, hash_algorithm, bit_size }) =>
        `ik_${signature_algorithm === "rsa" ? "rsa_" : "ecdsa_p"}${bit_size}_${hash_algorithm}`,
    )
    .join("_")
  const name = `facematch_android_rk_${root_signature_algorithm}_ik_count_${intermediate_certificates_count}_${intermediate_certificates_str}${evm ? "_evm" : ""}`
  const relativePath = `../../../../../../${"../".repeat(intermediate_certificates_count)}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "facematch", path: `${relativePath}lib/facematch` },
    { name: "sig_check_rsa", path: `${relativePath}lib/sig-check/rsa` },
    { name: "sig_check_ecdsa", path: `${relativePath}lib/sig-check/ecdsa` },
    { name: "data_check_tbs_pubkey", path: `${relativePath}lib/data-check/tbs-pubkey` },
    { name: "data_check_expiry", path: `${relativePath}lib/data-check/expiry` },
    { name: "commitment", path: `${relativePath}lib/commitment/scoped-nullifier` },
    { name: "utils", path: `${relativePath}lib/utils` },
  ])
  const intermediate_certificates_path = intermediate_signature_algorithms
    .map(
      ({ signature_algorithm, hash_algorithm, bit_size }) =>
        `ik_${signature_algorithm === "rsa" ? "rsa_" : "ecdsa_p"}${bit_size}_${hash_algorithm}`,
    )
    .join("/")
  const folderPath = `./src/noir/bin/facematch/android/rk_${root_signature_algorithm}/ik_count_${intermediate_certificates_count}/${intermediate_certificates_path}${evm ? "/evm" : "/standard"}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateAttestedIdAndroidCircuit(
  root_signature_algorithm: "rsa" | "ecdsa",
  intermediate_signature_algorithms: {
    signature_algorithm: "rsa" | "ecdsa"
    bit_size: number
    hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  }[],
  evm: boolean = false,
  unconstrained: boolean = false,
) {
  const noirFile = FACEMATCH_ANDROID_TEMPLATE(
    root_signature_algorithm,
    intermediate_signature_algorithms,
    evm,
    unconstrained,
    true,
  )
  const intermediate_certificates_count = intermediate_signature_algorithms.length
  const intermediate_certificates = intermediate_signature_algorithms.map(
    ({ signature_algorithm, hash_algorithm, bit_size }) =>
      `ik_${signature_algorithm === "rsa" ? "rsa_" : "ecdsa_p"}${bit_size}_${hash_algorithm}`,
  )
  const name = `attested_id_android_rk_${root_signature_algorithm}_ik_count_${intermediate_certificates_count}_${intermediate_certificates.join("_")}${evm ? "_evm" : ""}`
  const relativePath = `../../../../../../${"../".repeat(intermediate_certificates_count)}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "facematch", path: `${relativePath}lib/facematch` },
    { name: "sig_check_rsa", path: `${relativePath}lib/sig-check/rsa` },
    { name: "sig_check_ecdsa", path: `${relativePath}lib/sig-check/ecdsa` },
    { name: "data_check_tbs_pubkey", path: `${relativePath}lib/data-check/tbs-pubkey` },
    { name: "commitment", path: `${relativePath}lib/commitment/attested-to-disclosure` },
    { name: "utils", path: `${relativePath}lib/utils` },
  ])
  const folderPath = `./src/noir/bin/attested_id/android/rk_${root_signature_algorithm}/ik_count_${intermediate_certificates_count}/${intermediate_certificates.join("/")}/${evm ? "evm" : "standard"}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateAddressAttestedAndroidCircuit(
  root_signature_algorithm: "rsa" | "ecdsa",
  intermediate_signature_algorithms: {
    signature_algorithm: "rsa" | "ecdsa"
    bit_size: number
    hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
  }[],
  evm: boolean = false,
  unconstrained: boolean = false,
) {
  const noirFile = FACEMATCH_ANDROID_TEMPLATE(
    root_signature_algorithm,
    intermediate_signature_algorithms,
    evm,
    unconstrained,
    false,
    true,
  )

  const intermediate_certificates_count = intermediate_signature_algorithms.length
  const intermediate_certificates = intermediate_signature_algorithms.map(
    ({ signature_algorithm, hash_algorithm, bit_size }) =>
      `ik_${signature_algorithm === "rsa" ? "rsa_" : "ecdsa_p"}${bit_size}_${hash_algorithm}`,
  )
  const name = `address_attested_android_rk_${root_signature_algorithm}_ik_count_${intermediate_certificates_count}_${intermediate_certificates.join("_")}${evm ? "_evm" : ""}`
  const relativePath = `../../../../../../../${"../".repeat(intermediate_certificates_count)}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "facematch", path: `${relativePath}lib/facematch` },
    { name: "proof_of_address", path: `${relativePath}lib/proof-of-address` },
    { name: "sig_check_rsa", path: `${relativePath}lib/sig-check/rsa` },
    { name: "sig_check_ecdsa", path: `${relativePath}lib/sig-check/ecdsa` },
    { name: "data_check_tbs_pubkey", path: `${relativePath}lib/data-check/tbs-pubkey` },
    { name: "data_check_expiry", path: `${relativePath}lib/data-check/expiry` },
    { name: "commitment", path: `${relativePath}lib/commitment/scoped-nullifier` },
    { name: "utils", path: `${relativePath}lib/utils` },
  ])

  const folderPath = `./src/noir/bin/address/attested/android/rk_${root_signature_algorithm}/ik_count_${intermediate_certificates_count}/${intermediate_certificates.join("/")}/${evm ? "evm" : "standard"}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`

  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateAddressChipCircuit(
  dg_hash_algorithm: "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
  signature_size: number,
  evm: boolean = false,
  unconstrained: boolean = false,
) {
  const noirFile = ADDRESS_CHIP_TEMPLATE(dg_hash_algorithm, signature_size, evm, unconstrained)

  const name = `address_chip_dg_${dg_hash_algorithm}_sig_${signature_size}${evm ? "_evm" : ""}`
  const relativePath = "../../../../../../"
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "proof_of_address", path: `${relativePath}lib/proof-of-address` },
    { name: "commitment", path: `${relativePath}lib/commitment/scoped-nullifier` },
    { name: "common", path: `${relativePath}lib/commitment/common` },
    { name: "data_check_expiry", path: `${relativePath}lib/data-check/expiry` },
    { name: "utils", path: `${relativePath}lib/utils` },
  ])

  const folderPath = `./src/noir/bin/address/chip/dg_${dg_hash_algorithm}/sig_${signature_size}/${evm ? "evm" : "standard"}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`

  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  ensureDirectoryExistence(nargoFilePath)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateOuterCircuit(disclosure_proofs_count: number, unconstrained: boolean = false) {
  const noirFile = OUTER_CIRCUIT_TEMPLATE(disclosure_proofs_count, unconstrained)
  const name = `outer_count_${disclosure_proofs_count + 3}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "common", path: "../../../../lib/commitment/common" },
    { name: "outer_lib", path: "../../../../lib/outer" },
    { name: "utils", path: "../../../../lib/utils" },
  ])
  const folderPath = `./src/noir/bin/main/outer/count_${disclosure_proofs_count + 3}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateOuterAttestedCircuit(
  disclosure_proofs_count: number,
  unconstrained: boolean = false,
) {
  const noirFile = OUTER_ATTESTED_CIRCUIT_TEMPLATE(disclosure_proofs_count, unconstrained)
  const name = `outer_attested_id_count_${disclosure_proofs_count + 1}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "common", path: "../../../../../lib/commitment/common" },
    { name: "outer_lib", path: "../../../../../lib/outer" },
    { name: "utils", path: "../../../../../lib/utils" },
  ])
  const folderPath = `./src/noir/bin/main/outer/attested_id/count_${disclosure_proofs_count + 1}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

function generateOuterAadhaarCircuit(
  disclosure_proofs_count: number,
  unconstrained: boolean = false,
) {
  const noirFile = OUTER_AADHAAR_CIRCUIT_TEMPLATE(disclosure_proofs_count, unconstrained)
  const name = `outer_aadhaar_count_${disclosure_proofs_count + 1}`
  const nargoFile = NARGO_TEMPLATE(name, [
    { name: "common", path: "../../../../../lib/commitment/common" },
    { name: "outer_lib", path: "../../../../../lib/outer" },
    { name: "utils", path: "../../../../../lib/utils" },
  ])
  const folderPath = `./src/noir/bin/main/outer/aadhaar/count_${disclosure_proofs_count + 1}`
  const noirFilePath = `${folderPath}/src/main.nr`
  const nargoFilePath = `${folderPath}/Nargo.toml`
  ensureDirectoryExistence(noirFilePath)
  fs.writeFileSync(noirFilePath, noirFile)
  fs.writeFileSync(nargoFilePath, nargoFile)
  generatedCircuits.push({ name, path: folderPath })
}

const SIGNATURE_ALGORITHMS_SUPPORTED: {
  type: "ecdsa" | "rsa"
  family: "brainpool" | "nist" | "pss" | "pkcs"
  curve_name?: string
  bit_size: number
}[] = [
  { type: "ecdsa", family: "nist", curve_name: "p192", bit_size: 192 },
  { type: "ecdsa", family: "nist", curve_name: "p224", bit_size: 224 },
  { type: "ecdsa", family: "nist", curve_name: "p256", bit_size: 256 },
  { type: "ecdsa", family: "nist", curve_name: "p384", bit_size: 384 },
  { type: "ecdsa", family: "nist", curve_name: "p521", bit_size: 521 },
  { type: "ecdsa", family: "brainpool", curve_name: "192r1", bit_size: 192 },
  { type: "ecdsa", family: "brainpool", curve_name: "224r1", bit_size: 224 },
  { type: "ecdsa", family: "brainpool", curve_name: "256r1", bit_size: 256 },
  { type: "ecdsa", family: "brainpool", curve_name: "384r1", bit_size: 384 },
  { type: "ecdsa", family: "brainpool", curve_name: "512r1", bit_size: 512 },
  /*{ type: "ecdsa", family: "brainpool", curve_name: "256t1", bit_size: 256 },
  { type: "ecdsa", family: "brainpool", curve_name: "384t1", bit_size: 384 },
  { type: "ecdsa", family: "brainpool", curve_name: "512t1", bit_size: 512 },*/
  { type: "rsa", family: "pss", bit_size: 1024 },
  { type: "rsa", family: "pss", bit_size: 2048 },
  { type: "rsa", family: "pss", bit_size: 3072 },
  { type: "rsa", family: "pss", bit_size: 4096 },
  { type: "rsa", family: "pkcs", bit_size: 1024 },
  { type: "rsa", family: "pkcs", bit_size: 2048 },
  { type: "rsa", family: "pkcs", bit_size: 3072 },
  { type: "rsa", family: "pkcs", bit_size: 4096 },
]

const TBS_MAX_LENGTHS = [700, 1000, 1200, 1600]

const HASH_ALGORITHMS_SUPPORTED = ["sha1", "sha256", "sha384", "sha512"]
// Only used for data integrity check circuits
// As few countries use it for the signature algorithm and we don't want to generate too many circuits
const HASH_ALGORITHMS_SUPPORTED_EXTENDED = ["sha1", "sha224", "sha256", "sha384", "sha512"]

const generateDscCircuits = ({ unconstrained = false }: { unconstrained: boolean }) => {
  console.log("Generating DSC circuits...")
  SIGNATURE_ALGORITHMS_SUPPORTED.forEach(({ type, family, curve_name, bit_size }) => {
    TBS_MAX_LENGTHS.forEach((tbs_max_len) => {
      HASH_ALGORITHMS_SUPPORTED.forEach((hash_algorithm) => {
        if (type === "ecdsa") {
          generateDscEcdsaCircuit(
            family,
            curve_name!,
            bit_size,
            tbs_max_len,
            hash_algorithm as "sha1" | "sha256" | "sha384" | "sha512",
            unconstrained,
          )
        } else {
          if (hash_algorithm === "sha512" && bit_size === 1024) {
            // A sha512 64 bytes hash cannot fit in a 128 bytes (1024 bits) RSA signature`,
            return
          }
          generateDscRsaCircuit(
            family as "pss" | "pkcs",
            bit_size,
            tbs_max_len,
            hash_algorithm as "sha1" | "sha256" | "sha384" | "sha512",
            unconstrained,
          )
        }
      })
    })
  })
  // Generate special cases
  // Moldova: RSA 6144 bit with SHA-1 and SHA-256 (1000 & 1200 bytes TBS)
  generateDscRsaCircuit("pkcs", 6144, 1000, "sha1", unconstrained)
  generateDscRsaCircuit("pkcs", 6144, 1000, "sha256", unconstrained)
  generateDscRsaCircuit("pkcs", 6144, 1200, "sha1", unconstrained)
  generateDscRsaCircuit("pkcs", 6144, 1200, "sha256", unconstrained)
}

const generateIdDataCircuits = ({ unconstrained = false }: { unconstrained: boolean }) => {
  console.log("Generating ID data circuits...")
  SIGNATURE_ALGORITHMS_SUPPORTED.forEach(({ type, family, curve_name, bit_size }) => {
    TBS_MAX_LENGTHS.forEach((tbs_max_len) => {
      HASH_ALGORITHMS_SUPPORTED.forEach((hash_algorithm) => {
        if (type === "ecdsa") {
          generateIdDataEcdsaCircuit(
            family,
            curve_name!,
            bit_size,
            tbs_max_len,
            hash_algorithm as "sha1" | "sha256" | "sha384" | "sha512",
            unconstrained,
          )
        } else {
          if (hash_algorithm === "sha512" && bit_size === 1024) {
            // A sha512 64 bytes hash cannot fit in a 128 bytes (1024 bits) RSA signature`,
            return
          }
          generateIdDataRsaCircuit(
            family as "pss" | "pkcs",
            bit_size,
            tbs_max_len,
            hash_algorithm as "sha1" | "sha256" | "sha384" | "sha512",
            unconstrained,
          )
        }
      })
    })
  })
  // Generate special cases
  // Lithuania: P224 with SHA224 (700 & 1000 bytes TBS)
  generateIdDataEcdsaCircuit("nist", "p224", 224, 700, "sha224", unconstrained)
  generateIdDataEcdsaCircuit("nist", "p224", 224, 1000, "sha224", unconstrained)
}

const generateDataIntegrityCheckCircuits = ({
  unconstrained = false,
}: {
  unconstrained: boolean
}) => {
  console.log("Generating data integrity check circuits...")
  HASH_ALGORITHMS_SUPPORTED_EXTENDED.forEach((signed_attributes_hash_algorithm) => {
    HASH_ALGORITHMS_SUPPORTED_EXTENDED.forEach((dg_hash_algorithm) => {
      generateDataIntegrityCheckCircuit(
        signed_attributes_hash_algorithm as "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
        dg_hash_algorithm as "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
        unconstrained,
      )
    })
  })
}

// The SOD signature sizes in bytes: an RSA modulus, or r and s of an ECDSA signature
const SOD_SIGNATURE_SIZES = [
  ...new Set(
    SIGNATURE_ALGORITHMS_SUPPORTED.map(({ type, bit_size }) =>
      type === "rsa" ? bit_size / 8 : 2 * Math.ceil(bit_size / 8),
    ),
  ),
].sort((a, b) => a - b)

const generateAddressChipCircuits = ({ unconstrained = false }: { unconstrained: boolean }) => {
  console.log("Generating chip address circuits...")
  HASH_ALGORITHMS_SUPPORTED_EXTENDED.forEach((dg_hash_algorithm) => {
    SOD_SIGNATURE_SIZES.forEach((signature_size) => {
      ;[false, true].forEach((evm) => {
        generateAddressChipCircuit(
          dg_hash_algorithm as "sha1" | "sha224" | "sha256" | "sha384" | "sha512",
          signature_size,
          evm,
          unconstrained,
        )
      })
    })
  })
}

const generateFaceMatchAndroidCircuits = ({
  unconstrained = false,
}: {
  unconstrained: boolean
}) => {
  const intermediate_signature_algorithms: {
    signature_algorithm: "ecdsa" | "rsa"
    hash_algorithm: "sha256" | "sha384"
    bit_size: number
  }[] = [
    { signature_algorithm: "ecdsa", hash_algorithm: "sha256", bit_size: 256 },
    { signature_algorithm: "ecdsa", hash_algorithm: "sha384", bit_size: 384 },
    { signature_algorithm: "ecdsa", hash_algorithm: "sha256", bit_size: 384 },
    // There has been no report of devices using RSA for their intermediate certificates so far
    // so we skip it to reduce the number of circuits to generate
    /*{ signature_algorithm: "rsa", hash_algorithm: "sha256", bit_size: 2048 },
    { signature_algorithm: "rsa", hash_algorithm: "sha256", bit_size: 4096 },*/
  ]
  // Support both RSA (old) and ECDSA P384 (new) root keys
  const root_signature_algorithms: ("rsa" | "ecdsa")[] = ["rsa", "ecdsa"]
  console.log("Generating FaceMatch Android circuits...")
  root_signature_algorithms.forEach((root_signature_algorithm) => {
    // Non-EVM
    intermediate_signature_algorithms.forEach((a) => {
      generateFaceMatchAndroidCircuit(root_signature_algorithm, [a], false, unconstrained)
      intermediate_signature_algorithms.forEach((b) => {
        generateFaceMatchAndroidCircuit(root_signature_algorithm, [a, b], false, unconstrained)
        intermediate_signature_algorithms.forEach((c) => {
          generateFaceMatchAndroidCircuit(root_signature_algorithm, [a, b, c], false, unconstrained)
        })
      })
    })
    // Tier 2 base proofs, the EVM ones committing their parameters with SHA-256
    ;[false, true].forEach((evm) => {
      intermediate_signature_algorithms.forEach((a) => {
        generateAttestedIdAndroidCircuit(root_signature_algorithm, [a], evm, unconstrained)
        intermediate_signature_algorithms.forEach((b) => {
          generateAttestedIdAndroidCircuit(root_signature_algorithm, [a, b], evm, unconstrained)
          intermediate_signature_algorithms.forEach((c) => {
            generateAttestedIdAndroidCircuit(
              root_signature_algorithm,
              [a, b, c],
              evm,
              unconstrained,
            )
          })
        })
      })
    })
    // Attested addresses, the EVM ones committing their parameters with SHA-256
    ;[false, true].forEach((evm) => {
      intermediate_signature_algorithms.forEach((a) => {
        generateAddressAttestedAndroidCircuit(root_signature_algorithm, [a], evm, unconstrained)
        intermediate_signature_algorithms.forEach((b) => {
          generateAddressAttestedAndroidCircuit(
            root_signature_algorithm,
            [a, b],
            evm,
            unconstrained,
          )
          intermediate_signature_algorithms.forEach((c) => {
            generateAddressAttestedAndroidCircuit(
              root_signature_algorithm,
              [a, b, c],
              evm,
              unconstrained,
            )
          })
        })
      })
    })
    // EVM
    intermediate_signature_algorithms.forEach((a) => {
      generateFaceMatchAndroidCircuit(root_signature_algorithm, [a], true, unconstrained)
      intermediate_signature_algorithms.forEach((b) => {
        generateFaceMatchAndroidCircuit(root_signature_algorithm, [a, b], true, unconstrained)
        intermediate_signature_algorithms.forEach((c) => {
          generateFaceMatchAndroidCircuit(root_signature_algorithm, [a, b, c], true, unconstrained)
        })
      })
    })
  })
}

const generateOuterCircuits = ({ unconstrained = false }: { unconstrained: boolean }) => {
  console.log("Generating outer circuits...")
  for (let i = 1; i <= 10; i++) {
    generateOuterCircuit(i, unconstrained)
    generateOuterAttestedCircuit(i, unconstrained)
    generateOuterAadhaarCircuit(i, unconstrained)
  }
}

/**
 * Fails to compile the circuits.
 *
 * panicked at compiler/noirc_evaluator/src/brillig/brillig_ir/registers.rs:66:9:
 * Stack frame too deep
 *
 * 209 |         const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
 * 210 |         const ptr0 = passStringToWasm0(entry_point, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
 * 211 |         const len0 = WASM_VECTOR_LEN;
 * 212 |         _assertClass(file_source_map, PathToFileSourceMap);
 * 213 |         var ptr1 = file_source_map.__destroy_into_raw();
 * 214 |         wasm.compile_program(retptr, ptr0, len0, isLikeNone(dependency_graph) ? 0 : addHeapObject(dependency_graph), ptr1);
 */
const compileCircuits = async () => {
  SIGNATURE_ALGORITHMS_SUPPORTED.forEach(async ({ type, family, curve_name, bit_size }) => {
    console.log("Compiling circuit for", type, family, curve_name ?? "", bit_size)
    const dscCircuitPath = `./src/noir/bin/sig-check/dsc/${type}/${family}/${
      type === "ecdsa" ? curve_name : bit_size
    }`
    const idDataCircuitPath = `./src/noir/bin/sig-check/id-data/${type}/${family}/${
      type === "ecdsa" ? curve_name : bit_size
    }`
    const dscCircuit = await compileCircuit(path.resolve(dscCircuitPath))
    const idDataCircuit = await compileCircuit(path.resolve(idDataCircuitPath))
    console.log("DSC Circuit:", dscCircuit.abi)
    console.log("ID Data Circuit:", idDataCircuit.abi)
  })
}

const generateWorkspaceToml = () => {
  const workspaceToml = WORKSPACE_NARGO_TEMPLATE(generatedCircuits.map(({ path }) => path))
  fs.writeFileSync("./Nargo.toml", workspaceToml)
}

// Maximum number of concurrent circuit compilations via `nargo compile`
// Default value that can be overridden via CLI using --concurrency=x
const DEFAULT_CONCURRENCY = 20

// Promise pool for controlled concurrency
class PromisePool {
  private queue: (() => Promise<void>)[] = []
  private activePromises = 0

  constructor(private concurrency: number) {}

  async add(fn: () => Promise<void>) {
    if (this.activePromises >= this.concurrency) {
      // Queue the task if we're at max concurrency
      await new Promise<void>((resolve) => {
        this.queue.push(async () => {
          await fn()
          resolve()
        })
      })
    } else {
      // Execute immediately if under the concurrency limit
      this.activePromises++
      try {
        await fn()
      } finally {
        this.activePromises--
        // Process next queued task if any
        if (this.queue.length > 0) {
          const next = this.queue.shift()!
          this.add(next)
        }
      }
    }
  }
}

const ignoreStdErrs = ["Waiting for lock on git dependencies cache..."]

const compileCircuitsWithNargo = async ({
  forceCompilation = false,
  getGateCount = false,
  printStdErr = false,
  concurrency = DEFAULT_CONCURRENCY,
}: {
  forceCompilation?: boolean
  getGateCount?: boolean
  printStdErr?: boolean
  concurrency?: number
} = {}) => {
  const startTime = Date.now()
  const command = getGateCount ? "bash scripts/info.sh" : "nargo compile --force --package"
  if (concurrency != DEFAULT_CONCURRENCY) {
    console.warn(`Using concurrency: ${concurrency}`)
  }
  // Helper function to promisify exec
  const execPromise = (
    name: string,
    cmd: string,
    current: number,
    total: number,
  ): Promise<string> => {
    return new Promise((resolve, reject) => {
      exec(cmd, { maxBuffer: 100 * 1024 * 1024 }, (error, stdout, stderr) => {
        if (error) {
          reject(error)
          return
        }
        if (stderr && printStdErr && !ignoreStdErrs.includes(stderr.trim())) {
          console.error(`Script error output: ${stderr}`)
        }
        let statsString = ""
        if (stderr) {
          const warnings = (stderr.match(/warning: /gi) || []).length
          const bugs = (stderr.match(/bug: /gi) || []).length
          if (warnings > 0 || bugs > 0) {
            statsString = ` [noir warnings: ${warnings}, noir bugs: ${bugs}]`
          }
        }
        console.log(`Successfully compiled ${name}${statsString} (${current}/${total})`)
        resolve(stdout)
      })
    })
  }

  const pool = new PromisePool(concurrency)
  const promises: Promise<void>[] = []
  const failedCircuits: string[] = []

  // Get all circuits that need to be compiled
  const allCircuits = [...STATIC_CIRCUITS, ...generatedCircuits]
  const circuitsToCompile = forceCompilation
    ? allCircuits
    : allCircuits.filter(({ name }) => {
        const outputPath = path.join("target", `${name}.json`)
        return !fs.existsSync(outputPath)
      })

  // Process circuits with controlled concurrency
  const totalCount = circuitsToCompile.length
  let processedCount = 0
  for (const { name } of circuitsToCompile) {
    processedCount++

    const promise = (name: string, counter: number) =>
      pool.add(async () => {
        try {
          console.log(`Compiling ${name}... (${counter}/${totalCount})`)
          await execPromise(name, `${command} ${name}`, counter, totalCount)
        } catch (error: any) {
          console.error(`Error executing script for ${name}: ${error.message}`)
          failedCircuits.push(name)
        }
      })
    promises.push(promise(name, processedCount))
  }

  // Wait for all compilations to complete
  await Promise.all(promises)

  if (failedCircuits.length > 0) {
    console.error(
      `Failed to compile ${failedCircuits.length} circuits: ${failedCircuits.join(", ")}`,
    )
    process.exit(1)
  }

  if (processedCount > 0) {
    const duration = (Date.now() - startTime) / 1000 // convert to seconds
    const minutes = Math.floor(duration / 60)
    const seconds = Math.floor(duration % 60)

    const skippedCount = allCircuits.length - circuitsToCompile.length
    console.log(`Total circuits: ${allCircuits.length}`)
    console.log(`Circuits compiled: ${processedCount}`)
    if (skippedCount > 0) console.log(`Circuits skipped: ${skippedCount} (already compiled)`)

    if (minutes > 0) {
      console.log(`Total time taken: ${minutes}m ${seconds}s`)
    } else if (seconds > 0) {
      console.log(`Total time taken: ${seconds}s`)
    }
  } else {
    console.log("No circuits to compile")
  }
}

function checkNargoVersion() {
  try {
    // Read package.json to get expected nargo version
    const packageJsonPath = path.resolve(__dirname, "../../../package.json")
    const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, "utf8"))
    const expectedNoirVersion = packageJson.dependencies["@noir-lang/noir_js"]
    if (!expectedNoirVersion) {
      throw new Error("Couldn't find noir version in package.json")
    }
    // Get installed version numbers for comparison
    const nargoVersionOutput = execSync("nargo -V").toString().trim()
    const versionMatch = nargoVersionOutput.match(/nargo version = ([^\s\n]+)/)
    const installedNargoVersion = versionMatch ? versionMatch[1] : null
    if (!installedNargoVersion) {
      throw new Error(`Failed to parse nargo version output: ${nargoVersionOutput}`)
    }
    if (installedNargoVersion !== expectedNoirVersion.replace("^", "")) {
      throw new Error(
        `nargo version mismatch. Expected ${expectedNoirVersion} but found ${installedNargoVersion}. Please switch nargo versions using noirup.`,
      )
    }
  } catch (error: any) {
    if (error.message.includes("command not found")) {
      console.error(
        "Error: nargo is not installed. Visit https://noir-lang.org for installation instructions.",
      )
    } else {
      console.error("Error:", error.message)
    }
    process.exit(1)
  }
}

const args = process.argv.slice(2)

if (args.includes("generate")) {
  const unconstrained = args.includes("unconstrained")
  generateDscCircuits({ unconstrained })
  generateIdDataCircuits({ unconstrained })
  generateDataIntegrityCheckCircuits({ unconstrained })
  generateOuterCircuits({ unconstrained })
  generateFaceMatchAndroidCircuits({ unconstrained })
  generateAddressChipCircuits({ unconstrained })
  generateWorkspaceToml()
}

if (args.includes("compile")) {
  // Parse --concurrency argument if provided
  let concurrency = DEFAULT_CONCURRENCY
  const concurrencyArg = args.find((arg) => arg.startsWith("--concurrency="))
  if (concurrencyArg) {
    const value = concurrencyArg.split("=")[1]
    const parsed = parseInt(value, 10)
    if (!isNaN(parsed) && parsed > 0) {
      concurrency = parsed
    } else {
      console.warn(`Invalid --concurrency value. Using default: ${DEFAULT_CONCURRENCY}`)
    }
  }
  const forceCompilation = args.includes("force")
  const printStdErr = args.includes("verbose")
  checkNargoVersion()
  compileCircuitsWithNargo({ forceCompilation, printStdErr, concurrency })
}
