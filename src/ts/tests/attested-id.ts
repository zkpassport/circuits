import { p256, p384 } from "@noble/curves/nist.js"
import { sha256, sha384 } from "@noble/hashes/sha2.js"
import {
  hashSaltDg1Dg2HashPrivateNullifier,
  normalizeDg2Hash,
  packBeBytesIntoField,
  packBeBytesIntoFields,
  packLeBytesAndHashPoseidon2,
  Binary,
} from "@zkpassport/utils"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"

// Synthetic App Attest (iOS) and key attestation (Android) inputs for the
// attested_id circuits. The root keys are circuit inputs, so a self-made chain proves.

export const DG1_LENGTH = 95
export const CLIENT_DATA_MAX_LEN = 169
const AUTH_DATA_MAX_LEN = 384
const CREDENTIAL_TBS_MAX_LEN = 1000
const APP_ID_MAX_LEN = 100
const ATTESTATION_KEY_TYPE_APPLE = 1
const ATTESTATION_KEY_TYPE_GOOGLE = 2
const PROOF_TYPE_FACEMATCH = 10n
const PROOF_TYPE_ATTESTED_ID = 11n
const REVOCATION_TREE_DEPTH = 20
// The ordered tree's upper sentinel, as @zkpassport/utils' AsyncOrderedMT places it
const REVOCATION_TREE_UPPER_SENTINEL =
  0x2523648240000001ba344d80000000086121000000000013a700000000000012n
const SHA256_IDENTIFIER = 3

export const FACEMATCH_MODE_REGULAR = 1
export const FACEMATCH_MODE_STRICT = 2
// ZKPassportAppAttest attestationType: a chip face match, or an ID read by camera
export const ATTESTATION_TYPE_FACE_MATCH = 1
export const ATTESTATION_TYPE_ATTESTED_ID = 2

const enc = (s: string) => new TextEncoder().encode(s)
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}
const pad = (bytes: Uint8Array, len: number) => {
  if (bytes.length > len) throw new Error(`${bytes.length} bytes exceed ${len}`)
  return Array.from(concat(bytes, new Uint8Array(len - bytes.length)))
}

function derLength(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len])
  const bytes: number[] = []
  for (let l = len; l > 0; l >>= 8) bytes.unshift(l & 0xff)
  return new Uint8Array([0x80 | bytes.length, ...bytes])
}
const tlv = (tag: number | number[], ...content: Uint8Array[]) => {
  const body = concat(...content)
  return concat(new Uint8Array(Array.isArray(tag) ? tag : [tag]), derLength(body.length), body)
}
const seq = (...c: Uint8Array[]) => tlv(0x30, ...c)
const set = (...c: Uint8Array[]) => tlv(0x31, ...c)
const octets = (...c: Uint8Array[]) => tlv(0x04, ...c)
const int = (n: number) => tlv(0x02, new Uint8Array(n < 0x80 ? [n] : [n >> 8, n & 0xff]))
const enumerated = (n: number) => tlv(0x0a, new Uint8Array([n]))
const utf8 = (s: string) => tlv(0x0c, enc(s))
const oid = (hex: string) => tlv(0x06, Buffer.from(hex, "hex"))

const OID_EC_PUBLIC_KEY = "2a8648ce3d0201"
const OID_P256 = "2a8648ce3d030107"
const OID_P384 = "2b81040022"
const OID_ECDSA_SHA256 = "2a8648ce3d040302"
const OID_ECDSA_SHA384 = "2a8648ce3d040303"
const OID_SHA256 = "608648016503040201"
const OID_COMMON_NAME = "550403"
const OID_APPLE_NONCE = "2a864886f763640802"
const OID_APPLE_APP_ID = "2a864886f763640805"
const OID_ANDROID_KEY_ATTESTATION = "2b06010401d679020111"

type Curve = typeof p256 | typeof p384

class Key {
  readonly publicKey: Uint8Array
  constructor(
    readonly curve: Curve,
    private readonly secretKey: Uint8Array,
  ) {
    this.publicKey = curve.getPublicKey(secretKey, false).subarray(1)
  }
  static p384(label: string) {
    return new Key(p384, sha384(enc(label)))
  }
  static p256(label: string) {
    return new Key(p256, sha256(enc(label)))
  }
  sign(msgHash: Uint8Array): Uint8Array {
    return this.curve.sign(msgHash, this.secretKey, { prehash: false })
  }
  get curveOid() {
    return this.curve === p384 ? OID_P384 : OID_P256
  }
}

const name = (cn: string) => seq(set(seq(oid(OID_COMMON_NAME), utf8(cn))))

/** A unix timestamp (seconds) as UTCTime, YYMMDDhhmmssZ */
const utcTime = (timestamp: number) =>
  new Date(timestamp * 1000).toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z"

function tbsCertificate(opts: {
  issuer: string
  subject: string
  signatureOid: string
  subjectKey: Key
  extensions?: Uint8Array[]
  /** Unix seconds; 2025-01-01 when not given */
  notBefore?: number
}): Uint8Array {
  const spki = seq(
    seq(oid(OID_EC_PUBLIC_KEY), oid(opts.subjectKey.curveOid)),
    tlv(0x03, new Uint8Array([0x00, 0x04]), opts.subjectKey.publicKey),
  )
  return seq(
    tlv(0xa0, int(2)),
    int(0x1234),
    seq(oid(opts.signatureOid)),
    name(opts.issuer),
    seq(
      tlv(0x17, enc(opts.notBefore ? utcTime(opts.notBefore) : "250101000000Z")),
      tlv(0x17, enc("350101000000Z")),
    ),
    name(opts.subject),
    spki,
    ...(opts.extensions ? [tlv(0xa3, seq(...opts.extensions))] : []),
  )
}

const extension = (extnOid: string, value: Uint8Array) => seq(oid(extnOid), octets(value))

/** ZKPassportAppAttest client data, as the facematch lib parses it */
export function buildClientData(opts: {
  mode: number
  digest: Uint8Array
  digestAlgorithmOid?: string
  attestationType?: number
}): Uint8Array {
  const digestInfo = seq(seq(oid(opts.digestAlgorithmOid ?? OID_SHA256)), octets(opts.digest))
  const faceMatch = seq(
    enumerated(opts.mode),
    digestInfo,
    octets(sha256(enc("face match result"))),
    int(0),
    int(0),
  )
  const attestationType = opts.attestationType ?? ATTESTATION_TYPE_ATTESTED_ID
  return seq(int(1), utf8("1.0.0"), enumerated(attestationType), tlv(0xa1, faceMatch))
}

/** The client data hash both platforms bind: the packed Poseidon2 hash, as 32 BE bytes */
export async function getClientDataHash(clientData: Uint8Array): Promise<Uint8Array> {
  const hash = await packLeBytesAndHashPoseidon2(clientData)
  return Buffer.from(hash.toString(16).padStart(64, "0"), "hex")
}

export function padDg1(dg1: Uint8Array): Uint8Array {
  return new Uint8Array(pad(dg1, DG1_LENGTH))
}

export function calculateAttestedDigest(dg1: Uint8Array, portraitHash: Uint8Array): Uint8Array {
  return sha256(concat(padDg1(dg1), portraitHash))
}

function mrzLayout(dg1: Uint8Array) {
  const isIdCard = dg1[93] !== 0 && dg1[94] !== 0
  return isIdCard
    ? { documentNumber: 5, dateOfBirth: 30, expiryDate: 38 }
    : { documentNumber: 44, dateOfBirth: 57, expiryDate: 65 }
}

export function getExpiryDate(dg1: Uint8Array): number[] {
  const padded = padDg1(dg1)
  const start = 5 + mrzLayout(padded).expiryDate
  return Array.from(padded.subarray(start, start + 6))
}

// The whole document number: a TD1 number longer than 9 characters continues in the optional data
function getFullDocumentNumber(padded: Uint8Array): Uint8Array {
  const mrz = padded.subarray(5)
  const start = mrzLayout(padded).documentNumber
  const number = new Uint8Array(24).fill(60)
  number.set(mrz.subarray(start, start + 9))
  if (padded[93] !== 0 && padded[94] !== 0 && mrz[14] === 60) {
    number.set(mrz.subarray(15, 30), 9)
  }
  return number
}

export async function calculateTier2PrivateNullifier(dg1: Uint8Array): Promise<bigint> {
  const padded = padDg1(dg1)
  const mrz = padded.subarray(5)
  const layout = mrzLayout(padded)
  const country = mrz.subarray(2, 5)
  const fields = concat(
    enc("ATTESTED_ID"),
    Buffer.from(country).toString() === "D<<" ? enc("DEU") : country,
    getFullDocumentNumber(padded),
    // The expiry date is left out: a card may print it only on a side the scan can't tie to the
    // holder, where another date would give the same person a new identity
    mrz.subarray(layout.dateOfBirth, layout.dateOfBirth + 6),
  )
  return poseidon2HashAsync(packBeBytesIntoFields(fields, 31).map((x) => BigInt(x)))
}

export type AttestedSalts = {
  dg1Salt: bigint
  expiryDateSalt: bigint
  dg2HashSalt: bigint
  privateNullifierSalt: bigint
}

/** comm_out of the attested_id circuits, which the disclosure circuits take as comm_in */
export async function calculateAttestedIdCommitment(
  salts: AttestedSalts,
  dg1: Uint8Array,
  portraitHash: Uint8Array,
) {
  const privateNullifier = await calculateTier2PrivateNullifier(dg1)
  const dg2HashNormalized = await normalizeDg2Hash(
    Array.from(calculateAttestedDigest(dg1, portraitHash)),
  )
  const commitment = await hashSaltDg1Dg2HashPrivateNullifier(
    salts,
    Binary.from(padDg1(dg1)),
    String.fromCharCode(...getExpiryDate(dg1)),
    dg2HashNormalized,
    SHA256_IDENTIFIER,
    privateNullifier,
  )
  return { commitment: commitment.toBigInt(), privateNullifier, dg2HashNormalized }
}

const toHex = (value: bigint) => `0x${value.toString(16).padStart(64, "0")}`

// Leaf types of the tree the attestation revocation registry publishes
export const ANDROID_LEAF_REVOKED_SERIAL = 1n
export const ANDROID_LEAF_VERIFIED_BOOT_KEY = 2n
export const ANDROID_LEAF_APP_SIGNER_PRODUCTION = 3n
export const ANDROID_LEAF_APP_SIGNER_DEVELOPMENT = 4n
// What the Android circuits commit in the integrity slot of the parameter commitment
export const ANDROID_INTEGRITY_PUBLIC_KEY_HASH =
  8544227306600425492560068004835614964118871262589609739238120993689090208159n

type AndroidTreeEntry = { type: bigint; value: bigint | Uint8Array }

const androidTreeLeaf = async ({ type, value }: AndroidTreeEntry) =>
  poseidon2HashAsync([
    type,
    typeof value === "bigint" ? value : await packLeBytesAndHashPoseidon2(value),
  ])

/** An app signer entry: the certificate is listed together with the package it signs */
export const androidSignerEntry = async (
  type: bigint,
  appId: string,
  digest: Uint8Array,
): Promise<AndroidTreeEntry> => ({
  type,
  value: await poseidon2HashAsync([
    await packLeBytesAndHashPoseidon2(enc(appId)),
    await packLeBytesAndHashPoseidon2(digest),
  ]),
})

/** A certificate's serial number as the circuits read it: the INTEGER's bytes as one integer */
export function getTbsSerialNumber(tbs: ArrayLike<number>): bigint {
  const header = (offset: number) => {
    const first = Number(tbs[offset + 1])
    const lengthBytes = first < 0x80 ? 0 : first & 0x7f
    let length = lengthBytes ? 0 : first
    for (let i = 0; i < lengthBytes; i++) length = length * 256 + Number(tbs[offset + 2 + i])
    return { content: offset + 2 + lengthBytes, length }
  }
  let offset = header(0).content
  if (Number(tbs[offset]) === 0xa0) {
    const version = header(offset)
    offset = version.content + version.length
  }
  const serial = header(offset)
  let value = 0n
  for (let i = 0; i < serial.length; i++) value = value * 256n + BigInt(tbs[serial.content + i])
  return value
}

/**
 * The ordered tree of revoked serials, accepted verified boot keys and accepted app signers the
 * Android circuits check a device against, with the proofs they take
 */
export async function getAndroidTree(entries: AndroidTreeEntry[]) {
  const typed = await Promise.all(entries.map(androidTreeLeaf))
  const sorted = typed.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  const layers: bigint[][] = [[0n, ...sorted, REVOCATION_TREE_UPPER_SENTINEL]]
  const empty = [0n]
  for (let level = 0; level < REVOCATION_TREE_DEPTH; level++) {
    const next: bigint[] = []
    for (let i = 0; i < layers[level].length; i += 2) {
      next.push(
        await poseidon2HashAsync([layers[level][i], layers[level][i + 1] ?? empty[level]]),
      )
    }
    layers.push(next)
    empty.push(await poseidon2HashAsync([empty[level], empty[level]]))
  }
  const path = (index: number) =>
    Array.from({ length: REVOCATION_TREE_DEPTH }, (_, level) =>
      toHex(layers[level][(index >> level) ^ 1] ?? empty[level]),
    )
  const inclusion = (index: number) => ({
    leaf: toHex(layers[0][index]),
    leaf_index: toHex(BigInt(index)),
    sibling_path: path(index),
  })
  const root = layers[REVOCATION_TREE_DEPTH][0]

  return {
    root,
    /** Shows a certificate serial is not revoked */
    absence: async (serial: bigint) => {
      const leaf = await androidTreeLeaf({ type: ANDROID_LEAF_REVOKED_SERIAL, value: serial })
      const right = layers[0].findIndex((other) => other > leaf)
      return { left: inclusion(right - 1), right: inclusion(right) }
    },
    /** Where an entry sits in the tree; an entry that is not there gets index 0's path */
    membership: async (entry: AndroidTreeEntry) => {
      const index = Math.max(layers[0].indexOf(await androidTreeLeaf(entry)), 0)
      return { index: toHex(BigInt(index)), path: path(index) }
    },
    /** The tree inputs of an Android circuit for a device's certificate chain, signer and OS */
    inputs: async function (device: {
      intermediateTbs: ArrayLike<number>[]
      signer: AndroidTreeEntry
      bootKey?: Uint8Array
    }) {
      const inputs: Record<string, unknown> = { revocation_root: toHex(root) }
      for (const [i, tbs] of device.intermediateTbs.entries()) {
        inputs[`intermediate_${i + 1}_revocation_proof`] = await this.absence(
          getTbsSerialNumber(tbs),
        )
      }
      const signer = await this.membership(device.signer)
      const bootKey = await this.membership({
        type: ANDROID_LEAF_VERIFIED_BOOT_KEY,
        value: device.bootKey ?? new Uint8Array(32),
      })
      return {
        ...inputs,
        app_signer_index: signer.index,
        app_signer_path: signer.path,
        boot_key_index: bootKey.index,
        boot_key_path: bootKey.path,
      }
    },
  }
}

type FacematchParams = {
  rootKeyLeaf: bigint
  environment: bigint
  appIdHash: bigint
  integrityAnchor: bigint
  mode: bigint
  revocationRoot: bigint
}

const facematchParamCommitment = (proofType: bigint, p: FacematchParams) =>
  poseidon2HashAsync([
    proofType,
    6n,
    p.rootKeyLeaf,
    p.environment,
    p.appIdHash,
    p.integrityAnchor,
    p.mode,
    p.revocationRoot,
  ])

/** The face match parameter commitment, six fields as the circuits compute it */
export const calculateFacematchParamCommitment = (p: FacematchParams) =>
  facematchParamCommitment(PROOF_TYPE_FACEMATCH, p)

/** The EVM face match parameter commitment: SHA-256 over the 133-byte preimage */
export function calculateFacematchEvmParamCommitment(p: FacematchParams): bigint {
  const be = (value: bigint, length: number) =>
    Uint8Array.from({ length }, (_, i) => Number((value >> BigInt(8 * (length - 1 - i))) & 0xffn))
  const preimage = concat(
    new Uint8Array([Number(PROOF_TYPE_FACEMATCH)]),
    be(130n, 2),
    be(p.rootKeyLeaf, 32),
    be(p.environment, 1),
    be(p.appIdHash, 32),
    be(p.integrityAnchor, 32),
    be(p.mode, 1),
    be(p.revocationRoot, 32),
  )
  return packBeBytesIntoField(sha256(preimage), 31)
}

export async function calculateAttestationParamCommitment(opts: {
  rootKeyType: number
  rootKey: Uint8Array
  environment: number
  appId: string
  integrityAnchor?: bigint
  mode: number
  revocationRoot?: bigint
}): Promise<bigint> {
  return facematchParamCommitment(PROOF_TYPE_ATTESTED_ID, {
    rootKeyLeaf: await packLeBytesAndHashPoseidon2(
      concat(new Uint8Array([opts.rootKeyType]), opts.rootKey),
    ),
    environment: BigInt(opts.environment),
    appIdHash: await packLeBytesAndHashPoseidon2(enc(opts.appId)),
    integrityAnchor: opts.integrityAnchor ?? 0n,
    mode: BigInt(opts.mode),
    revocationRoot: opts.revocationRoot ?? 0n,
  })
}

export type AttestationOptions = {
  dg1: Uint8Array
  portraitHash: Uint8Array
  salts: AttestedSalts
  appId?: string
  mode?: number
  digest?: Uint8Array
  digestAlgorithmOid?: string
  attestationType?: number
}

function attestedIdBaseInputs(opts: AttestationOptions) {
  const digest = opts.digest ?? calculateAttestedDigest(opts.dg1, opts.portraitHash)
  const clientData = buildClientData({
    mode: opts.mode ?? FACEMATCH_MODE_STRICT,
    digest,
    digestAlgorithmOid: opts.digestAlgorithmOid,
    attestationType: opts.attestationType,
  })
  const s = opts.salts
  return {
    clientData,
    inputs: {
      salted_dg1: {
        value: Array.from(padDg1(opts.dg1)),
        salt: `0x${s.dg1Salt.toString(16)}`,
        hash: "0x0",
      },
      expiry_date_salt: `0x${s.expiryDateSalt.toString(16)}`,
      dg2_hash_salt: `0x${s.dg2HashSalt.toString(16)}`,
      private_nullifier_salt: `0x${s.privateNullifierSalt.toString(16)}`,
      portrait_hash: Array.from(opts.portraitHash),
    },
  }
}

// AAGUID "appattest" + zeros
const AAGUID_PRODUCTION = concat(enc("appattest"), new Uint8Array(7))

export const IOS_APP_ID = "ABCDE12345.app.zkpassport.test"

/** Inputs for attested_id_ios: a synthetic App Attest attestation in the production environment */
export async function buildIosAttestedIdInputs(
  opts: AttestationOptions & {
    credentialAppId?: string
    /** When App Attest issued the credential certificate (unix seconds); now when not given */
    attestedAt?: number
  },
) {
  const attestedAt = opts.attestedAt ?? Math.floor(Date.now() / 1000)
  const appId = opts.appId ?? IOS_APP_ID
  const root = Key.p384("ios root")
  const intermediate = Key.p384("ios intermediate")
  const credential = Key.p256("ios credential")
  const { clientData, inputs } = attestedIdBaseInputs(opts)

  const credentialId = sha256(credential.publicKey)
  const coseKey = concat(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    credential.publicKey.subarray(0, 32),
    new Uint8Array([0x22, 0x58, 0x20]),
    credential.publicKey.subarray(32),
  )
  const authData = concat(
    sha256(enc(appId)),
    new Uint8Array([0x40, 0, 0, 0, 0]),
    AAGUID_PRODUCTION,
    new Uint8Array([0x00, credentialId.length]),
    credentialId,
    coseKey,
  )
  const nonce = sha256(concat(authData, await getClientDataHash(clientData)))

  const intermediateTbs = tbsCertificate({
    issuer: "Test App Attestation Root CA",
    subject: "Test App Attestation CA 1",
    signatureOid: OID_ECDSA_SHA384,
    subjectKey: intermediate,
  })
  const credentialTbs = tbsCertificate({
    issuer: "Test App Attestation CA 1",
    subject: Buffer.from(credentialId).toString("hex"),
    signatureOid: OID_ECDSA_SHA256,
    subjectKey: credential,
    notBefore: attestedAt,
    extensions: [
      extension(
        OID_APPLE_APP_ID,
        seq(
          tlv([0xbf, 0x89, 0x30], int(1)),
          tlv([0xbf, 0x89, 0x34], octets(enc(opts.credentialAppId ?? appId))),
        ),
      ),
      extension(OID_APPLE_NONCE, seq(tlv(0xa1, octets(nonce)))),
    ],
  })

  return {
    rootKey: root.publicKey,
    appId,
    environment: 1,
    // What the circuit outputs: the start of the notBefore day
    attestedDate: attestedAt - (attestedAt % 86400),
    inputs: {
      ...inputs,
      root_key: Array.from(root.publicKey),
      intermediate_key: Array.from(intermediate.publicKey),
      intermediate_tbs: pad(intermediateTbs, 500),
      intermediate_sig: Array.from(root.sign(sha384(intermediateTbs))),
      credential_tbs: pad(credentialTbs, CREDENTIAL_TBS_MAX_LEN),
      credential_sig: Array.from(intermediate.sign(sha256(credentialTbs))),
      auth_data: pad(authData, AUTH_DATA_MAX_LEN),
      client_data: pad(clientData, CLIENT_DATA_MAX_LEN),
      environment: 1,
      app_id: pad(enc(appId), APP_ID_MAX_LEN),
    },
  }
}

export const ANDROID_APP_ID = "app.zkpassport.test"
export const ANDROID_SIGNING_DIGEST = sha256(enc("signing certificate"))
export const ANDROID_BOOT_KEY = sha256(enc("verified boot key"))

export const SECURITY_LEVEL_SOFTWARE = 0
export const SECURITY_LEVEL_TRUSTED_ENVIRONMENT = 1
export const VERIFIED_BOOT_STATE_VERIFIED = 0
export const VERIFIED_BOOT_STATE_SELF_SIGNED = 1
export const VERIFIED_BOOT_STATE_UNVERIFIED = 2

export type AndroidDeviceState = {
  securityLevel?: number
  deviceLocked?: boolean
  verifiedBootState?: number
  /** The rootOfTrust goes in softwareEnforced, where the OS and not the secure chip writes it */
  rootOfTrustInSoftware?: boolean
}

const bigEndian = (value: bigint) => {
  const hex = value.toString(16)
  const bytes = Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex")
  return bytes[0] >= 0x80 ? concat(new Uint8Array([0]), bytes) : new Uint8Array(bytes)
}

function androidKeyDescription(appId: string, createdAt: number, state: AndroidDeviceState) {
  const securityLevel = state.securityLevel ?? SECURITY_LEVEL_TRUSTED_ENVIRONMENT
  const attestationApplicationId = seq(
    set(seq(octets(enc(appId)), int(1))),
    set(octets(ANDROID_SIGNING_DIGEST)),
  )
  const rootOfTrust = tlv(
    [0xbf, 0x85, 0x40],
    seq(
      octets(ANDROID_BOOT_KEY),
      tlv(0x01, new Uint8Array([(state.deviceLocked ?? true) ? 0xff : 0x00])),
      enumerated(state.verifiedBootState ?? VERIFIED_BOOT_STATE_VERIFIED),
      octets(sha256(enc("verified boot hash"))),
    ),
  )
  return seq(
    int(200),
    enumerated(securityLevel),
    int(200),
    enumerated(securityLevel),
    octets(sha256(enc("attestation challenge"))),
    octets(),
    seq(
      tlv([0xbf, 0x85, 0x3d], tlv(0x02, bigEndian(BigInt(createdAt) * 1000n))),
      ...(state.rootOfTrustInSoftware ? [rootOfTrust] : []),
      tlv([0xbf, 0x85, 0x45], octets(attestationApplicationId)),
    ),
    seq(...(state.rootOfTrustInSoftware ? [] : [rootOfTrust])),
  )
}

/**
 * Inputs for attested_id_android_rk_ecdsa_ik_count_1_ik_ecdsa_p256_sha256: a P-384 root, one P-256
 * intermediate and a key attestation credential certificate reporting a locked device that
 * booted a verified OS, unless `device` says otherwise.
 */
export async function buildAndroidAttestedIdInputs(
  opts: AttestationOptions & {
    currentDate: number
    device?: AndroidDeviceState
    // Verified boot keys the tree accepts for a user-installed OS
    acceptedBootKeys?: Uint8Array[]
    environment?: number
  },
) {
  const appId = opts.appId ?? ANDROID_APP_ID
  const root = Key.p384("android root")
  const intermediate = Key.p256("android intermediate")
  const credential = Key.p256("android credential")
  const { clientData, inputs } = attestedIdBaseInputs(opts)

  const intermediateTbs = tbsCertificate({
    issuer: "Test Key Attestation Root",
    subject: "Test Key Attestation Intermediate",
    signatureOid: OID_ECDSA_SHA384,
    subjectKey: intermediate,
  })
  const credentialTbs = tbsCertificate({
    issuer: "Test Key Attestation Intermediate",
    subject: "Android Keystore Key",
    signatureOid: OID_ECDSA_SHA256,
    subjectKey: credential,
    extensions: [
      extension(
        OID_ANDROID_KEY_ATTESTATION,
        androidKeyDescription(appId, opts.currentDate, opts.device ?? {}),
      ),
    ],
  })

  const clientDataHash = await getClientDataHash(clientData)
  const clientDataSig = credential.sign(sha256(clientDataHash))
  const environment = opts.environment ?? 1
  const signer = await androidSignerEntry(
    ANDROID_LEAF_APP_SIGNER_PRODUCTION,
    appId,
    ANDROID_SIGNING_DIGEST,
  )
  const tree = await getAndroidTree([
    signer,
    ...(opts.acceptedBootKeys ?? []).map((value) => ({
      type: ANDROID_LEAF_VERIFIED_BOOT_KEY,
      value,
    })),
  ])

  return {
    rootKey: root.publicKey,
    appId,
    environment,
    integrityAnchor: ANDROID_INTEGRITY_PUBLIC_KEY_HASH,
    revocationRoot: tree.root,
    inputs: {
      ...(await tree.inputs({
        intermediateTbs: [intermediateTbs],
        signer: await androidSignerEntry(
          environment === 1
            ? ANDROID_LEAF_APP_SIGNER_PRODUCTION
            : ANDROID_LEAF_APP_SIGNER_DEVELOPMENT,
          appId,
          ANDROID_SIGNING_DIGEST,
        ),
        bootKey: ANDROID_BOOT_KEY,
      })),
      current_date: opts.currentDate,
      ...inputs,
      root_key: Array.from(root.publicKey),
      intermediate_1_key: Array.from(intermediate.publicKey),
      intermediate_1_tbs: pad(intermediateTbs, 700),
      intermediate_1_sig: Array.from(root.sign(sha384(intermediateTbs))),
      credential_key: Array.from(credential.publicKey),
      credential_tbs: pad(credentialTbs, CREDENTIAL_TBS_MAX_LEN),
      credential_sig: Array.from(intermediate.sign(sha256(credentialTbs))),
      client_data: pad(clientData, CLIENT_DATA_MAX_LEN),
      client_data_sig: Array.from(clientDataSig),
      environment,
      app_id: pad(enc(appId), APP_ID_MAX_LEN),
    },
  }
}

export { ATTESTATION_KEY_TYPE_APPLE, ATTESTATION_KEY_TYPE_GOOGLE }
