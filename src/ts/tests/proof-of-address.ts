import { sha256 } from "@noble/hashes/sha2.js"
import { packBeBytesIntoFields } from "@zkpassport/utils"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"

// The address proof's statement and committed inputs, written here apart from @zkpassport/utils
// so the circuits are checked against a second implementation

const PROOF_TYPE_ADDRESS = 12
const COMMITTED_INPUTS_LENGTH = 509
const ADDRESS_LENGTH = 256
const DG1_LENGTH = 95

export const ADDRESS_CORE = 1
export const ADDRESS_DISCLOSE = 2
export const ADDRESS_LOCATION = 3

const pad = (bytes: Uint8Array | number[], length: number) => {
  const out = new Uint8Array(length)
  out.set(bytes)
  return out
}

const be = (n: bigint, length: number) =>
  Uint8Array.from(Buffer.from(n.toString(16).padStart(length * 2, "0"), "hex"))

/** A canonical address: version byte 1, then the text in UTF-8 */
export function canonicalAddress(text: string): Uint8Array {
  return new Uint8Array([1, ...new TextEncoder().encode(text.normalize("NFC"))])
}

/** SHA-256 of address length (2), padded address (256), padded DG1 (95), reading (21) */
export function addressStatementDigest(opts: {
  address: Uint8Array
  dg1: Uint8Array | number[]
  location?: Uint8Array
}): Uint8Array {
  return sha256(
    new Uint8Array([
      opts.address.length >> 8,
      opts.address.length & 0xff,
      ...pad(opts.address, ADDRESS_LENGTH),
      ...pad(opts.dg1, DG1_LENGTH),
      ...pad(opts.location ?? [], 21),
    ]),
  )
}

/**
 * The committed inputs: the core, then the address if disclosed and, for a self-declared address
 * (methods 300-399), its location reading, in tag order, then zeros
 */
export function addressCommittedInputs(opts: {
  verificationMethod: number
  holderLink: number
  anchors: {
    rootKeyLeaf: bigint
    environment: number
    appIdHash: bigint
    integrityAnchor?: bigint
    revocationRoot?: bigint
  }
  address: Uint8Array
  disclose: boolean
  location?: Uint8Array
}): Uint8Array {
  const record = (tag: number, value: Uint8Array) =>
    new Uint8Array([tag, value.length >> 8, value.length & 0xff, ...value])

  const { anchors } = opts
  const core = new Uint8Array([
    opts.verificationMethod >> 8,
    opts.verificationMethod & 0xff,
    opts.holderLink,
    ...be(anchors.rootKeyLeaf, 32),
    anchors.environment,
    ...be(anchors.appIdHash, 32),
    ...be(anchors.integrityAnchor ?? 0n, 32),
    ...be(anchors.revocationRoot ?? 0n, 32),
  ])

  const records = [
    record(ADDRESS_CORE, core),
    ...(opts.disclose ? [record(ADDRESS_DISCLOSE, pad(opts.address, ADDRESS_LENGTH))] : []),
    ...(opts.verificationMethod >= 300 && opts.verificationMethod < 400
      ? [record(ADDRESS_LOCATION, pad(opts.location ?? [], 21))]
      : []),
  ]

  const out = new Uint8Array(COMMITTED_INPUTS_LENGTH)
  let offset = 0
  for (const r of records) {
    out.set(r, offset)
    offset += r.length
  }

  return out
}

export async function addressParamCommitment(committedInputs: Uint8Array): Promise<bigint> {
  const fields = packBeBytesIntoFields(committedInputs, 31).map((x) => BigInt(x))
  return poseidon2HashAsync([BigInt(PROOF_TYPE_ADDRESS), BigInt(fields.length), ...fields])
}

export function addressEvmParamCommitment(committedInputs: Uint8Array): bigint {
  const hash = sha256(new Uint8Array([PROOF_TYPE_ADDRESS, 0x01, 0xfd, ...committedInputs]))
  return BigInt("0x" + Buffer.from(hash.subarray(0, 31)).toString("hex"))
}
