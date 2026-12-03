import { sha256 } from "@noble/hashes/sha2.js"
import { packBeBytesIntoFields } from "@zkpassport/utils"
import { poseidon2HashAsync } from "@zkpassport/poseidon2"

// The address proof's statement and committed inputs, written here apart from @zkpassport/utils
// so the circuits are checked against a second implementation

const PROOF_TYPE_ADDRESS = 12
const COMMITTED_INPUTS_LENGTH = 2048
const ADDRESS_LENGTH = 256
const DG1_LENGTH = 95

export const ADDRESS_CORE = 1
export const ADDRESS_DISCLOSE = 2
export const ADDRESS_COUNTRY_INCLUSION = 3
export const ADDRESS_COUNTRY_EXCLUSION = 4
export const ADDRESS_LOCATION = 5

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

/** SHA-256 of address length (2), padded address (256), country (3), padded DG1 (95), reading (21) */
export function addressStatementDigest(opts: {
  address: Uint8Array
  country?: string
  dg1: Uint8Array | number[]
  location?: Uint8Array
}): Uint8Array {
  return sha256(
    new Uint8Array([
      opts.address.length >> 8,
      opts.address.length & 0xff,
      ...pad(opts.address, ADDRESS_LENGTH),
      ...pad(opts.country ? new TextEncoder().encode(opts.country) : [], 3),
      ...pad(opts.dg1, DG1_LENGTH),
      ...pad(opts.location ?? [], 21),
    ]),
  )
}

export type AddressRequest = {
  disclose: boolean
  countryInclusion?: string[]
  countryExclusion?: string[]
}

/** The request as the circuit takes it: flags and zero-padded 600-byte lists */
export function addressRequestInput(request: AddressRequest) {
  const list = (codes?: string[]) =>
    Array.from(pad(new TextEncoder().encode((codes ?? []).join("")), 600))
  return {
    disclose: request.disclose,
    include_countries: request.countryInclusion !== undefined,
    country_inclusion: list(request.countryInclusion),
    exclude_countries: request.countryExclusion !== undefined,
    country_exclusion: list(
      request.countryExclusion ? [...request.countryExclusion].sort() : undefined,
    ),
  }
}

/**
 * The committed inputs: the core, then each requested sub-record and, for a self-declared address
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
  request: AddressRequest
  location?: Uint8Array
}): Uint8Array {
  const record = (tag: number, value: Uint8Array) =>
    new Uint8Array([tag, value.length >> 8, value.length & 0xff, ...value])
  const { anchors, request } = opts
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
  const input = addressRequestInput(request)
  const records = [
    record(ADDRESS_CORE, core),
    ...(request.disclose ? [record(ADDRESS_DISCLOSE, pad(opts.address, ADDRESS_LENGTH))] : []),
    ...(input.include_countries
      ? [record(ADDRESS_COUNTRY_INCLUSION, Uint8Array.from(input.country_inclusion))]
      : []),
    ...(input.exclude_countries
      ? [record(ADDRESS_COUNTRY_EXCLUSION, Uint8Array.from(input.country_exclusion))]
      : []),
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
  const hash = sha256(new Uint8Array([PROOF_TYPE_ADDRESS, 0x08, 0x00, ...committedInputs]))
  return BigInt("0x" + Buffer.from(hash.subarray(0, 31)).toString("hex"))
}
