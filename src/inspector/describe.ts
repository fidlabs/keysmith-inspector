/**
 * Turn piece, grant, delivery or presentation bytes into labelled byte ranges: what each part
 * is, where it sits, and what it says. Display only: the verdict comes from Keysmith's own
 * strict decoders.
 */
import * as Keysmith from '@filoz/keysmith'
import { encode } from 'cborg'
import { constants } from 'filecoin-encryption-envelope'
import { bytesToHex, type Hex, hexToBytes } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { type CborNode, parseCbor } from './cbor.ts'

export type Group =
  | 'structure'
  | 'protected'
  | 'header'
  | 'labels'
  | 'nonce'
  | 'ciphertext'
  | 'tag'
  | 'descriptor'
  | 'wrap'
  | 'info'

export interface Field {
  label: string
  start: number
  end: number
  depth: number
  group: Group
  value?: string
  note?: string
}

export interface PieceView {
  kind: 'piece'
  fields: Field[]
  metadata?: Keysmith.PieceMetadata
  envelopeSize: number
  chunkCount: number
  algorithm: string
}
export interface GrantView {
  kind: 'grant'
  fields: Field[]
  grant?: Keysmith.Grant & Record<string, unknown>
  strictError?: string
  aad?: Hex
  /** Set when the bytes are a delivery: the claim chain that came with the grant. */
  chain?: Keysmith.ClaimChain
}
export interface PresentationView {
  kind: 'presentation'
  fields: Field[]
  strictError?: string
  chain?: Keysmith.ClaimChain
  request?: Keysmith.ReadRequest | Keysmith.ReadScopeRequest
  /** A scope request: it names no piece, so it fetches every piece the chain reaches. */
  scope?: boolean
}
export interface UnknownView {
  kind: 'unknown'
  fields: Field[]
  reason: string
}
export type View = PieceView | GrantView | PresentationView | UnknownView

/** FEE 0.1's wire labels and algorithm ids. The package doesn't export these, so they are spelled out here. */
const HEADER = { alg: 1, iv: 5, typ: 16, chunkSize: -1, plaintextLength: -65789, appMetadata: -65792 } as const
const ALGORITHMS: Record<number, string> = {
  3: 'AES-256-GCM, whole object',
  [-65793]: 'Chunked AES-256-GCM stream',
}
const TAG_LENGTH = 16

export function show(value: CborNode['value']): string {
  if (value instanceof Uint8Array)
    return value.length > 20 ? `${bytesToHex(value.subarray(0, 16))}… (${value.length} B)` : bytesToHex(value)
  if (typeof value === 'string') return JSON.stringify(value)
  return String(value)
}

export function inspectBytes(bytes: Uint8Array): View {
  if (bytes.length === 0) return { kind: 'unknown', fields: [], reason: 'No bytes.' }
  if (looksLikeCar(bytes)) {
    return {
      kind: 'unknown',
      fields: [],
      reason:
        'This is a CAR file, such as a gateway serves for /ipfs/<cid>?format=car. An encrypted upload is a CAR holding the envelope as a file: inspect the envelope itself (encrypted.fee).',
    }
  }
  let root: CborNode
  try {
    root = parseCbor(bytes)
  } catch (err) {
    return { kind: 'unknown', fields: [], reason: `Not CBOR that this inspector reads: ${(err as Error).message}.` }
  }
  if (root.major === 6 && (root.tag === 16 || root.tag === 96)) return describePiece(bytes, root)
  if (root.major === 5) return describeGrant(bytes, root)
  if (root.major === 4) return describeArray(bytes, root)
  return {
    kind: 'unknown',
    fields: [field('CBOR item', root, 0, 'structure')],
    reason:
      'Neither a FEE envelope (CBOR tag 16 or 96), a Keysmith grant (a CBOR map), nor a delivery or presentation (an array).',
  }
}

/**
 * The FEE envelope inside a CAR: an encrypted upload as filecoin-pin stores it and a gateway serves it
 * (a UnixFS file, encrypted.fee). Returns the first block that starts with a FEE tag, or null.
 */
export function envelopeInCar(bytes: Uint8Array): { bytes: Uint8Array; offset: number; block: number } | null {
  if (!looksLikeCar(bytes)) return null
  let at = 0
  const varint = () => {
    let value = 0
    for (let shift = 0; ; shift += 7) {
      const byte = bytes[at++]
      if (byte === undefined) throw new Error('truncated')
      value += (byte & 0x7f) * 2 ** shift
      if ((byte & 0x80) === 0) return value
    }
  }
  try {
    const header = varint()
    at += header
    for (let block = 1; at < bytes.length; block++) {
      const length = varint()
      const end = at + length
      if (end > bytes.length) return null
      // The block's CID: v0 is a bare sha2-256 multihash; v1 is version, codec, then the multihash.
      if (bytes[at] === 0x12 && bytes[at + 1] === 0x20) at += 34
      else {
        varint() // version
        varint() // codec
        varint() // multihash code
        const digest = varint() // read before adding: `at += varint()` would add to the old `at`
        at += digest
      }
      const data = bytes.subarray(at, end)
      if ((data[0] === 0xd8 && data[1] === 96) || data[0] === 0xd0) return { bytes: data, offset: at, block }
      at = end
    }
  } catch {
    // a truncated or malformed CAR: no envelope found
  }
  return null
}

/** A CARv1 starts with a varint length, then a CBOR map holding `version` and `roots`. */
function looksLikeCar(bytes: Uint8Array): boolean {
  let at = 0
  let length = 0
  for (let shift = 0; at < bytes.length && at < 5; shift += 7) {
    const byte = bytes[at++] as number
    length |= (byte & 0x7f) << shift
    if ((byte & 0x80) === 0) break
  }
  if (length < 2 || at + length > bytes.length) return false
  try {
    const header = parseCbor(bytes, at)
    return (
      header.major === 5 && (header.entries ?? []).some(([key]) => key.value === 'version' || key.value === 'roots')
    )
  } catch {
    return false
  }
}

const field = (
  label: string,
  node: { start: number; end: number },
  depth: number,
  group: Group,
  value?: string,
  note?: string
): Field => ({
  label,
  start: node.start,
  end: node.end,
  depth,
  group,
  value,
  note,
})

function describePiece(bytes: Uint8Array, root: CborNode): PieceView | UnknownView {
  const fields: Field[] = []
  const array = root.items?.[0]
  if (!array?.items || array.items.length < 3)
    return { kind: 'unknown', fields: [], reason: 'A COSE tag, but not a COSE_Encrypt structure.' }
  const [protectedNode, unprotected, slot] = array.items
  fields.push(
    field(
      `CBOR tag ${root.tag}`,
      { start: root.start, end: root.head },
      0,
      'structure',
      root.tag === 16 ? 'COSE_Encrypt0' : 'COSE_Encrypt',
      'a COSE encrypted object (RFC 9052)'
    )
  )
  fields.push(
    field(
      `array of ${array.items.length}`,
      { start: array.start, end: array.head },
      0,
      'structure',
      undefined,
      '[protected, unprotected, ciphertext]'
    )
  )

  let algorithm = 'unknown'
  let chunkSize = 0
  let metadata: Keysmith.PieceMetadata | undefined
  // FEE 0.1 puts every header in the protected map: all of it, Keysmith's labels too, is authenticated.
  fields.push(
    field(
      'protected header',
      protectedNode,
      1,
      'protected',
      `${protectedNode.end - protectedNode.head} B`,
      'authenticated by every chunk tag'
    )
  )
  try {
    const inner = parseCbor(bytes, protectedNode.head)
    for (const [key, value] of inner.entries ?? []) {
      const range = { start: key.start, end: value.end }
      if (key.value === HEADER.alg) {
        algorithm = ALGORITHMS[Number(value.value)] ?? `algorithm ${value.value}`
        fields.push(field('alg (1)', range, 2, 'protected', String(value.value), algorithm))
      } else if (key.value === HEADER.iv) {
        fields.push(
          field(
            'base nonce (5)',
            range,
            2,
            'nonce',
            show(value.value),
            'each chunk adds its index and a last-chunk flag'
          )
        )
      } else if (key.value === HEADER.typ) {
        fields.push(
          field(
            'typ (16)',
            range,
            2,
            'protected',
            show(value.value),
            value.value === constants.ENVELOPE_TYPE ? 'a Filecoin encryption envelope' : 'an unexpected type'
          )
        )
      } else if (key.value === HEADER.chunkSize) {
        chunkSize = Number(value.value)
        fields.push(field('chunk_size (−1)', range, 2, 'header', `${chunkSize} B`, 'plaintext per chunk'))
      } else if (key.value === HEADER.plaintextLength) {
        fields.push(
          field(
            'plaintext_length (−65789)',
            range,
            2,
            'header',
            `${value.value} B`,
            'committed: a different length fails'
          )
        )
      } else if (key.value === HEADER.appMetadata) {
        fields.push(
          field(
            'app_metadata (−65792)',
            { start: key.start, end: value.head },
            2,
            'labels',
            `${value.entries?.length ?? 0} labels`,
            "Keysmith's labels: readable by anyone, authenticated by the tags"
          )
        )
        const labels: Record<string, unknown> = {}
        for (const [name, entry] of value.entries ?? []) {
          labels[String(name.value)] = entry.value
          fields.push(
            field(
              String(name.value),
              { start: name.start, end: entry.end },
              3,
              'labels',
              show(entry.value),
              LABEL_NOTES[String(name.value)]
            )
          )
        }
        if (labels['foc/gkid']) metadata = labels as unknown as Keysmith.PieceMetadata
      } else fields.push(field(`label ${key.value}`, range, 2, 'protected', show(value.value)))
    }
  } catch {
    // an empty or odd protected header: the bytes still show
  }
  const unprotectedCount = unprotected.entries?.length ?? 0
  fields.push(
    field(
      'unprotected header',
      unprotected,
      1,
      'header',
      `${unprotectedCount} entries`,
      unprotectedCount === 0 ? 'empty: nothing here goes unauthenticated' : 'not authenticated by the tags'
    )
  )
  fields.push(
    field(
      'ciphertext slot',
      slot,
      1,
      'structure',
      show(slot.value),
      'null: the ciphertext is detached and follows the envelope'
    )
  )

  // The ciphertext: one run per chunk, each ending in its 16-byte tag. No header counts them: the size does.
  const envelopeSize = root.end
  const chunkCount =
    chunkSize > 0 ? Math.max(1, Math.ceil((bytes.length - envelopeSize) / (chunkSize + TAG_LENGTH))) : 1
  let at = envelopeSize
  for (let i = 0; i < chunkCount && at < bytes.length; i++) {
    const length = chunkSize > 0 && i < chunkCount - 1 ? chunkSize : bytes.length - at - TAG_LENGTH
    const name = chunkCount > 1 ? `chunk ${i}` : 'ciphertext'
    fields.push(field(name, { start: at, end: at + length }, 0, 'ciphertext', `${length} B`, 'AES-256-GCM output'))
    fields.push(
      field(
        `${name} tag`,
        { start: at + length, end: at + length + TAG_LENGTH },
        0,
        'tag',
        `${TAG_LENGTH} B`,
        'proves this chunk and the whole protected header are unaltered'
      )
    )
    at += length + TAG_LENGTH
  }
  return { kind: 'piece', fields, metadata, envelopeSize, chunkCount, algorithm }
}

const LABEL_NOTES: Record<string, string> = {
  'foc/v': 'Keysmith envelope format',
  'foc/own': 'the group key owner; a gating provider serves the piece only to their grant chains',
  'foc/gkid': 'the group key this piece belongs to',
  'foc/group': 'the group path; Grants for that group and the groups above it can read it',
  'foc/salt': "16 random bytes; the piece's key is derived from it",
}

const GRANT_FIELDS: Record<number, { label: string; group: Group; note: string }> = {
  0: { label: 'v (0)', group: 'descriptor', note: 'version 2, which implies ECDH-ES + AES-256-GCM over secp256k1' },
  1: { label: 'node (1)', group: 'descriptor', note: 'what this grant unlocks' },
  2: { label: 'owner (2)', group: 'descriptor', note: 'the wallet that roots the group key' },
  3: { label: 'groupKeyId (3)', group: 'descriptor', note: 'the group key id' },
  4: {
    label: 'epk (4)',
    group: 'wrap',
    note: 'a one-time public key; with the recipient key it gives the wrapping key',
  },
  5: { label: 'iv (5)', group: 'nonce', note: 'AES-GCM nonce' },
  6: { label: 'ct (6)', group: 'wrap', note: 'the wrapped node key, then its tag' },
}

function describeGrant(bytes: Uint8Array, root: CborNode): GrantView {
  const fields = grantFields(root, 0)
  if (root.end < bytes.length)
    fields.push(
      field(
        'trailing bytes',
        { start: root.end, end: bytes.length },
        0,
        'info',
        `${bytes.length - root.end} B`,
        'not part of a grant'
      )
    )
  try {
    const grant = Keysmith.decodeGrant(bytes)
    return { kind: 'grant', fields, grant: grant as GrantView['grant'], aad: aadOf(grant) }
  } catch (err) {
    return { kind: 'grant', fields, strictError: (err as Error).message }
  }
}

const aadOf = (grant: Keysmith.Grant): Hex =>
  bytesToHex(encode([grant.v, grant.node, hexToBytes(grant.owner), hexToBytes(grant.groupKeyId)]))

function grantFields(root: CborNode, depth: number): Field[] {
  const fields: Field[] = [
    field(
      `map of ${root.entries?.length ?? 0}`,
      { start: root.start, end: root.head },
      depth,
      'structure',
      'Keysmith grant'
    ),
  ]
  for (const [key, value] of root.entries ?? []) {
    const range = { start: key.start, end: value.end }
    const known = typeof key.value === 'number' ? GRANT_FIELDS[key.value] : undefined
    if (key.value === 6 && value.value instanceof Uint8Array && value.value.length === 48) {
      fields.push(
        field(known?.label ?? 'ct', { start: key.start, end: value.head }, depth + 1, 'wrap', '48 B', known?.note)
      )
      fields.push(
        field(
          'wrapped node key',
          { start: value.head, end: value.head + 32 },
          depth + 2,
          'wrap',
          '32 B',
          'only the recipient can unwrap it'
        )
      )
      fields.push(
        field(
          'tag',
          { start: value.head + 32, end: value.end },
          depth + 2,
          'tag',
          '16 B',
          'proves the key and the descriptor are unaltered'
        )
      )
    } else if (known) fields.push(field(known.label, range, depth + 1, known.group, show(value.value), known.note))
    else
      fields.push(
        field(String(key.value), range, depth + 1, 'info', show(value.value), 'informational, not authenticated')
      )
  }
  return fields
}

const LINK_FIELDS: Record<number, { label: string; group: Group; note: string }> = {
  0: { label: 'v (0)', group: 'descriptor', note: 'claim format version 2' },
  1: { label: 'node (1)', group: 'descriptor', note: 'what the bearer may fetch' },
  2: { label: 'owner (2)', group: 'descriptor', note: 'the group key owner (root only)' },
  3: { label: 'groupKeyId (3)', group: 'descriptor', note: 'the group key id (root only)' },
  4: { label: 'bearer (4)', group: 'descriptor', note: 'who may present this link, and sign the next' },
  5: { label: 'maxDepth (5)', group: 'descriptor', note: 'how many more links the bearer may add' },
  6: { label: 'chainId (6)', group: 'descriptor', note: 'the network the claims are for (root only)' },
  7: {
    label: 'keyCommitment (7)',
    group: 'header',
    note: 'commitment to the node key: the bearer checks what it unwraps against it',
  },
  8: {
    label: 'sig (8)',
    group: 'tag',
    note: "EIP-712 ReadGrant signature: the owner's on the root, the previous bearer's after",
  },
  9: { label: 'pieceCid (9)', group: 'info', note: "where a piece link's piece lives: a locator, not signed" },
  10: {
    label: 'groupKeyCommitment (10)',
    group: 'header',
    note: "the data set's foc/kc, without its v2. prefix (root only)",
  },
  11: { label: 'expires (11)', group: 'header', note: 'the whole chain stops working for fetching then (root only)' },
}

const REQUEST_FIELDS: Record<number, { label: string; group: Group; note: string }> = {
  0: { label: 'pieceCid (0)', group: 'descriptor', note: 'the one piece this request may fetch, from any provider' },
  1: { label: 'expires (1)', group: 'header', note: 'at most 300 s ahead: a header lifted from a log goes stale' },
  2: { label: 'sig (2)', group: 'tag', note: "EIP-712 ReadRequest signature by the chain's final bearer" },
}

const iso = (seconds: unknown) => {
  const date = new Date(Number(seconds) * 1000)
  return Number.isNaN(date.getTime()) ? 'not a valid time' : date.toISOString()
}

/** The claim chain: one entry per link, root first. */
function chainFields(chain: CborNode): Field[] {
  const fields: Field[] = [
    field(
      `chain of ${chain.items?.length ?? 0}`,
      { start: chain.start, end: chain.head },
      1,
      'structure',
      undefined,
      'root first; a gating provider checks it on every request'
    ),
  ]
  for (const [i, link] of (chain.items ?? []).entries()) {
    fields.push(
      field(
        `link ${i}`,
        { start: link.start, end: link.head },
        2,
        'structure',
        `${link.end - link.start} B`,
        i === 0 ? "signed by the owner's wallet" : `signed by link ${i - 1}'s bearer`
      )
    )
    for (const [key, value] of link.entries ?? []) {
      const known = typeof key.value === 'number' ? LINK_FIELDS[key.value] : undefined
      const shown = key.value === 11 ? `${value.value} (${iso(value.value)})` : show(value.value)
      fields.push(
        field(
          known?.label ?? String(key.value),
          { start: key.start, end: value.end },
          3,
          known?.group ?? 'info',
          shown,
          known?.note ?? 'unknown field'
        )
      )
    }
  }
  return fields
}

/** `[2, chain, grant bytes]` is a delivery; `[2, chain, request map]` is a presentation. */
function describeArray(bytes: Uint8Array, root: CborNode): GrantView | PresentationView | UnknownView {
  const [version, chain, third] = root.items ?? []
  if (root.items?.length === 3 && version?.value === 1 && chain?.major === 4) {
    return {
      kind: 'unknown',
      fields: [field('CBOR array', root, 0, 'structure')],
      reason:
        'A keysmith 0.1.0 (format 1) delivery or presentation. This inspector reads format 2 (keysmith 0.2.0 and later) only, as Curio and filecoin-pin now do.',
    }
  }
  if (root.items?.length !== 3 || version?.value !== 2 || chain?.major !== 4 || third == null) {
    return {
      kind: 'unknown',
      fields: [field('CBOR array', root, 0, 'structure')],
      reason:
        'An array, but not a Keysmith delivery [2, claim chain, grant] or presentation [2, claim chain, request].',
    }
  }
  const head = [
    field(
      'array of 3',
      { start: root.start, end: root.head },
      0,
      'structure',
      third.major === 2 ? 'Keysmith delivery' : 'Keysmith presentation',
      third.major === 2
        ? '[version, claim chain, grant]: the key and the right to fetch'
        : '[version, claim chain, request]: what a gating provider checks'
    ),
    field('version', version, 1, 'structure', '2'),
    ...chainFields(chain),
  ]
  if (third.major === 2) {
    const fields = [
      ...head,
      field(
        'grant',
        { start: third.start, end: third.head },
        1,
        'structure',
        `${third.end - third.head} B`,
        'a Keysmith v2 grant, as bytes: the node key wrapped to the bearer'
      ),
    ]
    try {
      fields.push(...grantFields(parseCbor(bytes, third.head), 2))
    } catch {
      // unreadable grant bytes: the strict decode below says why
    }
    try {
      const { chain: claims, grant } = Keysmith.decodeDelivery(bytes)
      return { kind: 'grant', fields, grant: grant as GrantView['grant'], aad: aadOf(grant), chain: claims }
    } catch (err) {
      return { kind: 'grant', fields, strictError: (err as Error).message }
    }
  }
  if (third.major === 5) {
    const scope = !third.entries?.some(([key]) => key.value === 0)
    const fields = [
      ...head,
      field(
        `request, map of ${third.entries?.length ?? 0}`,
        { start: third.start, end: third.head },
        1,
        'structure',
        scope ? 'scope request' : undefined,
        scope
          ? 'no pieceCid (0): it fetches every piece the chain reaches, for whoever holds it, until it expires'
          : 'signed by the final bearer'
      ),
    ]
    for (const [key, value] of third.entries ?? []) {
      const known = typeof key.value === 'number' ? REQUEST_FIELDS[key.value] : undefined
      const shown = key.value === 1 ? `${value.value} (${iso(value.value)})` : show(value.value)
      fields.push(
        field(
          known?.label ?? String(key.value),
          { start: key.start, end: value.end },
          2,
          known?.group ?? 'info',
          shown,
          scope && key.value === 2
            ? "EIP-712 ReadScopeRequest signature by the chain's final bearer, over the final link's ReadGrant hash: it holds for this chain only"
            : (known?.note ?? 'unknown field')
        )
      )
    }
    try {
      const decoded = Keysmith.decodePresentation(bytes)
      return {
        kind: 'presentation',
        fields,
        scope,
        chain: decoded.chain,
        request: decoded.request,
      }
    } catch (err) {
      return { kind: 'presentation', fields, scope, strictError: (err as Error).message }
    }
  }
  return {
    kind: 'unknown',
    fields: [field('CBOR array', root, 0, 'structure')],
    reason: 'An array with a claim chain, but its third item is neither grant bytes nor a request map.',
  }
}

/**
 * Danger mode: open a delivery (`chained`) or a bare grant with `privateKey`, giving the unwrapped key and the node it
 * is for. A delivery is verified with keysmith's `openDelivery`, except a chain that narrows a group to a piece (a
 * session key's share of a private upload): keysmith verifies that only with the piece's labels, which are inside the
 * piece. That one is opened unverified (`unverified: true`), checking only that the key is its bearer; the provider's
 * gate verifies the chain when it is presented.
 */
export async function openWithKey(
  privateKey: Hex,
  bytes: Uint8Array,
  chained: boolean
): Promise<{ key: Uint8Array; node: string; unverified?: boolean }> {
  if (!chained)
    return {
      key: await Keysmith.unwrapWith(privateKey, Keysmith.decodeGrant(bytes)),
      node: Keysmith.decodeGrant(bytes).node,
    }
  try {
    const { key, claim } = await Keysmith.openDelivery(privateKey, bytes)
    return { key, node: claim.node }
  } catch (err) {
    if ((err as Keysmith.KeysmithError).code !== 'needs-piece-labels') throw err
  }
  const { chain, grant } = Keysmith.decodeDelivery(bytes)
  const final = chain.links.at(-1)
  if (final?.bearer.toLowerCase() !== privateKeyToAccount(privateKey).address.toLowerCase()) {
    throw new Error('This delivery is for another bearer')
  }
  return { key: await Keysmith.unwrapWith(privateKey, grant), node: final.node, unverified: true }
}
