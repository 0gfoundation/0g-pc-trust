// How a record's digest and id are worked out (contracts/README.md, "Records"),
// the same as contracts/ops/sync.sh does. Pure: runs at build time (Node) and in
// the browser alike.
import {
  encodeAbiParameters,
  hexToBytes,
  hexToString,
  keccak256,
  sha256,
  stringToHex,
  type Hex,
} from 'viem'

export const KINDS = ['GATEWAY', 'OS_IMAGE', 'PROVIDER_COMPOSE', 'PROVIDER_OS_IMAGE'] as const
export type KindName = (typeof KINDS)[number]

export function kindName(kind: number): string {
  return KINDS[kind] ?? `kind ${kind}`
}

/** What each kind is called on the page. */
export const KIND_LABEL: Record<KindName, string> = {
  GATEWAY: 'Gateway code',
  OS_IMAGE: 'OS image',
  PROVIDER_COMPOSE: 'Provider code',
  PROVIDER_OS_IMAGE: 'Provider OS image',
}

export function kindLabel(kind: number): string {
  const n = KINDS[kind]
  return n ? KIND_LABEL[n] : `kind ${kind}`
}

export function kindOf(name: string): number {
  const k = (KINDS as readonly string[]).indexOf(name)
  if (k < 0) throw new Error(`unknown kind ${name}`)
  return k
}

/** The only platform today: "dstack", right-padded to 32 bytes. */
export const DSTACK: Hex = stringToHex('dstack', { size: 32 })

export function platformName(platform: Hex): string {
  return hexToString(platform, { size: 32 }).replace(/\0+$/, '')
}

/** OS_IMAGE and PROVIDER_OS_IMAGE: an OS image, by its measurements. */
export function isOSKind(kind: number): boolean {
  return kind === 1 || kind === 3
}

/**
 * A record's digest, from the bytes of its file. GATEWAY and PROVIDER_COMPOSE:
 * SHA-256 of the file (an app-compose.json). OS_IMAGE and PROVIDER_OS_IMAGE:
 * SHA-256 of MRTD ‖ RTMR1 ‖ RTMR2, from the file's mrtd, rtmr1 and rtmr2 (48 bytes each).
 */
export function digestOf(kind: number, bytes: Uint8Array): Hex {
  if (kind === 0 || kind === 2) return sha256(bytes)
  if (isOSKind(kind)) {
    const j = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
    const parts = [j.mrtd, j.rtmr1, j.rtmr2]
    for (const p of parts) {
      if (typeof p !== 'string' || !/^[0-9a-f]{96}$/.test(p)) {
        throw new Error('mrtd, rtmr1 and rtmr2 must each be 96 lowercase hex digits')
      }
    }
    return sha256(hexToBytes(`0x${parts.join('')}`))
  }
  throw new Error(`no digest rule for kind ${kind}`)
}

/** A record's scope: empty, or the provider's address for a PROVIDER_COMPOSE. */
export function scopeOf(provider?: string): Hex {
  if (!provider) return '0x'
  return encodeAbiParameters([{ type: 'address' }], [provider as Hex])
}

/** keccak256(abi.encode(kind, platform, digest, keccak256(scope))), as recordId(). */
export function recordId(kind: number, platform: Hex, digest: Hex, scope: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'uint8' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }],
      [kind, platform, digest, keccak256(scope)],
    ),
  )
}

/**
 * The raw URL of a contentURI that names a file at a commit
 * (https://github.com/O/R/blob/<40-hex commit>/path), which is immutable; null for
 * anything else, whose bytes could change after the record was published.
 */
export function rawContentURL(contentURI: string): string | null {
  const m = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\/blob\/([0-9a-f]{40})\/(.+)$/.exec(contentURI)
  if (!m) return null
  return `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}/${m[4]}`
}

/** A record's lifecycle blocks, as getRecord() returns them (0: not set). */
export interface Lifecycle {
  eff: bigint
  ret: bigint
  rev: bigint
  compromisedFrom: bigint
}

export type StateKey = 'compromised' | 'revoked' | 'retired' | 'timelock' | 'in-force'

/**
 * Where a record stands at block `head`. The worst wins: compromised (revoked,
 * and distrusted back to a block), revoked (distrusted from then on), retired (a
 * routine end: what it approved stays good up to then), in its timelock (not in
 * force until eff), else in force.
 */
export function stateOf(r: Lifecycle, head: bigint): { key: StateKey; block: bigint } {
  if (r.compromisedFrom !== 0n) return { key: 'compromised', block: r.compromisedFrom }
  if (r.rev !== 0n) return { key: 'revoked', block: r.rev }
  if (r.ret !== 0n) return { key: 'retired', block: r.ret }
  if (r.eff > head) return { key: 'timelock', block: r.eff }
  return { key: 'in-force', block: r.eff }
}

/**
 * Splits records into those a reader needs in front of them and those kept behind a
 * toggle. Retired and revoked records only accumulate (every upgrade retires one); a
 * compromised one stays in front, because it reaches back over certificates already
 * issued. Order is kept.
 */
export function foldRecords<T extends Lifecycle>(records: T[], head: bigint): { shown: T[]; folded: T[] } {
  const shown: T[] = []
  const folded: T[] = []
  for (const r of records) {
    const k = stateOf(r, head).key
    ;(k === 'retired' || k === 'revoked' ? folded : shown).push(r)
  }
  return { shown, folded }
}

/** How many events the activity table shows before "Show all". */
export const ACTIVITY_LIMIT = 20

/** A group of records the page shows together: one kind, and for a provider's code, one provider. */
export interface RecordGroup<T> {
  key: string
  kind: number
  /** PROVIDER_COMPOSE: the provider's address, from the record's scope. */
  provider?: Hex
  shown: T[]
  folded: T[]
}

/** The order kinds are shown in: GATEWAY, OS_IMAGE, PROVIDER_OS_IMAGE, PROVIDER_COMPOSE; unknown kinds last. */
const GROUP_ORDER = [0, 1, 3, 2]

/** The provider a PROVIDER_COMPOSE scope names: its ABI-encoded address. */
export function providerOf(scope?: Hex): Hex | undefined {
  return scope && /^0x[0-9a-f]{64}$/i.test(scope) ? (`0x${scope.slice(26)}` as Hex) : undefined
}

/**
 * Records by what they approve: our side (the gateway's code, the OS image), then the
 * providers' (their OS image, each provider's code), so the versions of one thing sit
 * together however publishing interleaved them.
 * In each group the newest comes first, and retired or revoked ones fold (foldRecords).
 */
export function groupRecords<T extends Lifecycle & { kind: number; scope?: Hex; scopeHash: Hex }>(records: T[], head: bigint): RecordGroup<T>[] {
  const byKey = new Map<string, { kind: number; provider?: Hex; items: T[] }>()
  for (const r of records) {
    const provider = r.kind === 2 ? providerOf(r.scope) : undefined
    const key = r.kind === 2 ? `2:${(provider ?? r.scopeHash).toLowerCase()}` : String(r.kind)
    const g = byKey.get(key) ?? { kind: r.kind, provider, items: [] }
    g.items.push(r)
    byKey.set(key, g)
  }
  const rank = (kind: number) => {
    const i = GROUP_ORDER.indexOf(kind)
    return i < 0 ? GROUP_ORDER.length + kind : i
  }
  const newest = (g: { items: T[] }) => g.items.reduce((m, r) => (r.eff > m ? r.eff : m), 0n)
  return [...byKey.entries()]
    .sort(([, a], [, b]) => rank(a.kind) - rank(b.kind) || (newest(b) > newest(a) ? 1 : newest(b) < newest(a) ? -1 : 0))
    .map(([key, g]) => {
      const sorted = [...g.items].sort((a, b) => (a.eff === b.eff ? 0 : a.eff > b.eff ? -1 : 1))
      return { key, kind: g.kind, provider: g.provider, ...foldRecords(sorted, head) }
    })
}
