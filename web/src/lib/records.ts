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

export const KINDS = ['GATEWAY', 'OS_IMAGE', 'PROVIDER_COMPOSE', 'PROVIDER_OS_IMAGE', 'PROVIDER_TEETLS_COMPOSE', 'PROVIDER_TOOL_COMPOSE'] as const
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
  PROVIDER_TEETLS_COMPOSE: 'TeeTLS provider code',
  PROVIDER_TOOL_COMPOSE: 'Tool provider code',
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

/** GATEWAY, PROVIDER_COMPOSE, PROVIDER_TEETLS_COMPOSE and PROVIDER_TOOL_COMPOSE: a deployment, by its app-compose.json. */
export function isCodeKind(kind: number): boolean {
  return kind === 0 || kind === 2 || kind === 4 || kind === 5
}

/**
 * A record's digest, from the bytes of its file. A deployment (isCodeKind): SHA-256 of
 * the file (an app-compose.json). An OS image (isOSKind): SHA-256 of MRTD ‖ RTMR1 ‖
 * RTMR2, from the file's mrtd, rtmr1 and rtmr2 (48 bytes each).
 */
export function digestOf(kind: number, bytes: Uint8Array): Hex {
  if (isCodeKind(kind)) return sha256(bytes)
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

/** The records of one kind, which the page shows together. */
export interface RecordGroup<T> {
  key: string
  kind: number
  shown: T[]
  folded: T[]
}

/** The records of one side: ours (the gateway's), or the providers'. */
export interface RecordSection<T> {
  title: string
  groups: RecordGroup<T>[]
}

/** Whose records each kind is, and the order they are shown in. */
const SECTIONS = [
  { title: 'Gateway', kinds: [0, 1] },
  { title: 'Provider', kinds: [3, 2, 4, 5] },
]

/** What each kind is called under its section's heading, which already says whose it is. */
export function kindInSection(kind: number): string {
  if (isOSKind(kind)) return 'OS image'
  if (kind === 4) return 'TeeTLS code'
  if (kind === 5) return 'Tool code'
  return isCodeKind(kind) ? 'Code' : kindLabel(kind)
}

/** The provider a PROVIDER_COMPOSE scope names: its ABI-encoded address. */
export function providerOf(scope?: Hex): Hex | undefined {
  return scope && /^0x[0-9a-f]{64}$/i.test(scope) ? (`0x${scope.slice(26)}` as Hex) : undefined
}

/** An address short enough for a table cell: its first and last four digits. */
export const shortAddress = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`

const newestFirst = (a: Lifecycle, b: Lifecycle) => (a.eff === b.eff ? 0 : a.eff > b.eff ? -1 : 1)

/** Items by key, in the order each key first appears. */
function byKey<T>(items: T[], key: (x: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>()
  for (const x of items) {
    const k = key(x)
    const g = out.get(k)
    if (g) g.push(x)
    else out.set(k, [x])
  }
  return out
}

/**
 * Records by what they approve: our side (the gateway's code, the OS image), then the
 * providers' (their OS image, their code, the TeeTLS lines' code, the tool machines'
 * code), so the versions of one thing sit together however publishing interleaved them;
 * a kind this page does not know comes last.
 * In each group the newest comes first, and retired or revoked ones fold (foldRecords).
 * A section or kind with no record is left out.
 */
export function groupRecords<T extends Lifecycle & { kind: number }>(records: T[], head: bigint): RecordSection<T>[] {
  const kinds = byKey(records, (r) => String(r.kind))
  const known = SECTIONS.flatMap((s) => s.kinds)
  const unknown = [...kinds.keys()].map(Number).filter((k) => !known.includes(k))
  return [...SECTIONS, { title: 'Other', kinds: unknown.sort((a, b) => a - b) }]
    .map(({ title, kinds: ks }) => ({
      title,
      groups: ks.flatMap((kind) => {
        const items = kinds.get(String(kind))
        return items ? [{ key: String(kind), kind, ...foldRecords([...items].sort(newestFirst), head) }] : []
      }),
    }))
    .filter((s) => s.groups.length > 0)
}

/** One deployment of provider code, and its record for each provider it was approved for, newest first. */
export interface CodeGroup<T> {
  key: string
  records: T[]
}

/**
 * PROVIDER_COMPOSE records by the code they approve. A record names one provider, so a
 * deployment many providers run is as many records with one digest. The digest decides
 * what is the same code; the version is only a label. Newest first; code no provider
 * has in force any more (every record retired or revoked) is folded.
 */
export function groupByCode<T extends Lifecycle & { platform: Hex; digest: Hex }>(records: T[], head: bigint): { shown: CodeGroup<T>[]; folded: CodeGroup<T>[] } {
  const groups = [...byKey([...records].sort(newestFirst), (r) => `${r.platform}:${r.digest}`)].map(([key, rs]) => ({ key, records: rs }))
  const live = (g: CodeGroup<T>) => foldRecords(g.records, head).shown.length > 0
  return { shown: groups.filter(live), folded: groups.filter((g) => !live(g)) }
}

/** How many deployments of provider code show before "Show more". */
export const CODE_LIMIT = 1

/** How many of a deployment's providers show before "Show more". */
export const PROVIDER_LIMIT = 3

/**
 * Splits one deployment's records into those in view and those behind "Show more".
 * Always in view: a compromised one, and any the caller says something is wrong with.
 * Then those in their timelock and those in force, up to PROVIDER_LIMIT in all. Retired
 * and revoked ones stay behind the toggle, unless there is nothing else to show.
 */
export function splitProviders<T extends Lifecycle>(records: T[], head: bigint, wrong: (r: T) => boolean): { front: T[]; more: T[] } {
  const { shown, folded } = foldRecords(records, head)
  const key = (r: T) => stateOf(r, head).key
  const urgent = records.filter((r) => key(r) === 'compromised' || wrong(r))
  const rest = [...shown.filter((r) => key(r) === 'timelock'), ...shown.filter((r) => key(r) === 'in-force')].filter((r) => !urgent.includes(r))
  const past = folded.filter((r) => !urgent.includes(r))
  const room = Math.max(0, PROVIDER_LIMIT - urgent.length)
  if (urgent.length + rest.length === 0) return { front: past.slice(0, room), more: past.slice(room) }
  return { front: [...urgent, ...rest.slice(0, room)], more: [...rest.slice(room), ...past] }
}

/** How many records are in each state, the worst state last. */
export function countStates(records: Lifecycle[], head: bigint): { key: StateKey; n: number }[] {
  const keys = records.map((r) => stateOf(r, head).key)
  return (['in-force', 'timelock', 'retired', 'revoked', 'compromised'] as const)
    .map((key) => ({ key, n: keys.filter((k) => k === key).length }))
    .filter((c) => c.n > 0)
}
