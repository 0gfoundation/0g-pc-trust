// Browser: what the registry contract holds, read straight from an RPC.
import { createPublicClient, type Hex, type PublicClient } from 'viem'
import { registryAbi } from './abi'
import { rpcTransport, viemChain, type ChainInfo } from './chains'
import { readBlocks, readInRanges } from './logranges'
import type { Lifecycle } from './records'

export interface Info {
  version: string
  contentURI: string
  reviewURI: string
}

export interface Activity {
  name: string
  block: bigint
  tx: Hex
  logIndex: number
  /** The record it is about, if any. */
  id?: Hex
  args: Record<string, unknown>
}

export interface ChainRecord extends Lifecycle {
  id: Hex
  kind: number
  platform: Hex
  digest: Hex
  scopeHash: Hex
  /** From the Published event: the contract does not store it. */
  info?: Info
  scope?: Hex
  publishedTx?: Hex
  activity: Activity[]
}

export interface Timelock {
  kind: number
  value: bigint
  pending: { value: bigint; activateAt: bigint } | null
}

export interface Snapshot {
  head: bigint
  deployedAt: bigint
  publisher: Hex
  guardian: Hex
  pendingPublisher: Hex
  pendingGuardian: Hex
  /** Whether each role's address holds code: a contract (a multisig, say) rather than a single key. */
  publisherIsContract: boolean
  guardianIsContract: boolean
  timelocks: Timelock[]
  records: ChainRecord[]
  activity: Activity[]
  /** How the events were found. */
  events: EventSource
}

/**
 * Where the events came from: the blocks the contract lists as holding them
 * (changeBlocks), or, for a deployment from before it had that list, a scan of its
 * whole block range, which a busy chain makes slow.
 */
export type EventSource = { kind: 'listed'; blocks: number } | { kind: 'scanned'; from: bigint; to: bigint }

const EVENTS = registryAbi.filter((i) => i.type === 'event')

/** As many blocks as the contract returns per changeBlocks call (its MAX_PAGE). */
const PAGE = 1000n

/**
 * The blocks the contract lists as holding its events, or null if it keeps no such
 * list (a deployment from before it had one: the call reverts). Any other failure,
 * the RPC's, is thrown.
 */
async function listedBlocks(client: PublicClient, address: Hex): Promise<bigint[] | null> {
  const reg = { address, abi: registryAbi } as const
  const [count] = await client.multicall({ allowFailure: true, contracts: [{ ...reg, functionName: 'changeBlockCount' }] })
  if (count.status === 'failure') return null
  const out: bigint[] = []
  while (BigInt(out.length) < count.result) {
    const page = await client.readContract({ ...reg, functionName: 'changeBlocks', args: [BigInt(out.length), PAGE] })
    if (page.length === 0) break
    out.push(...page)
  }
  if (BigInt(out.length) !== count.result) throw new Error(`changeBlocks returned ${out.length} blocks, changeBlockCount ${count.result}`)
  return out
}

/**
 * Every event of address: from the blocks it lists, one block per request, or, if it
 * lists none, from a scan of [from, to] in as many requests as the RPC needs.
 */
async function allLogs(client: PublicClient, address: Hex, from: bigint, to: bigint) {
  const get = (a: bigint, b: bigint) => client.getLogs({ address, events: EVENTS, fromBlock: a, toBlock: b, strict: true })
  const listed = await listedBlocks(client, address)
  if (listed) return { logs: await readBlocks(get, listed), events: { kind: 'listed', blocks: listed.length } as EventSource }
  return { logs: await readInRanges(get, from, to), events: { kind: 'scanned', from, to } as EventSource }
}

export async function loadSnapshot(info: ChainInfo, rpc: string, address: Hex, fromBlock: number, toBlock: number | null): Promise<Snapshot> {
  const client = createPublicClient({ chain: viemChain(info, rpc), transport: rpcTransport(rpc) }) as PublicClient
  const [id, head] = await Promise.all([client.getChainId(), client.getBlockNumber()])
  if (id !== info.id) throw new Error(`${rpc} serves chain ${id}, not ${info.id}`)
  const reg = { address, abi: registryAbi } as const

  // The event log does not depend on the contract's state: read it alongside.
  const logsP = allLogs(client, address, BigInt(fromBlock), toBlock === null ? head : BigInt(toBlock))
  const [deployedAt, publisher, guardian, pendingPublisher, pendingGuardian, count, t0, t1, t2, p0, p1, p2] = await client.multicall({
    allowFailure: false,
    contracts: [
      { ...reg, functionName: 'deployedAt' },
      { ...reg, functionName: 'publisher' },
      { ...reg, functionName: 'guardian' },
      { ...reg, functionName: 'pendingPublisher' },
      { ...reg, functionName: 'pendingGuardian' },
      { ...reg, functionName: 'recordCount' },
      { ...reg, functionName: 'timelock', args: [0] },
      { ...reg, functionName: 'timelock', args: [1] },
      { ...reg, functionName: 'timelock', args: [2] },
      { ...reg, functionName: 'pendingTimelock', args: [0] },
      { ...reg, functionName: 'pendingTimelock', args: [1] },
      { ...reg, functionName: 'pendingTimelock', args: [2] },
    ],
  })
  const ids = count === 0n ? [] : await client.multicall({
    allowFailure: false,
    contracts: Array.from({ length: Number(count) }, (_, i) => ({ ...reg, functionName: 'recordIdAt' as const, args: [BigInt(i)] as const })),
  })
  const recs = ids.length === 0 ? [] : await client.multicall({
    allowFailure: false,
    contracts: ids.map((x) => ({ ...reg, functionName: 'getRecord' as const, args: [x] as const })),
  })
  const hasCode = async (a: Hex) => /^0x[0-9a-f]+$/i.test(a) && ((await client.getCode({ address: a })) ?? '0x') !== '0x'
  const [publisherIsContract, guardianIsContract] = await Promise.all([hasCode(publisher), hasCode(guardian)])
  const { logs, events } = await logsP

  const activity: Activity[] = logs.map((l) => {
    const args = l.args as Record<string, unknown>
    return {
      name: l.eventName,
      block: l.blockNumber,
      tx: l.transactionHash,
      logIndex: l.logIndex,
      id: typeof args.id === 'string' ? (args.id as Hex) : undefined,
      args,
    }
  })
  activity.sort((a, b) => (a.block === b.block ? b.logIndex - a.logIndex : a.block > b.block ? -1 : 1))

  const records: ChainRecord[] = ids.map((rid, i) => {
    const r = recs[i]!
    const mine = activity.filter((a) => a.id === rid)
    const pub = mine.find((a) => a.name === 'Published')
    return {
      id: rid,
      kind: r.kind,
      platform: r.platform,
      digest: r.digest,
      scopeHash: r.scopeHash,
      eff: r.eff,
      ret: r.ret,
      rev: r.rev,
      compromisedFrom: r.compromisedFrom,
      info: pub ? (pub.args.info as Info) : undefined,
      scope: pub ? (pub.args.scope as Hex) : undefined,
      publishedTx: pub?.tx,
      activity: mine,
    }
  })

  const pend = (p: readonly [bigint, bigint]) => (p[1] === 0n ? null : { value: p[0], activateAt: p[1] })
  return {
    head,
    deployedAt,
    publisher,
    guardian,
    pendingPublisher,
    pendingGuardian,
    publisherIsContract,
    guardianIsContract,
    timelocks: [
      { kind: 0, value: t0, pending: pend(p0) },
      { kind: 1, value: t1, pending: pend(p1) },
      { kind: 2, value: t2, pending: pend(p2) },
    ],
    records,
    activity,
    events,
  }
}

/**
 * When blocks were produced, for showing times instead of block numbers. A block after
 * `head` has not been produced: its time is estimated from the average block time
 * since the contract was deployed.
 */
export interface BlockTimes {
  /** Block → its timestamp, in seconds. */
  known: Map<bigint, number>
  head: bigint
  /** Seconds per block, on average; 0 when it cannot be told. */
  rate: number
}

/** Every block the page names: lifecycle blocks, events and the blocks their arguments name. */
export function blocksOf(snap: Snapshot): bigint[] {
  const out = new Set<bigint>([snap.head, snap.deployedAt])
  for (const r of snap.records) for (const b of [r.eff, r.ret, r.rev, r.compromisedFrom]) if (b) out.add(b)
  for (const a of snap.activity) {
    out.add(a.block)
    for (const k of ['eff', 'ret', 'rev', 'compromisedFrom', 'activateAt']) {
      const v = a.args[k]
      if (typeof v === 'bigint' && v > 0n) out.add(v)
    }
  }
  for (const t of snap.timelocks) if (t.pending) out.add(t.pending.activateAt)
  return [...out].filter((b) => b > 0n && b <= snap.head)
}

/** Reads the timestamp of each block, a few requests at a time. */
export async function loadBlockTimes(info: ChainInfo, rpc: string, blocks: bigint[], head: bigint, deployedAt: bigint): Promise<BlockTimes> {
  const client = createPublicClient({ chain: viemChain(info, rpc), transport: rpcTransport(rpc) }) as PublicClient
  const known = new Map<bigint, number>()
  const todo = [...new Set(blocks)]
  for (let i = 0; i < todo.length; i += 8) {
    await Promise.all(
      // One block that cannot be read keeps its number on the page; the rest still get times.
      todo.slice(i, i + 8).map((b) =>
        client.getBlock({ blockNumber: b }).then(
          (blk) => void known.set(b, Number(blk.timestamp)),
          () => undefined,
        ),
      ),
    )
  }
  const h = known.get(head)
  const d = known.get(deployedAt)
  const rate = h !== undefined && d !== undefined && head > deployedAt ? (h - d) / Number(head - deployedAt) : 0
  return { known, head, rate }
}

/** A block's time in seconds: read, estimated (a block still to come), or unknown. */
export function blockTime(t: BlockTimes, b: bigint): { at: number; estimated: boolean } | null {
  const k = t.known.get(b)
  if (k !== undefined) return { at: k, estimated: false }
  const h = t.known.get(t.head)
  if (b > t.head && h !== undefined && t.rate > 0) return { at: h + Number(b - t.head) * t.rate, estimated: true }
  return null
}
