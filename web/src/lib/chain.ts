// Browser: what the registry contract holds, read straight from an RPC.
import { createPublicClient, type Hex, type PublicClient } from 'viem'
import { registryAbi } from './abi'
import { rpcTransport, viemChain, type ChainInfo } from './chains'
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
  timelocks: Timelock[]
  records: ChainRecord[]
  activity: Activity[]
}

const EVENTS = registryAbi.filter((i) => i.type === 'event')

/** Every event of address in [from, to]: in one request, or in smaller ranges if the RPC refuses. */
async function allLogs(client: PublicClient, address: Hex, from: bigint, to: bigint) {
  const get = (a: bigint, b: bigint) =>
    client.getLogs({ address, events: EVENTS, fromBlock: a, toBlock: b, strict: true })
  try {
    return await get(from, to)
  } catch (first) {
    for (const step of [50_000n, 5_000n]) {
      try {
        const out: Awaited<ReturnType<typeof get>> = []
        for (let a = from; a <= to; a += step) {
          const b = a + step - 1n < to ? a + step - 1n : to
          out.push(...(await get(a, b)))
        }
        return out
      } catch {
        // try a smaller range
      }
    }
    throw first
  }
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
  const logs = await logsP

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
    timelocks: [
      { kind: 0, value: t0, pending: pend(p0) },
      { kind: 1, value: t1, pending: pend(p1) },
      { kind: 2, value: t2, pending: pend(p2) },
    ],
    records,
    activity,
  }
}
