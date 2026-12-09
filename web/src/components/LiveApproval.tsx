'use client'

// A report's approvals were read at the block it was computed at. This reads the same
// records again now, in the visitor's browser, so a revocation since then shows before
// the next rebuild does.
import { useEffect, useState } from 'react'
import { createPublicClient, type Hex } from 'viem'
import { registryAbi } from '@/lib/abi'
import { CHAINS, readError, rpcTransport, viemChain } from '@/lib/chains'
import { stateOf, type StateKey } from '@/lib/records'

interface Item {
  what: string
  contract: string
  recordId: string
  chainId: number
}

type Live = { key: StateKey; block: bigint; head: bigint } | { error: string } | null

const SAY: Record<StateKey, { text: string; tone: string }> = {
  'in-force': { text: 'still in force', tone: 'ok' },
  timelock: { text: 'still in its timelock', tone: 'warn' },
  retired: { text: 'retired (a routine upgrade): the approval at issuance stands', tone: '' },
  revoked: { text: 'revoked: certificates that rest on it are no longer trusted', tone: 'bad' },
  compromised: { text: 'marked compromised: certificates that rest on it are no longer trusted', tone: 'bad' },
}

export function LiveApproval({ items }: { items: Item[] }) {
  const [live, setLive] = useState<Live[]>(items.map(() => null))
  useEffect(() => {
    let on = true
    items.forEach((it, i) => {
      const info = CHAINS[it.chainId]
      if (!info) return
      const client = createPublicClient({ chain: viemChain(info, info.rpc), transport: rpcTransport(info.rpc) })
      Promise.all([
        client.readContract({ address: it.contract as Hex, abi: registryAbi, functionName: 'getRecord', args: [`0x${it.recordId}` as Hex] }),
        client.getBlockNumber(),
      ])
        .then(([r, head]) => {
          const st = stateOf(r, head)
          on && setLive((l) => l.map((x, j) => (j === i ? { ...st, head } : x)))
        })
        .catch((e: unknown) => on && setLive((l) => l.map((x, j) => (j === i ? { error: readError(e).full } : x))))
    })
    return () => {
      on = false
    }
  }, [items])

  if (items.length === 0) return null
  return (
    <dl className="kv small" style={{ marginTop: 10 }}>
      {items.map((it, i) => {
        const l = live[i]
        return (
          <div key={it.recordId} style={{ display: 'contents' }}>
            <dt>{it.what}, now</dt>
            <dd>
              {!l ? (
                <span className="skel" style={{ width: 220 }} role="status" aria-label="reading the chain" />
              ) : 'error' in l ? (
                <span className="muted" title={l.error}>
                  could not read the chain
                </span>
              ) : (
                <span className={`tone-${SAY[l.key].tone}`}>
                  {SAY[l.key].text}
                  <span className="muted"> (block {l.head.toString()})</span>
                </span>
              )}
            </dd>
          </div>
        )
      })}
    </dl>
  )
}
