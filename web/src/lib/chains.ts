import { defineChain, http, type Chain } from 'viem'

export interface ChainInfo {
  id: number
  name: string
  /** The public RPC this site reads by default; a visitor can name another. */
  rpc: string
  explorer: string
}

// The RPCs contracts/ops/lib.sh uses for the same chain ids.
export const CHAINS: Record<number, ChainInfo> = {
  16602: { id: 16602, name: '0G Galileo testnet', rpc: 'https://evmrpc-testnet.0g.ai', explorer: 'https://chainscan-galileo.0g.ai' },
  16661: { id: 16661, name: '0G mainnet', rpc: 'https://evmrpc.0g.ai', explorer: 'https://chainscan.0g.ai' },
}

export function chainInfo(id: number): ChainInfo {
  return CHAINS[id] ?? { id, name: `chain ${id}`, rpc: '', explorer: '' }
}

/**
 * The transport every chain read in the browser uses. viem's defaults (10 s per request,
 * three retries) let one stalled request hold a page for about 40 s; a visitor is better
 * served by an error and a "Read again" sooner.
 */
export function rpcTransport(rpc: string) {
  return http(rpc, { timeout: 8_000, retryCount: 1, retryDelay: 300 })
}

/** viem's one-line message for a failed read (its full one repeats the request), or the error's own. */
export function readError(e: unknown): { short: string; full: string } {
  const full = e instanceof Error ? e.message : String(e)
  const short = (e as { shortMessage?: unknown })?.shortMessage
  return { short: typeof short === 'string' && short ? short : full, full }
}

/** A viem chain for id, reading through rpc; Multicall3 is at its usual address on both. */
export function viemChain(info: ChainInfo, rpc: string): Chain {
  return defineChain({
    id: info.id,
    name: info.name,
    nativeCurrency: { name: '0G', symbol: '0G', decimals: 18 },
    rpcUrls: { default: { http: [rpc] } },
    contracts: { multicall3: { address: '0xcA11bde05977b3631167028862bE2a173976CA11' } },
  })
}
