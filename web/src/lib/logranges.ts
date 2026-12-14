// Reading an event log through an RPC that will not answer for a whole range at once.

/** The widest range asked for once the whole range has been refused, and the window a walk starts with. */
export const MAX_STEP = 50_000n

/**
 * Every result of get over [from, to], in block order: first in one request, and if
 * that is refused, by walking the range in windows that shrink where the RPC refuses
 * and grow again after.
 *
 * What an RPC refuses is not always a number of blocks. 0G's nodes cap what one query
 * scans, counting every contract's logs in the range, so a stretch where someone else
 * logged heavily is refused at 2,000 blocks while the rest of the chain answers for
 * 100,000 at a time. A fixed step either fails there or is needlessly small everywhere
 * else. Any refusal halves the window for that range only, since RPCs word the limit
 * differently; a single block that still fails is a real error and is thrown with its
 * block, with nothing already read being asked for again.
 */
export async function readInRanges<T>(get: (from: bigint, to: bigint) => Promise<T[]>, from: bigint, to: bigint, maxStep: bigint = MAX_STEP): Promise<T[]> {
  if (to < from) return []
  try {
    return await get(from, to)
  } catch {
    // too wide for this RPC, or the RPC is down: the walk below tells which
  }
  const out: T[] = []
  let step = maxStep
  for (let a = from; a <= to; ) {
    const b = a + step - 1n < to ? a + step - 1n : to
    try {
      out.push(...(await get(a, b)))
      a = b + 1n
      step = step * 2n < maxStep ? step * 2n : maxStep
    } catch (e) {
      if (b === a) throw new RangeReadError(a, e)
      step = (b - a + 1n) / 2n
    }
  }
  return out
}

/** A read that failed even for one block: the RPC's own error, with the block it failed at. */
export class RangeReadError extends Error {
  readonly block: bigint
  /** viem shows shortMessage on its errors; keep the RPC's, with the block. */
  readonly shortMessage: string

  constructor(block: bigint, cause: unknown) {
    const inner = (cause as { shortMessage?: unknown })?.shortMessage
    const msg = typeof inner === 'string' && inner ? inner : cause instanceof Error ? cause.message : String(cause)
    super(`reading events at block ${block}: ${cause instanceof Error ? cause.message : String(cause)}`, { cause })
    this.name = 'RangeReadError'
    this.block = block
    this.shortMessage = `reading events at block ${block}: ${msg}`
  }
}
