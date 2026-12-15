// Reading an event log through an RPC that will not answer for a whole range at once.

/** The widest range asked for once the whole range has been refused, and the window a walk starts with. */
export const MAX_STEP = 50_000n

/**
 * After a refusal, how many requests in a row must succeed before the window may again
 * grow past half the size that was refused. A stretch that stays as dense costs one
 * refused probe per this many requests; one that thins out is found.
 */
export const PROBE_AFTER = 8

/**
 * Every result of get over [from, to], in block order: first in one request, and if
 * the RPC refuses that range as too large, by walking it in windows that shrink where
 * the RPC refuses and grow again after.
 *
 * What an RPC refuses is not always a number of blocks. 0G's nodes cap what one query
 * scans, counting every contract's logs in the range, so a stretch where others logged
 * heavily is refused at 2,000 blocks while the rest of the chain answers for 100,000.
 * A refused size is not tried again straight away: the window then grows only up to
 * half of it, the size that was asked next, until PROBE_AFTER requests in a row have
 * succeeded; then it grows by doubling again. So a long dense stretch is read in
 * windows that succeed, with one refused probe in about PROBE_AFTER + 1 requests,
 * instead of alternating between a size that works and one twice as wide that does
 * not; and once the stretch ends, the window is back to the full step within a few
 * requests.
 *
 * Only a refusal of the range shrinks the window (see isRangeRefusal). Anything else,
 * rate limiting, a timeout, an RPC that is down, is thrown at once with the range it
 * happened in: narrowing would not help, and would only add requests to an RPC that
 * is already struggling. The transport has already retried what it retries.
 */
export async function readInRanges<T>(get: (from: bigint, to: bigint) => Promise<T[]>, from: bigint, to: bigint, maxStep: bigint = MAX_STEP): Promise<T[]> {
  if (to < from) return []
  try {
    return await get(from, to)
  } catch (e) {
    if (!isRangeRefusal(e)) throw new RangeReadError(from, to, e)
  }
  const out: T[] = []
  let step = maxStep
  let ceiling = maxStep
  let streak = 0
  for (let a = from; a <= to; ) {
    const b = a + step - 1n < to ? a + step - 1n : to
    try {
      out.push(...(await get(a, b)))
    } catch (e) {
      const size = b - a + 1n
      if (size === 1n || !isRangeRefusal(e)) throw new RangeReadError(a, b, e)
      ceiling = size / 2n
      step = ceiling
      streak = 0
      continue
    }
    a = b + 1n
    // From the PROBE_AFTER-th success in a row on, each success lets the window double
    // past the size that was refused, until a refusal starts the count again.
    if (++streak >= PROBE_AFTER && ceiling < maxStep) ceiling = ceiling * 2n < maxStep ? ceiling * 2n : maxStep
    step = step * 2n < ceiling ? step * 2n : ceiling
  }
  return out
}

// How RPCs word a refusal of the range or the size of a log query: Galileo's "the query
// set is too large, please narrow down your filter condition", geth's "query returned
// more than 10000 results", others' "block range is too wide", "exceed maximum block
// range", "response size exceeded" and the like. "rate limit" is excluded first.
const RANGE_WORDS = /too large|too wide|too many|too big|more than|block range|range (is )?(too|exceed)|max(imum)? (block )?range|narrow|response size|exceed(s|ed)? (the )?(max|limit|range|size)/i
const RATE_WORDS = /rate.?limit|too many requests|throttl/i

/**
 * Whether e is the RPC refusing a query for its range or size, the one failure a
 * narrower range can cure. A failure of the request itself (an HTTP status such as
 * 429 or 503, a timeout, a connection that failed) is not, whatever its body says, and
 * neither is an RPC error that does not speak of size.
 */
export function isRangeRefusal(e: unknown): boolean {
  // One message a line, so that no pattern matches across two of them.
  let text = ''
  for (let c = e as Record<string, unknown> | undefined, i = 0; c && i < 8; c = c.cause as Record<string, unknown> | undefined, i++) {
    if (c.name === 'HttpRequestError' || c.name === 'TimeoutError' || typeof c.status === 'number') return false
    for (const k of ['details', 'shortMessage', 'message']) if (typeof c[k] === 'string') text += '\n' + (c[k] as string)
  }
  return !RATE_WORDS.test(text) && RANGE_WORDS.test(text)
}

/** A read that failed: the RPC's own error, with the blocks it was reading. */
export class RangeReadError extends Error {
  readonly from: bigint
  readonly to: bigint
  /** viem shows shortMessage on its errors; keep the RPC's, with the blocks. */
  readonly shortMessage: string

  constructor(from: bigint, to: bigint, cause: unknown) {
    const where = from === to ? `block ${from}` : `blocks ${from}–${to}`
    const inner = (cause as { shortMessage?: unknown })?.shortMessage
    const msg = typeof inner === 'string' && inner ? inner : cause instanceof Error ? cause.message : String(cause)
    super(`reading events in ${where}: ${cause instanceof Error ? cause.message : String(cause)}`, { cause })
    this.name = 'RangeReadError'
    this.from = from
    this.to = to
    this.shortMessage = `reading events in ${where}: ${msg}`
  }
}

/** How many single-block reads readBlocks keeps in flight. */
export const BLOCK_READS = 8

/**
 * Every result of get over each of blocks, one block per request, in block order:
 * how a contract that lists where its events are (PCRegistry's changeBlocks) is read,
 * without asking any RPC for a range. A block listed twice is read once. A failure is
 * thrown as a RangeReadError naming its block; nothing is narrowed or retried here.
 */
export async function readBlocks<T>(get: (from: bigint, to: bigint) => Promise<T[]>, blocks: readonly bigint[], inFlight: number = BLOCK_READS): Promise<T[]> {
  const todo = [...new Set(blocks)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  const got: T[][] = new Array(todo.length)
  let next = 0
  const worker = async () => {
    while (next < todo.length) {
      const i = next++
      const b = todo[i]!
      try {
        got[i] = await get(b, b)
      } catch (e) {
        throw new RangeReadError(b, b, e)
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(inFlight, todo.length) }, worker))
  return got.flat()
}
