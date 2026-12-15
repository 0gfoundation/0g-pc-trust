import { describe, expect, it } from 'vitest'
import { BLOCK_READS, isRangeRefusal, PROBE_AFTER, RangeReadError, readBlocks, readInRanges } from './logranges'

// The errors as viem raises them (checked against Galileo and a local server): an RPC
// error wraps the RPC's message in `details` with a cause chain; a failed request is an
// HttpRequestError (with `status` when the server answered) or a TimeoutError.
const rpcError = (message: string, code = -32000) =>
  Object.assign(new Error('Missing or invalid parameters.'), {
    name: 'InvalidInputRpcError',
    code,
    details: message,
    shortMessage: 'Missing or invalid parameters.',
    cause: Object.assign(new Error(message), { name: 'RpcRequestError', code, details: message }),
  })
const tooLarge = () => rpcError('the query set is too large, please narrow down your filter condition: a suggested block range is [70450747, 70451746]')
const httpError = (status: number, body = '') => Object.assign(new Error('HTTP request failed.'), { name: 'HttpRequestError', status, details: body })
const timeout = () => Object.assign(new Error('The request took too long to respond.'), { name: 'TimeoutError', details: 'The request timed out.' })
const fetchFailed = () =>
  Object.assign(new Error('HTTP request failed.'), { name: 'HttpRequestError', details: 'fetch failed', cause: new TypeError('fetch failed') })

/**
 * An RPC like 0G's: it refuses a query whose range scans more than `cap` logs, counting
 * every contract's. `density(n)` is how many logs block n holds chain-wide; `ours` are the
 * blocks holding an event of the contract read, returned as their block numbers.
 * `fail(a, b)` may return another error to throw instead.
 */
function rpc(opts: { cap: number; density: (n: bigint) => number; ours: bigint[]; fail?: (a: bigint, b: bigint) => Error | undefined }) {
  const calls: { a: bigint; b: bigint; ok: boolean }[] = []
  const get = async (a: bigint, b: bigint) => {
    const other = opts.fail?.(a, b)
    if (other) {
      calls.push({ a, b, ok: false })
      throw other
    }
    let scanned = 0
    for (let n = a; n <= b; n++) {
      scanned += opts.density(n)
      if (scanned > opts.cap) {
        calls.push({ a, b, ok: false })
        throw tooLarge()
      }
    }
    calls.push({ a, b, ok: true })
    return opts.ours.filter((n) => a <= n && n <= b)
  }
  return { get, calls }
}

/** The requests that succeeded cover the range once: contiguous, no gap, no overlap, in order. */
function expectTiles(calls: { a: bigint; b: bigint; ok: boolean }[], from: bigint, to: bigint) {
  let next = from
  for (const c of calls.filter((c) => c.ok)) {
    expect(c.a).toBe(next)
    next = c.b + 1n
  }
  expect(next).toBe(to + 1n)
}

describe('readInRanges', () => {
  it('reads the whole range in one request when the RPC answers', async () => {
    const r = rpc({ cap: Infinity, density: () => 1, ours: [5n, 900_000n] })
    expect(await readInRanges(r.get, 0n, 1_000_000n)).toEqual([5n, 900_000n])
    expect(r.calls.map((c) => [c.a, c.b])).toEqual([[0n, 1_000_000n]])
  })

  it('walks a refused range in windows of at most maxStep', async () => {
    const r = rpc({ cap: 10_000, density: () => 0.1, ours: [3n, 150_000n, 299_999n] })
    expect(await readInRanges(r.get, 0n, 299_999n)).toEqual([3n, 150_000n, 299_999n])
    const walk = r.calls.slice(1)
    expectTiles(walk, 0n, 299_999n)
    expect(walk.every((c) => c.ok && c.b - c.a + 1n <= 50_000n)).toBe(true)
    expect(walk.length).toBe(6)
  })

  it('does not keep asking for a size just refused, across a long dense stretch', async () => {
    // Like Galileo from block 70,450,000 on: about 1,000 blocks a request, for 300,000 blocks.
    const r = rpc({ cap: 1_000, density: (n) => (n >= 100_000n ? 1 : 0.001), ours: [1n, 250_000n, 399_999n] })
    expect(await readInRanges(r.get, 0n, 399_999n)).toEqual([1n, 250_000n, 399_999n])
    const walk = r.calls.slice(1)
    expectTiles(walk, 0n, 399_999n)
    const dense = walk.filter((c) => c.a >= 110_000n)
    const refused = dense.filter((c) => !c.ok).length
    // One probe in PROBE_AFTER + 1 at most, not one in two.
    expect(refused).toBeLessThanOrEqual(Math.ceil(dense.length / (PROBE_AFTER + 1)) + 1)
    // Each window that succeeds there is still at least a quarter of what the RPC takes.
    expect(dense.filter((c) => c.ok).every((c) => c.b - c.a + 1n >= 250n || c.b === 399_999n)).toBe(true)
  })

  it('grows back to the full step once the dense stretch ends', async () => {
    const dense = (n: bigint) => n >= 450_000n && n < 470_000n
    const r = rpc({ cap: 10_000, density: (n) => (dense(n) ? 6 : 0.05), ours: [1n, 455_000n, 460_001n, 999_000n] })
    expect(await readInRanges(r.get, 0n, 1_000_000n)).toEqual([1n, 455_000n, 460_001n, 999_000n])
    const walk = r.calls.slice(1)
    expectTiles(walk, 0n, 1_000_000n)
    const after = walk.filter((c) => c.ok && c.a >= 800_000n)
    expect(after.every((c) => c.b - c.a + 1n === 50_000n || c.b === 1_000_000n)).toBe(true)
    expect(walk.length).toBeLessThan(120)
  })

  it('keeps what it has read when one window is refused', async () => {
    const r = rpc({ cap: 10_000, density: (n) => (n >= 120_000n && n < 121_000n ? 15 : 0.1), ours: [] })
    await readInRanges(r.get, 0n, 199_999n)
    const walk = r.calls.slice(1)
    expect(walk.filter((c) => c.a === 0n)).toHaveLength(1)
    expect(walk.filter((c) => c.a === 50_000n)).toHaveLength(1)
    expectTiles(walk, 0n, 199_999n)
  })

  it('throws a rate limit at once, with its range, and asks nothing narrower', async () => {
    const r = rpc({ cap: 10_000, density: () => 0.1, ours: [], fail: (a) => (a === 100_000n ? httpError(429, 'query set is too large') : undefined) })
    const err = (await readInRanges(r.get, 0n, 299_999n).catch((e: unknown) => e)) as RangeReadError
    expect(err).toBeInstanceOf(RangeReadError)
    expect([err.from, err.to]).toEqual([100_000n, 149_999n])
    expect(r.calls.at(-1)).toMatchObject({ a: 100_000n, b: 149_999n })
    expect(r.calls.filter((c) => c.a === 100_000n)).toHaveLength(1)
  })

  it('throws a timeout or a failed connection on the first request without walking', async () => {
    for (const e of [timeout(), fetchFailed(), httpError(503)]) {
      const r = rpc({ cap: Infinity, density: () => 0, ours: [], fail: () => e })
      const err = (await readInRanges(r.get, 10n, 1_000_000n).catch((x: unknown) => x)) as RangeReadError
      expect([err.from, err.to]).toEqual([10n, 1_000_000n])
      expect(err.cause).toBe(e)
      expect(r.calls).toHaveLength(1)
    }
  })

  it('throws an RPC error that is not about size', async () => {
    const r = rpc({ cap: 10_000, density: () => 0.1, ours: [], fail: (a, b) => (b - a > 60_000n ? tooLarge() : a === 50_000n ? rpcError('limit exceeded', -32005) : undefined) })
    const err = (await readInRanges(r.get, 0n, 299_999n).catch((e: unknown) => e)) as RangeReadError
    expect(err.shortMessage).toBe('reading events in blocks 50000–99999: Missing or invalid parameters.')
    expect(r.calls).toHaveLength(3)
  })

  it('throws the block when even one block is refused', async () => {
    const r = rpc({ cap: 0, density: (n) => (n === 7n ? 1 : 0), ours: [] })
    const err = (await readInRanges(r.get, 0n, 10n).catch((e: unknown) => e)) as RangeReadError
    expect([err.from, err.to]).toEqual([7n, 7n])
    expect(err.shortMessage).toBe('reading events in block 7: Missing or invalid parameters.')
  })

  it('reads nothing for an empty range', async () => {
    const r = rpc({ cap: Infinity, density: () => 0, ours: [] })
    expect(await readInRanges(r.get, 10n, 9n)).toEqual([])
    expect(r.calls).toEqual([])
  })
})

describe('isRangeRefusal', () => {
  it.each([
    ['Galileo', tooLarge()],
    ['geth', rpcError('query returned more than 10000 results')],
    ['a block range limit', rpcError('block range is too wide')],
    ['another', rpcError('exceed maximum block range: 5000', -32005)],
    ['a response size limit', rpcError('response size exceeded')],
  ])('narrows on a refusal of the range: %s', (_, e) => {
    expect(isRangeRefusal(e)).toBe(true)
  })

  it.each([
    ['HTTP 429, whatever its body', httpError(429, 'the query set is too large')],
    ['HTTP 503', httpError(503)],
    ['a timeout', timeout()],
    ['a failed connection', fetchFailed()],
    ['an RPC rate limit', rpcError('rate limit exceeded, too many requests', -32005)],
    ['an RPC error about something else', rpcError('limit exceeded', -32005)],
    ['not an error at all', 'nope'],
  ])('does not on %s', (_, e) => {
    expect(isRangeRefusal(e)).toBe(false)
  })
})

describe('readBlocks', () => {
  /** An RPC that answers any single block, slowly enough for requests to overlap. */
  function blocks(fail?: bigint) {
    const asked: bigint[] = []
    let inFlight = 0
    let most = 0
    const get = async (a: bigint, b: bigint) => {
      expect(a).toBe(b)
      asked.push(a)
      most = Math.max(most, ++inFlight)
      await new Promise((r) => setTimeout(r, Number(a % 3n)))
      inFlight--
      if (a === fail) throw httpError(503)
      return [`event at ${a}`]
    }
    return { get, asked, most: () => most }
  }

  it('reads each listed block once, alone, and returns them in block order', async () => {
    const r = blocks()
    expect(await readBlocks(r.get, [30n, 10n, 20n, 10n])).toEqual(['event at 10', 'event at 20', 'event at 30'])
    expect([...r.asked].sort()).toEqual([10n, 20n, 30n])
  })

  it(`keeps at most ${BLOCK_READS} requests in flight`, async () => {
    const r = blocks()
    const list = Array.from({ length: 40 }, (_, i) => BigInt(1000 + i))
    expect(await readBlocks(r.get, list)).toHaveLength(40)
    expect(r.most()).toBe(BLOCK_READS)
    expect(r.asked).toHaveLength(40)
  })

  it('throws the block that failed, with the RPC’s error, and narrows nothing', async () => {
    const r = blocks(20n)
    const err = (await readBlocks(r.get, [10n, 20n, 30n]).catch((e: unknown) => e)) as RangeReadError
    expect(err).toBeInstanceOf(RangeReadError)
    expect([err.from, err.to]).toEqual([20n, 20n])
    expect(r.asked.filter((b) => b === 20n)).toHaveLength(1)
  })

  it('reads nothing for no blocks', async () => {
    const r = blocks()
    expect(await readBlocks(r.get, [])).toEqual([])
    expect(r.asked).toEqual([])
  })
})
