import { describe, expect, it } from 'vitest'
import { RangeReadError, readInRanges } from './logranges'

/**
 * An RPC like 0G's: it refuses a query whose range scans more than `cap` logs, counting
 * every contract's. `density(n)` is how many logs block n holds chain-wide; `ours` are the
 * blocks holding an event of the contract read, returned as their block numbers.
 */
function rpc(opts: { cap: number; density: (n: bigint) => number; ours: bigint[]; down?: bigint }) {
  const calls: [bigint, bigint][] = []
  const get = async (a: bigint, b: bigint) => {
    calls.push([a, b])
    if (opts.down !== undefined && a <= opts.down && opts.down <= b) throw new Error('upstream unavailable')
    let scanned = 0
    for (let n = a; n <= b; n++) {
      scanned += opts.density(n)
      if (scanned > opts.cap) throw Object.assign(new Error('the query set is too large'), { shortMessage: 'Missing or invalid parameters.' })
    }
    return opts.ours.filter((n) => a <= n && n <= b)
  }
  return { get, calls }
}

/** Every request covers the range once: contiguous, no gap, no overlap, in order. */
function expectTiles(calls: [bigint, bigint][], from: bigint, to: bigint) {
  let next = from
  for (const [a, b] of calls) {
    expect(a).toBe(next)
    next = b + 1n
  }
  expect(next).toBe(to + 1n)
}

describe('readInRanges', () => {
  it('reads the whole range in one request when the RPC answers', async () => {
    const r = rpc({ cap: Infinity, density: () => 1, ours: [5n, 900_000n] })
    expect(await readInRanges(r.get, 0n, 1_000_000n)).toEqual([5n, 900_000n])
    expect(r.calls).toEqual([[0n, 1_000_000n]])
  })

  it('walks a refused range in windows of at most maxStep', async () => {
    const r = rpc({ cap: 10_000, density: () => 0.1, ours: [3n, 150_000n, 299_999n] })
    expect(await readInRanges(r.get, 0n, 299_999n)).toEqual([3n, 150_000n, 299_999n])
    const walk = r.calls.slice(1)
    expectTiles(walk, 0n, 299_999n)
    expect(walk.every(([a, b]) => b - a + 1n <= 50_000n)).toBe(true)
    expect(walk.length).toBe(6)
  })

  it('narrows only around a dense stretch and widens again after it', async () => {
    // Like Galileo near block 70,450,842: refused at 2,000 blocks there, 100,000 elsewhere.
    const dense = (n: bigint) => n >= 450_842n && n < 470_000n
    const r = rpc({ cap: 10_000, density: (n) => (dense(n) ? 6 : 0.05), ours: [1n, 455_000n, 460_001n, 999_000n] })
    expect(await readInRanges(r.get, 0n, 1_000_000n)).toEqual([1n, 455_000n, 460_001n, 999_000n])
    const walk = r.calls.slice(1)
    // Every block read exactly once among the requests that succeeded.
    const ok: [bigint, bigint][] = []
    for (const c of walk) {
      try {
        await r.get(...c)
        ok.push(c)
      } catch {
        // refused, and asked again narrower
      }
    }
    expectTiles(ok, 0n, 1_000_000n)
    // Past the dense stretch the windows are back to the full step.
    const after = ok.filter(([a]) => a >= 600_000n)
    expect(after.every(([a, b]) => b - a + 1n === 50_000n || b === 1_000_000n)).toBe(true)
    // And far fewer requests than a fixed small step would take.
    expect(walk.length).toBeLessThan(80)
  })

  it('keeps what it has read when one window is refused', async () => {
    const r = rpc({ cap: 10_000, density: (n) => (n >= 120_000n && n < 121_000n ? 15 : 0.1), ours: [] })
    await readInRanges(r.get, 0n, 199_999n)
    const asked = new Set(r.calls.slice(1).map(([a]) => a))
    // The windows before the refused one are never asked again.
    expect(r.calls.slice(1).filter(([a]) => a === 0n)).toHaveLength(1)
    expect(asked.has(50_000n)).toBe(true)
  })

  it('throws the failing block and the RPC’s own error when even one block fails', async () => {
    const r = rpc({ cap: Infinity, density: () => 0, ours: [], down: 70_123n })
    const err = await readInRanges(r.get, 0n, 100_000n).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(RangeReadError)
    expect((err as RangeReadError).block).toBe(70_123n)
    expect((err as RangeReadError).shortMessage).toBe('reading events at block 70123: upstream unavailable')
  })

  it('keeps a viem shortMessage in its own', async () => {
    const r = rpc({ cap: 0, density: (n) => (n === 7n ? 1 : 0), ours: [] })
    const err = (await readInRanges(r.get, 0n, 10n).catch((e: unknown) => e)) as RangeReadError
    expect(err.block).toBe(7n)
    expect(err.shortMessage).toBe('reading events at block 7: Missing or invalid parameters.')
  })

  it('reads nothing for an empty range', async () => {
    const r = rpc({ cap: Infinity, density: () => 0, ours: [] })
    expect(await readInRanges(r.get, 10n, 9n)).toEqual([])
    expect(r.calls).toEqual([])
  })
})
