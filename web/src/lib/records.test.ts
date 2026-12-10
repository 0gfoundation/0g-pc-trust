import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { DSTACK, digestOf, foldRecords, groupRecords, platformName, providerOf, rawContentURL, recordId, scopeOf, stateOf } from './records'

const file = (p: string) => new Uint8Array(readFileSync(new URL(`../../../registry/staging/${p}`, import.meta.url)))

// The records staging's registry holds (block 69820062 and 69823006).
describe('the records on staging', () => {
  it('OS_IMAGE dstack-0.6.5', () => {
    const d = digestOf(1, file('os-image/dstack-0.6.5.json'))
    expect(d).toBe('0x8c79554388166a9b2484a13ea4ccce08a81854a0993dc27b5c3b6adcfacc9d34')
    expect(recordId(1, DSTACK, d, scopeOf())).toBe('0x309542b129a122675273ede99680762f519e369a4ab863dc950a858f2680f646')
  })
  it('GATEWAY release-2026.12.03.1', () => {
    const d = digestOf(0, file('gateway/release-2026.12.03.1.json'))
    expect(d).toBe('0x817854452dd391efd049e5871f3a6a4ea49fc330e736a8da123b1f23cc4b4bbe')
    expect(recordId(0, DSTACK, d, scopeOf())).toBe('0xeccf9d575614d06c1a4b817e3935fa94d53fd1dcd99c80219d1a1f03d1ab6750')
  })
})

describe('digestOf', () => {
  it('PROVIDER_OS_IMAGE: the OS image rule, its own id', () => {
    const f = file('os-image/dstack-0.6.5.json')
    const d = digestOf(3, f)
    expect(d).toBe(digestOf(1, f))
    expect(recordId(3, DSTACK, d, scopeOf())).not.toBe(recordId(1, DSTACK, d, scopeOf()))
  })
  it('refuses OS measurements that are not 96 lowercase hex digits', () => {
    const bad = new TextEncoder().encode(JSON.stringify({ mrtd: 'AB', rtmr1: '', rtmr2: '' }))
    expect(() => digestOf(1, bad)).toThrow(/96 lowercase hex/)
  })
})

describe('platformName', () => {
  it('strips the padding', () => expect(platformName(DSTACK)).toBe('dstack'))
})

describe('rawContentURL', () => {
  it('maps a file at a commit to its raw bytes', () => {
    expect(
      rawContentURL('https://github.com/0gfoundation/0g-pc-trust/blob/6b1065da6f9e2ff4cb6b3d7b096909329752e1ff/registry/staging/os-image/dstack-0.6.5.json'),
    ).toBe('https://raw.githubusercontent.com/0gfoundation/0g-pc-trust/6b1065da6f9e2ff4cb6b3d7b096909329752e1ff/registry/staging/os-image/dstack-0.6.5.json')
  })
  it('refuses a branch, whose file can change', () => {
    expect(rawContentURL('https://github.com/0gfoundation/0g-pc-trust/blob/main/registry/staging/records.json')).toBeNull()
  })
})

describe('stateOf', () => {
  const r = { eff: 100n, ret: 0n, rev: 0n, compromisedFrom: 0n }
  it('in its timelock until eff', () => expect(stateOf(r, 99n)).toEqual({ key: 'timelock', block: 100n }))
  it('in force from eff', () => expect(stateOf(r, 100n)).toEqual({ key: 'in-force', block: 100n }))
  it('retired', () => expect(stateOf({ ...r, ret: 150n }, 200n)).toEqual({ key: 'retired', block: 150n }))
  it('revoked over retired', () => expect(stateOf({ ...r, ret: 150n, rev: 160n }, 200n).key).toBe('revoked'))
  it('compromised over revoked, from its block', () =>
    expect(stateOf({ ...r, rev: 160n, compromisedFrom: 120n }, 200n)).toEqual({ key: 'compromised', block: 120n }))
})

describe('foldRecords', () => {
  const at = (name: string, l: Partial<{ eff: bigint; ret: bigint; rev: bigint; compromisedFrom: bigint }>) => ({
    name, eff: 1n, ret: 0n, rev: 0n, compromisedFrom: 0n, ...l,
  })
  const rs = [
    at('in force', {}),
    at('retired', { ret: 5n }),
    at('timelock', { eff: 50n }),
    at('revoked', { rev: 6n }),
    at('compromised', { rev: 7n, compromisedFrom: 2n }),
  ]
  it('folds retired and revoked, keeps the rest in order', () => {
    const { shown, folded } = foldRecords(rs, 10n)
    expect(shown.map((r) => r.name)).toEqual(['in force', 'timelock', 'compromised'])
    expect(folded.map((r) => r.name)).toEqual(['retired', 'revoked'])
  })
})

describe('groupRecords', () => {
  const A = '0x1111111111111111111111111111111111111111'
  const B = '0x2222222222222222222222222222222222222222'
  const rec = (id: string, kind: number, eff: bigint, extra: { ret?: bigint; provider?: string } = {}) => ({
    id,
    kind,
    eff,
    ret: extra.ret ?? 0n,
    rev: 0n,
    compromisedFrom: 0n,
    scope: extra.provider ? scopeOf(extra.provider) : ('0x' as const),
    scopeHash: '0x00' as const,
  })

  it('reads the provider from its scope', () => {
    expect(providerOf(scopeOf(A))).toBe(A)
    expect(providerOf('0x')).toBeUndefined()
  })

  it('groups by kind, then provider, newest first, folding what is retired', () => {
    // Published in this order: OS, provider A, gateway, provider OS, provider B, gateway again (the first retired), OS again.
    const groups = groupRecords(
      [
        rec('os1', 1, 10n),
        rec('pa', 2, 20n, { provider: A }),
        rec('gw1', 0, 30n, { ret: 50n }),
        rec('pos', 3, 35n),
        rec('pb', 2, 40n, { provider: B }),
        rec('gw2', 0, 50n),
        rec('os2', 1, 60n),
      ],
      100n,
    )
    expect(groups.map((g) => [g.key, g.shown.map((r) => r.id), g.folded.map((r) => r.id)])).toEqual([
      ['0', ['gw2'], ['gw1']],
      ['1', ['os2', 'os1'], []],
      ['3', ['pos'], []],
      [`2:${B}`, ['pb'], []],
      [`2:${A}`, ['pa'], []],
    ])
    expect(groups[3]!.provider).toBe(B)
  })
})
