import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { DSTACK, KINDS, PROVIDER_LIMIT, countStates, digestOf, foldRecords, groupByCode, groupRecords, kindInSection, kindOf, platformName, providerOf, rawContentURL, recordId, scopeOf, splitProviders, stateOf } from './records'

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
  it('PROVIDER_TEETLS_COMPOSE: kind 4, the compose rule, its own id', () => {
    expect(kindOf('PROVIDER_TEETLS_COMPOSE')).toBe(4)
    const f = file('gateway/release-2026.12.03.1.json')
    const d = digestOf(4, f)
    expect(d).toBe(digestOf(0, f))
    const ids = [0, 2, 4].map((k) => recordId(k, DSTACK, d, scopeOf()))
    expect(new Set(ids).size).toBe(3)
  })
  it('PROVIDER_TOOL_COMPOSE: kind 5, the compose rule, its own id', () => {
    expect(kindOf('PROVIDER_TOOL_COMPOSE')).toBe(5)
    const f = file('gateway/release-2026.12.03.1.json')
    const d = digestOf(5, f)
    expect(d).toBe(digestOf(0, f))
    const ids = [0, 2, 4, 5].map((k) => recordId(k, DSTACK, d, scopeOf()))
    expect(new Set(ids).size).toBe(4)
  })
  it('has a rule for every kind this page names', () => {
    const f = file('os-image/dstack-0.6.5.json')
    for (const k of KINDS.keys()) expect(digestOf(k, f)).toMatch(/^0x[0-9a-f]{64}$/)
    expect(() => digestOf(KINDS.length, f)).toThrow(/no digest rule/)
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

const rec = (id: string, kind: number, eff: bigint, extra: { ret?: bigint; rev?: bigint; compromisedFrom?: bigint; code?: string } = {}) => ({
  id,
  kind,
  eff,
  ret: extra.ret ?? 0n,
  rev: extra.rev ?? 0n,
  compromisedFrom: extra.compromisedFrom ?? 0n,
  platform: DSTACK,
  digest: `0x${extra.code ?? '00'}` as const,
})
const ids = (rs: { id: string }[]) => rs.map((r) => r.id)

describe('providerOf', () => {
  it('reads the provider from its scope', () => {
    const A = '0x1111111111111111111111111111111111111111'
    expect(providerOf(scopeOf(A))).toBe(A)
    expect(providerOf('0x')).toBeUndefined()
  })
})

describe('groupRecords', () => {
  it('groups by side and kind, newest first, folding what is retired', () => {
    // Published in this order: OS, provider code, gateway, provider OS, tool code, TeeTLS code, provider code, TeeTLS code again (the first retired), gateway again (the first retired), OS again.
    const sections = groupRecords(
      [
        rec('os1', 1, 10n),
        rec('pa', 2, 20n),
        rec('gw1', 0, 30n, { ret: 50n }),
        rec('pos', 3, 35n),
        rec('tool', 5, 35n),
        rec('tls1', 4, 36n, { ret: 45n }),
        rec('tls2', 4, 45n),
        rec('pb', 2, 40n),
        rec('gw2', 0, 50n),
        rec('new', 9, 70n),
        rec('os2', 1, 60n),
      ],
      100n,
    )
    expect(sections.map((s) => [s.title, s.groups.map((g) => [kindInSection(g.kind), ids(g.shown), ids(g.folded)])])).toEqual([
      ['Gateway', [['Code', ['gw2'], ['gw1']], ['OS image', ['os2', 'os1'], []]]],
      ['Provider', [['OS image', ['pos'], []], ['Code', ['pb', 'pa'], []], ['TeeTLS code', ['tls2'], ['tls1']], ['Tool code', ['tool'], []]]],
      ['Other', [['kind 9', ['new'], []]]],
    ])
  })
  it('leaves out a side with no record', () => {
    expect(groupRecords([rec('gw', 0, 1n)], 100n).map((s) => s.title)).toEqual(['Gateway'])
  })
})

describe('groupByCode', () => {
  it('puts one deployment, approved for many providers, in one group', () => {
    const { shown, folded } = groupByCode(
      [rec('a1', 2, 10n, { code: 'aa' }), rec('b1', 2, 20n, { code: 'bb' }), rec('a2', 2, 30n, { code: 'aa' }), rec('b2', 2, 21n, { code: 'bb' })],
      100n,
    )
    expect(shown.map((g) => ids(g.records))).toEqual([['a2', 'a1'], ['b2', 'b1']])
    expect(folded).toEqual([])
  })
  it('folds code only once no provider has it in force', () => {
    const { shown, folded } = groupByCode(
      [
        rec('old1', 2, 10n, { code: 'aa', ret: 50n }),
        rec('old2', 2, 11n, { code: 'aa', rev: 50n }),
        rec('half1', 2, 20n, { code: 'bb', ret: 50n }),
        rec('half2', 2, 21n, { code: 'bb' }),
        rec('bad', 2, 5n, { code: 'cc', rev: 50n, compromisedFrom: 6n }),
      ],
      100n,
    )
    expect(shown.map((g) => ids(g.records))).toEqual([['half2', 'half1'], ['bad']])
    expect(folded.map((g) => ids(g.records))).toEqual([['old2', 'old1']])
  })
})

describe('splitProviders', () => {
  const fine = () => false
  const many = Array.from({ length: PROVIDER_LIMIT + 4 }, (_, i) => rec(`p${i}`, 2, 10n))

  it('keeps the first few in view and the rest behind the toggle', () => {
    const { front, more } = splitProviders(many, 100n, fine)
    expect(ids(front)).toEqual(ids(many.slice(0, PROVIDER_LIMIT)))
    expect(ids(more)).toEqual(ids(many.slice(PROVIDER_LIMIT)))
  })
  it('never hides a compromised one or one something is wrong with, however many', () => {
    const bad = rec('compromised', 2, 10n, { rev: 60n, compromisedFrom: 20n })
    const { front, more } = splitProviders([...many, bad], 100n, (r) => r.id === many.at(-1)!.id)
    expect(ids(front).slice(0, 2)).toEqual([many.at(-1)!.id, 'compromised'])
    expect(front).toHaveLength(PROVIDER_LIMIT)
    expect([...front, ...more]).toHaveLength(many.length + 1)

    const all = splitProviders(many, 100n, () => true)
    expect(ids(all.front)).toEqual(ids(many))
    expect(all.more).toEqual([])
  })
  it('puts retired and revoked ones behind the toggle even when there is room', () => {
    const { front, more } = splitProviders([rec('retired', 2, 10n, { ret: 50n }), rec('live', 2, 9n), rec('revoked', 2, 8n, { rev: 50n })], 100n, fine)
    expect([ids(front), ids(more)]).toEqual([['live'], ['retired', 'revoked']])
  })
  it('shows them when nothing else is left', () => {
    const past = many.map((r) => ({ ...r, ret: 50n }))
    const { front, more } = splitProviders(past, 100n, fine)
    expect([front.length, more.length]).toEqual([PROVIDER_LIMIT, past.length - PROVIDER_LIMIT])
  })
  it('puts one still in its timelock before those in force', () => {
    expect(ids(splitProviders([...many, rec('soon', 2, 500n)], 100n, fine).front)[0]).toBe('soon')
  })
})

describe('countStates', () => {
  it('counts each state present', () => {
    expect(countStates([rec('a', 2, 1n), rec('b', 2, 1n), rec('c', 2, 1n, { rev: 5n }), rec('d', 2, 200n)], 100n)).toEqual([
      { key: 'in-force', n: 2 },
      { key: 'timelock', n: 1 },
      { key: 'revoked', n: 1 },
    ])
  })
})
