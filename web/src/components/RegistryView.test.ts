// /versions/'s card for provider code: one deployment, the providers it is approved for.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { keccak256, type Hex } from 'viem'
import { describe, expect, it } from 'vitest'
import type { ChainRecord } from '@/lib/chain'
import type { ContentCheck } from '@/lib/content'
import { DSTACK, PROVIDER_LIMIT, recordId, scopeOf } from '@/lib/records'
import type { ManifestRecord } from '@/lib/site'
import { CodeCard, ProviderCode } from './RegistryView'

const DIGEST: Hex = `0x${'ab'.repeat(32)}`
const provider = (i: number): Hex => `0x${String(i).padStart(40, '0')}`

function record(i: number, over: Partial<ChainRecord> = {}): ChainRecord {
  const scope = scopeOf(provider(i))
  return {
    id: recordId(2, DSTACK, DIGEST, scope),
    kind: 2,
    platform: DSTACK,
    digest: DIGEST,
    scopeHash: keccak256(scope),
    scope,
    eff: 10n,
    ret: 0n,
    rev: 0n,
    compromisedFrom: 0n,
    info: { version: 'h200-65d6c836', contentURI: 'https://example.com/file', reviewURI: 'https://github.com/o/r/pull/57' },
    activity: [],
    ...over,
  }
}

const MATCH: ContentCheck = { status: 'match', text: '{"docker_compose_file":"services: {}"}' }

function render(records: ChainRecord[], opts: { checks?: Record<Hex, ContentCheck>; unlisted?: Hex[] } = {}, component = CodeCard) {
  const listed = records.filter((r) => !opts.unlisted?.includes(r.id))
  const html = renderToStaticMarkup(
    createElement(component, {
      records,
      head: 100n,
      checks: opts.checks ?? Object.fromEntries(records.map((r) => [r.id, MATCH])),
      manifest: new Map(listed.map((r) => [r.id, { url: 'https://example.com', file: 'provider/x.json' } as ManifestRecord])),
      tx: () => null,
      at: (b: bigint) => `block ${b}`,
      addr: (a: Hex) => a,
      onShowMore: () => undefined,
    }),
  )
  const [front, rest = ''] = html.split('<details class="rest">')
  return { html, front: front!, rest, has: (part: string, i: number) => part.includes(`>${provider(i)}</span>`) }
}
const times = (s: string, x: string) => s.split(x).length - 1

describe('CodeCard', () => {
  const nine = Array.from({ length: 9 }, (_, i) => record(i))

  it('says what the providers share once, and keeps the rest behind Show more, still in the page', () => {
    const { html, front, rest, has } = render(nine)
    expect(times(html, '<strong class="version mono">h200-65d6c836</strong>')).toBe(1)
    expect(times(html, 'PR #57')).toBe(1)
    expect(html).toContain('9 providers')
    expect(nine.map((_, i) => has(front, i))).toEqual(nine.map((_, i) => i < PROVIDER_LIMIT))
    expect(nine.map((_, i) => has(rest, i))).toEqual(nine.map((_, i) => i >= PROVIDER_LIMIT))
    expect(rest).toContain(`Show ${9 - PROVIDER_LIMIT} more`)
  })

  it('counts a revoked provider on the card, though its row is behind Show more', () => {
    const { front, rest, has } = render([...nine, record(9, { rev: 50n })])
    expect(front).toContain('9 in force')
    expect(front).toContain('1 revoked')
    expect(has(rest, 9)).toBe(true)
    expect(rest).toContain('(1 retired or revoked)')
  })

  it('keeps a compromised, unlisted or mismatching provider in view, saying what is wrong on its row', () => {
    const rs = [...nine.slice(0, 8), record(8, { rev: 50n, compromisedFrom: 20n })]
    const checks: Record<Hex, ContentCheck> = Object.fromEntries(rs.map((r) => [r.id, MATCH]))
    checks[rs[7]!.id] = { status: 'mismatch', computed: '0xbad', text: 'other' }
    const { front, rest, has } = render(rs, { checks, unlisted: [rs[6]!.id] })
    for (const i of [6, 7, 8]) expect(has(front, i), String(i)).toBe(true)
    expect(front).toContain('Not in records.json')
    expect(front).toContain('File differs from what was approved')
    expect(front).toContain('1 compromised')
    expect(rest).not.toContain('Not in records.json')
  })

  it('says once that no file could be checked, without unfolding every provider', () => {
    const { html, front, has } = render(nine, { checks: Object.fromEntries(nine.map((r) => [r.id, { status: 'error', message: 'offline' }])) })
    expect(times(html, 'File not checked: could not fetch it')).toBe(1)
    expect(nine.filter((_, i) => has(front, i))).toHaveLength(PROVIDER_LIMIT)
  })

  it('credits a review only to the providers whose record names it', () => {
    const unreviewed = record(1, { info: { version: 'h200-65d6c836', contentURI: 'https://example.com/file', reviewURI: '' } })
    const other = record(2, { info: { version: 'h200-65d6c836', contentURI: 'https://example.com/file', reviewURI: 'https://github.com/o/r/pull/60' } })
    const { html } = render([record(0), unreviewed, other])
    const [card, ...rows] = html.split(/(?=<li><details class="record">)/)
    expect(card).not.toContain('Reviewed in')
    expect(rows.map((r) => /PR #\d+/.exec(r)?.[0])).toEqual(['PR #57', undefined, 'PR #60'])
  })

  it('shows the file that differs, though another provider has a matching copy', () => {
    const rs = nine.slice(0, 2)
    const { html } = render(rs, { checks: { [rs[0]!.id]: MATCH, [rs[1]!.id]: { status: 'mismatch', computed: '0xbad', text: '{"swapped":true}' } } })
    expect(html).toContain('its hash here is 0xbad')
    expect(html).toContain('swapped')
  })

  it('leaves a retired provider behind the toggle when its file could not be fetched', () => {
    const rs = [record(0), record(1, { ret: 50n })]
    const { front, rest, has } = render(rs, { checks: { [rs[0]!.id]: MATCH, [rs[1]!.id]: { status: 'error', message: 'timeout' } } })
    expect([has(front, 0), has(front, 1), has(rest, 1)]).toEqual([true, false, true])
    expect(rest).toContain('File not checked')
  })

  // A class with no rule falls back to the browser's default look.
  it('uses only classes globals.css styles', () => {
    const { html } = render([...nine, record(9, { compromisedFrom: 5n, info: { version: 'other', contentURI: '', reviewURI: '' } })], { unlisted: [nine[0]!.id] })
    const css = readFileSync(path.join(__dirname, '..', 'app', 'globals.css'), 'utf8')
    const classes = new Set([...html.matchAll(/class="([^"]*)"/g)].flatMap((m) => m[1]!.split(/\s+/)).filter((c) => c && !c.startsWith('lucide')))
    const unstyled = [...classes].filter((c) => !new RegExp(`\\.${c.replace(/[^\w-]/g, '\\$&')}(?![\\w-])`).test(css))
    expect(unstyled).toEqual([])
  })
})

describe('ProviderCode', () => {
  // One deployment per letter, newest first, each approved for the providers given.
  const code = (c: string, eff: bigint, providers: number[], over: Partial<ChainRecord> = {}) =>
    providers.map((i) => {
      const digest: Hex = `0x${c.repeat(64)}`
      const r = record(i, { digest, eff, info: { version: `code-${c}`, contentURI: 'https://example.com/file', reviewURI: '' }, ...over })
      return { ...r, id: recordId(2, DSTACK, digest, r.scope!) }
    })
  // Which deployments' cards are in view, and which are behind the deployments' toggle.
  const cards = (records: ChainRecord[], opts?: Parameters<typeof render>[1]) => {
    const { html } = render(records, opts, ProviderCode)
    const [front, rest = ''] = html.split(/<details class="rest"><summary class="show-more"><span class="closed">Show \d+ more deployments?[^<]*</)
    const names = (s: string) => [...s.matchAll(/<strong class="version mono">([^<]*)</g)].map((m) => m[1])
    return { html, front: names(front!), rest: names(rest) }
  }
  const records = [...code('a', 40n, [1]), ...code('b', 30n, [2, 3, 4, 5]), ...code('c', 20n, [6, 7]), ...code('d', 10n, [8])]

  it('sums up every deployment, shows the newest, and keeps the others behind Show more', () => {
    const { html, front, rest } = cards(records)
    expect(html).toContain('4 deployments · 8 providers, all in force')
    expect(html).toContain('Show 3 more deployments')
    expect([front, rest]).toEqual([['code-a'], ['code-b', 'code-c', 'code-d']])
  })

  it('never puts a deployment with something wrong behind the toggle', () => {
    const bad = code('c', 20n, [6, 7])
    bad[1] = { ...bad[1]!, rev: 50n, compromisedFrom: 20n }
    const compromised = cards([...records.filter((r) => r.info!.version !== 'code-c'), ...bad])
    expect([compromised.front, compromised.rest]).toEqual([['code-a', 'code-c'], ['code-b', 'code-d']])
    expect(compromised.html).toContain('4 deployments · 8 providers · approvals: 7 in force, 1 compromised')

    const last = records.at(-1)!
    expect(cards(records, { unlisted: [last.id] }).front).toEqual(['code-a', 'code-d'])
    const checks = { ...Object.fromEntries(records.map((r) => [r.id, MATCH])), [last.id]: { status: 'mismatch', computed: '0xbad', text: '{}' } as ContentCheck }
    expect(cards(records, { checks }).front).toEqual(['code-a', 'code-d'])
  })

  it('says on the toggle that a hidden deployment has a file that was not checked', () => {
    const of = (v: string) => records.filter((r) => r.info!.version === v)
    const checks: Record<Hex, ContentCheck> = Object.fromEntries(records.map((r) => [r.id, MATCH]))
    for (const r of of('code-b')) checks[r.id] = { status: 'error', message: 'offline' }
    checks[of('code-c')[0]!.id] = { status: 'unpinned' }
    const { html, rest } = cards(records, { checks })
    expect(html).toContain('Show 3 more deployments (2 with a file not checked)')
    expect(rest).toEqual(['code-b', 'code-c', 'code-d'])
    // A retired provider's file says nothing about what is approved now.
    const retired = code('d', 9n, [9], { ret: 50n })
    checks[of('code-c')[0]!.id] = MATCH
    for (const r of of('code-b')) checks[r.id] = MATCH
    checks[retired[0]!.id] = { status: 'error', message: 'offline' }
    expect(cards([...records, ...retired], { checks }).html).not.toContain('not checked)')
  })

  it('counts a provider approved for two deployments once', () => {
    expect(cards([...code('a', 40n, [1, 2]), ...code('b', 30n, [1, 2, 3])]).html).toContain('2 deployments · 3 providers, all in force')
    expect(cards(code('a', 40n, [1])).html).toContain('1 deployment · 1 provider, in force')
  })

  // Both toggles are <details class="rest">, one inside the other: a rule for one label
  // must not reach the other's.
  it('scopes each toggle\'s label to its own summary', () => {
    const css = readFileSync(path.join(__dirname, '..', 'app', 'globals.css'), 'utf8')
    const rules = [...css.matchAll(/details\.rest[^,{]*\.(?:opened|closed)/g)].map((m) => m[0])
    expect(rules).toHaveLength(2)
    for (const r of rules) expect(r).toContain('> summary')
  })
})
