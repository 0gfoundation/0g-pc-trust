import { describe, expect, it } from 'vitest'
import { atTime, countByGroup, covers, findInHistory, findOnFile, historyStart, validAt, type OnFileCert } from './check'
import type { CTStatus } from './ct'

const onFile = (sha: string, status: CTStatus, nb: string, na: string, extra: Partial<OnFileCert> = {}): OnFileCert => ({
  id: 'ct-history',
  cert_sha256: sha,
  pubkey_sha256: 'k',
  dns_names: ['router-api.0g.ai'],
  not_before: nb,
  not_after: na,
  revoked: false,
  issuer: { friendly_name: "Let's Encrypt", name: 'CN=E1' },
  status,
  first_seen: '2026-12-16T14:47:00Z',
  ...extra,
})

const at = (s: string) => new Date(s)

describe('which names cover a domain', () => {
  it('takes what the monitor takes, and nothing more', () => {
    const d = 'router-api.0g.ai'
    expect(covers(['router-api.0g.ai'], d)).toBe(true)
    expect(covers(['Router-API.0G.ai'], d)).toBe(true)
    expect(covers(['router-api.0g.ai.'], d)).toBe(true)
    expect(covers(['*.0g.ai'], d)).toBe(true)
    expect(covers(['0g.ai', 'x.router-api.0g.ai', '*.router-api.0g.ai', '*.ai'], d)).toBe(false)
    expect(covers([], d)).toBe(false)
  })
})

describe('the lookup over what is on file', () => {
  const certs = [
    // Two gateway sides; the blue one's precertificate is filed as well.
    onFile('blue', 'attested', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z', { also: ['blue-pre'] }),
    onFile('green', 'attested', '2026-12-03T00:00:00Z', '2027-03-03T00:00:00Z'),
    // An earlier gateway certificate, expired before the history began: from the archive.
    onFile('old', 'attested', '2026-08-01T00:00:00Z', '2026-10-30T00:00:00Z', { id: 'archive', first_seen: undefined }),
    onFile('wild', 'wildcard_gap', '2026-11-01T00:00:00Z', '2027-01-30T00:00:00Z'),
    onFile('listed', 'known', '2026-11-20T00:00:00Z', '2027-02-18T00:00:00Z', { reason: 'issued before archiving began' }),
    onFile('stray', 'unexplained', '2026-12-02T00:00:00Z', '2027-03-02T00:00:00Z', { first_seen: '2026-12-10T00:00:00Z' }),
  ]
  const archived = [
    { sha: 'blue', code: 'v1.4.0' },
    { sha: 'green', code: 'v1.5.0' },
    { sha: 'old', code: 'v1.4.0' },
  ]

  it('counts both ends of a validity period', () => {
    const c = certs[0]!
    expect(validAt(c, at('2026-12-01T00:00:00Z'))).toBe(true)
    expect(validAt(c, at('2027-03-01T00:00:00Z'))).toBe(true)
    expect(validAt(c, at('2026-11-30T23:59:59Z'))).toBe(false)
    expect(validAt({ not_before: '', not_after: '' }, at('2026-12-01T00:00:00Z'))).toBe(false)
  })

  it('lists every certificate valid at a time, gateway ones with their versions', () => {
    const r = atTime(certs, archived, at('2026-12-12T00:00:00Z'))
    expect(r.gateway.map((g) => [g.c.cert_sha256, g.archived.code])).toEqual([
      ['blue', 'v1.4.0'],
      ['green', 'v1.5.0'],
    ])
    expect(r.versions).toEqual(['v1.4.0', 'v1.5.0'])
    // What needs attention first, then by group.
    expect(r.others.map((c) => c.cert_sha256)).toEqual(['stray', 'listed', 'wild'])
    expect(r.valid).toHaveLength(5)
    expect(r.beforeHistory).toBe(false)
    expect(countByGroup(r.others)).toBe('1 needing attention, 1 listed with a reason, 1 wildcard')
  })

  it('matches a gateway certificate by its precertificate too', () => {
    const pre = [onFile('blue-pre', 'attested', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z', { precert: true, also: ['blue'] })]
    expect(atTime(pre, archived, at('2026-12-05T00:00:00Z')).gateway.map((g) => g.archived.sha)).toEqual(['blue'])
  })

  it('says when a time is before the history began', () => {
    expect(historyStart(certs)).toBe('2026-12-10T00:00:00Z')
    const r = atTime(certs, archived, at('2026-10-15T00:00:00Z'))
    expect(r.beforeHistory).toBe(true)
    expect(r.gateway.map((g) => g.c.cert_sha256)).toEqual(['old'])
    expect(r.versions).toEqual(['v1.4.0'])
    expect(historyStart([])).toBeNull()
    expect(atTime([], [], at('2026-10-15T00:00:00Z')).beforeHistory).toBe(false)
  })

  it('finds a certificate by any fingerprint on file for its issuance', () => {
    expect(findOnFile(certs, 'blue-pre')?.cert_sha256).toBe('blue')
    expect(findOnFile(certs, 'stray')?.status).toBe('unexplained')
    expect(findOnFile(certs, 'nope')).toBeNull()
  })

  it('looks in the chosen environment first: a wildcard is on file for each', () => {
    const history = { mainnet: certs, staging: [onFile('wild', 'wildcard_gap', '2026-11-01T00:00:00Z', '2027-01-30T00:00:00Z')], testnet: null }
    expect(findInHistory(history, 'staging', 'wild')?.env).toBe('staging')
    expect(findInHistory(history, 'mainnet', 'wild')?.env).toBe('mainnet')
    expect(findInHistory(history, 'testnet', 'wild')?.env).toBe('mainnet')
    expect(findInHistory(history, 'staging', 'blue')?.env).toBe('mainnet')
    expect(findInHistory(history, 'staging', 'nope')).toBeNull()
  })
})
