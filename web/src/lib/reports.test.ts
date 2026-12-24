import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'

// reports.ts reads REPORTS_DIR when it is loaded: each test loads it afresh.
async function withReports(files: Record<string, unknown>) {
  const dir = mkdtempSync(path.join(tmpdir(), 'reports-'))
  for (const [name, v] of Object.entries(files)) writeFileSync(path.join(dir, name), JSON.stringify(v))
  vi.stubEnv('REPORTS_DIR', dir)
  vi.resetModules()
  return import('./reports')
}

const onFile = (sha: string, dns_names: string[]) => ({
  id: 'ct-history',
  cert_sha256: sha,
  pubkey_sha256: 'k',
  dns_names,
  not_before: '2026-12-01T00:00:00Z',
  not_after: '2027-03-01T00:00:00Z',
  revoked: false,
  issuer: { friendly_name: "Let's Encrypt", name: 'CN=E1' },
  status: 'known',
})

describe('the history report', () => {
  afterEach(() => vi.unstubAllEnvs())

  it('takes the names the monitor accepts: any case, a trailing dot, a wildcard', async () => {
    const { historyReport } = await withReports({
      'mainnet.history.json': [
        onFile('a', ['Router-API.0g.ai']),
        onFile('b', ['router-api.0g.ai.']),
        onFile('c', ['*.0G.ai']),
      ],
    })
    expect(historyReport('mainnet')?.map((c) => c.cert_sha256).sort()).toEqual(['a', 'b', 'c'])
  })

  it('refuses a report for another domain', async () => {
    const { historyReport } = await withReports({ 'mainnet.history.json': [onFile('a', ['router-api-staging.0g.ai'])] })
    expect(() => historyReport('mainnet')).toThrow(/not for router-api\.0g\.ai/)
  })

  it('is null without a report', async () => {
    const { historyReport } = await withReports({})
    expect(historyReport('mainnet')).toBeNull()
  })
})

describe('a certificate as a list shows it', () => {
  const report = (status: string, revocation?: object) => ({ domain: 'd', cert_sha256: 'c', status, records: [], revocation }) as never
  const revoked = { state: 'revoked', revoked_at: '2026-12-24T03:27:18Z', reason: 'cessationOfOperation', detail: '' }

  it('carries when its CA revoked it, whatever its status', async () => {
    const { summarize } = await import('./reports')
    expect(summarize('mainnet', report('revoked', revoked), {}, '')).toMatchObject({ label: 'Revoked', tone: 'off', revokedAt: '2026-12-24T03:27:18Z' })
    expect(summarize('mainnet', report('attestation_failed', revoked), {}, '')).toMatchObject({ label: 'Failed, revoked', tone: 'bad', revokedAt: '2026-12-24T03:27:18Z' })
    expect(summarize('mainnet', report('revoked', { ...revoked, reason: 'keyCompromise' }), {}, '')).toMatchObject({ label: 'Key compromised', tone: 'bad', revocationReason: 'keyCompromise' })
    expect(summarize('mainnet', report('attested', { state: 'not_revoked', detail: '' }), {}, '')).not.toHaveProperty('revokedAt')
  })
})

describe('the version the gateway runs', () => {
  const c = (sha: string, code: string, over: object = {}) => ({ sha, code, status: 'attested', ...over }) as never
  const gone = { status: 'revoked', revokedAt: '2026-12-24T03:27:18Z' }

  const now = '2026-12-25T00:00:00Z'

  it('is that of the newest certificate not revoked', async () => {
    const { newestInForce, runningVersion } = await import('./reports')
    expect(runningVersion([c('new', 'v3'), c('old', 'v2')], now)).toBe('v3')
    expect(runningVersion([c('new', 'v3', gone), c('old', 'v2')], now)).toBe('v2')
    // Its evidence says something else, but its CA has revoked it all the same.
    expect(newestInForce([c('new', 'v3', { ...gone, status: 'attestation_incomplete' }), c('old', 'v2')], now)).toMatchObject({ sha: 'old' })
  })

  it('is not that of an expired certificate', async () => {
    const { newestInForce, runningVersion } = await import('./reports')
    const old = c('old', 'v1', { notAfter: '2026-12-01T00:00:00Z' })
    expect(newestInForce([c('new', 'v3', { ...gone, notAfter: '2027-03-01T00:00:00Z' }), old], now)).toBeUndefined()
    expect(runningVersion([c('new', 'v3', gone), old], now)).toBe('None: every certificate is revoked or has expired')
    expect(runningVersion([old], now)).toBe('None: every certificate has expired')
  })

  it('is not all well when none is in force', async () => {
    const { envTone } = await import('./reports')
    expect(envTone([c('new', 'v3', { ...gone, tone: 'off' })], 'ok', now)).toBe('warn')
    expect(envTone([c('new', 'v3', { ...gone, tone: 'off' }), c('old', 'v2', { tone: 'ok', notAfter: '2026-12-01T00:00:00Z' })], 'ok', now)).toBe('warn')
    expect(envTone([c('new', 'v3', { tone: 'ok' }), c('old', 'v2', { ...gone, tone: 'off' })], 'ok', now)).toBe('ok')
  })

  it('is none, said outright, when every certificate is revoked', async () => {
    const { runningVersion } = await import('./reports')
    expect(runningVersion([c('new', 'v3', gone), c('old', 'v2', gone)], now)).toBe('None: every certificate is revoked')
    expect(runningVersion([], now)).toBe('—')
  })
})

describe('a certificate with the key of one revoked for a compromised key', () => {
  const doc = (certificates: object[]) => ({ domain: 'router-api.0g.ai', certificates })
  const cert = (sha: string, extra: object = {}) => ({ domain: 'router-api.0g.ai', cert_sha256: sha, status: 'attested', records: [], ...extra })
  const reason = 'same public key as lost…, which is revoked by its CA on 2026-12-20 (keyCompromise)'
  const own = { state: 'revoked', revoked_at: '2026-12-20T00:00:00Z', reason: 'keyCompromise', detail: '' }

  it('is compromised wherever it is shown, as the monitor says', async () => {
    const files = {
      'mainnet.json': doc([cert('kept'), cert('lost', { status: 'revoked', revocation: own }), cert('fine')]),
      'mainnet.ct.json': [{ ...onFile('kept', ['router-api.0g.ai']), status: 'key_compromised', reason }],
      'mainnet.history.json': [{ ...onFile('lost-pre', ['router-api.0g.ai']), status: 'key_compromised', reason: 'pcverify: …', also: ['lost'] }],
    }
    const { envReport, isVerified, certReport } = await withReports(files)
    const by = Object.fromEntries(envReport('mainnet').certs.map((c) => [c.sha, c]))
    expect(by.kept).toMatchObject({ label: 'Key compromised', tone: 'bad', leakedWith: reason })
    expect(by.kept!.headline).toContain('not to be trusted at any time')
    // The certificate page reads the report itself.
    expect(certReport('mainnet', 'kept')).toMatchObject({ leaked_with: reason })
    expect([isVerified(by.kept!), isVerified(by.fine!)]).toEqual([false, true])
    // Its own revocation says it already.
    expect(by.lost).not.toHaveProperty('leakedWith')
  })

  it('is, by the certificates on file, once Certificate Transparency no longer lists it', async () => {
    const { envReport } = await withReports({
      'mainnet.json': doc([cert('kept')]),
      'mainnet.history.json': [{ ...onFile('kept-pre', ['router-api.0g.ai']), status: 'key_compromised', reason, also: ['kept'] }],
    })
    expect(envReport('mainnet').certs[0]).toMatchObject({ label: 'Key compromised', leakedWith: reason })
  })
})

describe("the CA's list a certificate was not on", () => {
  it('is published with when it was read, for the next build', async () => {
    const list = { url: 'http://crl.example/1.crl', this_update: '2026-12-24T03:28:00Z', next_update: '2027-01-02T03:28:00Z' }
    const cert = (sha: string, revocation: object) => ({ domain: 'router-api.0g.ai', cert_sha256: sha, status: 'attested', records: [], revocation })
    const { envReport } = await withReports({
      'mainnet.json': {
        domain: 'router-api.0g.ai',
        generated_at: '2026-12-24T07:00:00Z',
        certificates: [
          cert('now', { state: 'not_revoked', ...list, detail: '' }),
          cert('before', { state: 'not_revoked', ...list, recorded: true, read_at: '2026-12-24T05:00:00Z', detail: '' }),
          cert('unread', { state: 'unknown', detail: '' }),
        ],
      },
    })
    const by = Object.fromEntries(envReport('mainnet').certs.map((c) => [c.sha, c.notRevoked]))
    expect(by).toEqual({ now: { ...list, read_at: '2026-12-24T07:00:00Z' }, before: { ...list, read_at: '2026-12-24T05:00:00Z' }, unread: undefined })
  })
})

describe('a revocation Cert Spotter reports and pcverify did not read', () => {
  const at = '2026-12-20T00:00:00Z'
  const cert = (sha: string, status: string, outcome: string, revocation?: object) => ({
    domain: 'router-api.0g.ai',
    cert_sha256: sha,
    status,
    records: [{ quote_sha256: 'q', outcome, steps: [], not_before: '2026-12-01T00:00:00Z', not_after: '2027-03-01T00:00:00Z' }],
    revocation,
  })
  const listed = (sha: string, reason?: string, also?: string[]) => ({ ...onFile(sha, ['router-api.0g.ai']), revoked: true, revocation: { time: at, reason }, also })
  const files = (certificates: object[], ct: object[], history: object[] = []) => ({
    'mainnet.json': { domain: 'router-api.0g.ai', generated_at: '2026-12-24T07:00:00Z', certificates },
    'mainnet.ct.json': ct,
    'mainnet.history.json': history,
  })
  const none = { state: 'not_revoked', detail: '' }

  it('is the certificate\'s, wherever it is shown', async () => {
    const { envReport, certReport } = await withReports(
      files(
        [cert('a', 'attested', 'pass', none), cert('unread', 'attestation_incomplete', 'pass', { state: 'unknown', detail: '' }), cert('part', 'attestation_incomplete', 'incomplete', none), cert('gone', 'attested', 'pass', { state: 'expired', detail: '' }), cert('fine', 'attested', 'pass', none)],
        [listed('a', 'cessationOfOperation'), listed('unread', 'keyCompromise'), listed('part')],
        [listed('gone-pre', 'unspecified', ['gone'])],
      ),
    )
    const by = Object.fromEntries(envReport('mainnet').certs.map((c) => [c.sha, [c.label, c.revokedAt, c.revocationReason]]))
    expect(by).toEqual({
      a: ['Revoked', at, 'cessationOfOperation'],
      unread: ['Key compromised', at, 'keyCompromise'],
      part: ['Incomplete, revoked', at, 'unspecified'],
      gone: ['Revoked', at, 'unspecified'],
      fine: ['Verified', undefined, undefined],
    })
    expect(certReport('mainnet', 'a')?.revocation).toMatchObject({ state: 'revoked', reported_by: 'Cert Spotter' })
  })

  it('gives way to what pcverify read, but for a compromised key', async () => {
    const read = (reason: string) => ({ state: 'revoked', revoked_at: '2026-12-19T00:00:00Z', reason, detail: '' })
    const { envReport } = await withReports(
      files([cert('a', 'revoked', 'pass', read('cessationOfOperation')), cert('b', 'revoked', 'pass', read('cessationOfOperation')), cert('c', 'revoked', 'pass', read('keyCompromise'))], [listed('a'), listed('b', 'keyCompromise'), listed('c')]),
    )
    expect(Object.fromEntries(envReport('mainnet').certs.map((c) => [c.sha, c.revocationReason]))).toEqual({ a: 'cessationOfOperation', b: 'keyCompromise', c: 'keyCompromise' })
  })

  it('reaches the answer /check/ and the skill give', async () => {
    const { checkData } = await withReports(files([cert('a', 'attested', 'pass', none)], [listed('a', 'cessationOfOperation')], [listed('a', 'cessationOfOperation')]))
    const { lookup } = await import('./check')
    const a = lookup(checkData(), { env: 'mainnet', t: new Date('2026-12-21T00:00:00Z'), fp: 'a' })
    expect(a?.kind === 'archived' && [a.cert.label, a.notices.map((n) => n.text)]).toEqual(['Revoked', [expect.stringContaining('By that time the CA had revoked this certificate (2026-12-20 00:00 UTC)')]])
  })
})
