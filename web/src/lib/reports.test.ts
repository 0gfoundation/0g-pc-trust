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
    expect(summarize('mainnet', report('revoked', revoked), {})).toMatchObject({ label: 'Revoked', tone: 'off', revokedAt: '2026-12-24T03:27:18Z' })
    expect(summarize('mainnet', report('attestation_failed', revoked), {})).toMatchObject({ label: 'Failed, revoked', tone: 'bad', revokedAt: '2026-12-24T03:27:18Z' })
    expect(summarize('mainnet', report('attested', { state: 'not_revoked', detail: '' }), {})).not.toHaveProperty('revokedAt')
  })
})
