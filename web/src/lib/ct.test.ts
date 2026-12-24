import { describe, expect, it } from 'vitest'
import { certView, CT_GROUPS, CT_STATUS, groupOf, lastExpiry, tallyCT, type CTCert, type CTStatus } from './ct'
import type { CertStatus } from './verdict'

const cert = (status: CTStatus, sha = status): CTCert => ({
  cert_sha256: sha,
  pubkey_sha256: 'k',
  dns_names: ['router-api.0g.ai'],
  not_before: '2026-12-01T00:00:00Z',
  not_after: '2027-03-01T00:00:00Z',
  revoked: false,
  issuer: { friendly_name: "Let's Encrypt", name: 'CN=E1' },
  status,
})

describe('Certificate Transparency', () => {
  it('puts every status in exactly one group', () => {
    expect(groupOf('unexplained')).toBe('attention')
    expect(groupOf('bundle_failed')).toBe('attention')
    expect(groupOf('key_compromised')).toBe('attention')
    expect(groupOf('bundle_incomplete')).toBe('attention')
    expect(groupOf('attested')).toBe('verified')
    expect(groupOf('bundle_unverified')).toBe('verified')
    expect(groupOf('revoked')).toBe('revoked')
    expect(groupOf('known')).toBe('listed')
    expect(groupOf('wildcard_gap')).toBe('wildcard')
  })

  it('is ok only when nothing needs attention', () => {
    const t = tallyCT([cert('attested'), cert('known'), cert('wildcard_gap')])
    expect(t).toMatchObject({ total: 3, tone: 'ok', by: { verified: 1, listed: 1, wildcard: 1, attention: 0 } })
    expect(t.alerts).toEqual([])
  })

  it('warns on an incomplete bundle, and an unexplained or failing certificate outweighs it', () => {
    expect(tallyCT([cert('attested'), cert('bundle_incomplete')]).tone).toBe('warn')
    expect(tallyCT([cert('bundle_incomplete'), cert('unexplained')]).tone).toBe('bad')
    expect(tallyCT([cert('bundle_failed')]).alerts.map((c) => c.status)).toEqual(['bundle_failed'])
  })

  it('counts a revoked certificate as neither verified nor needing attention', () => {
    expect(tallyCT([cert('attested'), cert('revoked')])).toMatchObject({ total: 2, tone: 'ok', by: { verified: 1, revoked: 1, attention: 0 }, alerts: [] })
    const na = '2027-03-01T00:00:00Z'
    const at = '2026-12-24T00:00:00Z'
    const pending = (status: CertStatus, revokedAt?: string, revocationReason?: string) =>
      certView([cert('revoked')], [{ sha: 'new', status, notAfter: na, revokedAt, revocationReason }], '2026-12-25T00:00:00Z')
    expect(pending('revoked', at)).toMatchObject({ total: 2, verified: 0, revoked: 2, attention: 0, tone: 'ok' })
    expect(pending('attestation_incomplete')).toMatchObject({ revoked: 1, attention: 1, tone: 'warn' })
    // Revoked, and the check of its evidence did not finish: a warning, as without the revocation.
    expect(pending('attestation_incomplete', at)).toMatchObject({ revoked: 1, attention: 1, tone: 'warn' })
    // Revoked, and its evidence does not account for it.
    expect(pending('attestation_failed', at)).toMatchObject({ revoked: 1, attention: 1, tone: 'bad' })
    // Its key is out: ours or not, that needs attention.
    expect(pending('revoked', at, 'keyCompromise')).toMatchObject({ verified: 0, revoked: 1, attention: 1, tone: 'bad' })
  })

  it('counts as valid only what no CA has revoked, whatever its group', () => {
    const now = '2026-12-25T00:00:00Z'
    const at = '2026-12-20T00:00:00Z'
    const na = '2027-03-01T00:00:00Z'
    const c = (sha: string, status: CTStatus, revoked = false) => ({ ...cert(status), cert_sha256: sha, revoked })
    const a = (sha: string, status: CertStatus, revokedAt?: string, revocationReason?: string) => ({ sha, status, notAfter: na, revokedAt, revocationReason })
    const v = certView(
      [c('ok', 'attested'), c('rev', 'revoked'), c('leak', 'key_compromised'), c('part', 'bundle_incomplete'), c('fail', 'bundle_failed'), c('known', 'known', true), c('odd', 'unexplained')],
      [a('leak', 'revoked', at, 'keyCompromise'), a('part', 'attestation_incomplete', at, 'unspecified'), a('fail', 'attestation_failed', at, 'unspecified'), a('new', 'attested'), a('new-part', 'attestation_incomplete', at, 'unspecified')],
      now,
    )
    // ok, odd and new.
    expect([v.total, v.revoked, v.valid]).toEqual([9, 1, 3])
  })

  it('raises an alert for a compromised key', () => {
    expect(CT_STATUS.key_compromised.tone).toBe('bad')
    expect(tallyCT([cert('attested'), cert('key_compromised')])).toMatchObject({ tone: 'bad', by: { attention: 1, revoked: 0 } })
  })

  it('does not call evidence that could not be checked evidence that fails', () => {
    const { text } = CT_GROUPS.find((g) => g.key === 'attention')!
    expect(text).toContain('the evidence does not verify')
    expect(text).toContain('the check could not be finished')
  })

  it('finds when the last of a group expires', () => {
    expect(lastExpiry([])).toBe('')
    expect(lastExpiry([{ ...cert('known'), not_after: '2027-02-28T00:00:00Z' }, cert('known')])).toBe('2027-03-01T00:00:00Z')
  })

  it('keeps an archived certificate CT does not list yet, and folds only expired ones', () => {
    const now = '2026-12-10T04:00:00Z'
    const a = (sha: string, status: 'attested' | 'attestation_failed', notAfter: string) => ({ sha, status, notAfter })
    const v = certView(
      [{ ...cert('attested'), cert_sha256: 'in-ct' }, cert('known')],
      [
        a('in-ct', 'attested', '2027-03-01T00:00:00Z'),
        a('new-ok', 'attested', '2027-03-10T00:00:00Z'),
        a('new-bad', 'attestation_failed', '2027-03-10T00:00:00Z'),
        a('old', 'attested', '2026-12-09T00:00:00Z'),
      ],
      now,
    )
    expect(v.pending.map((c) => c.sha)).toEqual(['new-ok', 'new-bad'])
    expect(v.earlier.map((c) => c.sha)).toEqual(['old'])
    expect(v).toMatchObject({ total: 4, verified: 2, attention: 1, tone: 'bad' })
  })
})
