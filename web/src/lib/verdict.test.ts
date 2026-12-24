import { describe, expect, it } from 'vitest'
import {
  approvalBasis,
  CHAIN,
  codeLabel,
  headline,
  linkOutcome,
  linkReason,
  normalizeFingerprint,
  resultOf,
  STEPS,
  validityAt,
  worstTone,
  type Approval,
  type CertReport,
  type RecordReport,
  type RevocationReport,
  type StepOutcome,
} from './verdict'

const steps = (outcomes: string[]) =>
  outcomes.map((o, i) => ({ step: `V${i + 1}`, title: '', outcome: o as RecordReport['steps'][number]['outcome'], detail: '' }))

const approval = (outcome: Approval['outcome'], record_id: string, backfilled = false): Approval => ({
  source: '',
  outcome,
  detail: '',
  env: 'staging',
  chain_id: 16602,
  contract: '0xB6aE7aE1f2651e81E92889a51Ec73690AeD7C389',
  block: 69939510,
  record_id,
  backfilled,
})

const rec = (over: Partial<RecordReport>): RecordReport => ({
  quote_sha256: 'q',
  outcome: 'pass',
  steps: steps(['pass', 'pass', 'pass', 'pass', 'pass', 'pass']),
  not_before: '2026-12-03T08:54:25Z',
  not_after: '2027-03-03T08:54:24Z',
  ...over,
})

const cert = (status: CertReport['status'], records: RecordReport[]): CertReport => ({ domain: 'd', cert_sha256: 'c', status, records })

const revokedAt = (reason?: string): RevocationReport => ({ state: 'revoked', revoked_at: '2026-12-24T03:27:18Z', reason, detail: '' })

const labels = { eccf: 'release-2026.12.03.1', '3095': 'dstack-0.6.5' }

describe('labels', () => {
  it('names the release the stand-in matched, else the registry record, else the hash', () => {
    expect(codeLabel(rec({ release: 'release-2026.12.03.1' }), {})).toBe('release-2026.12.03.1')
    expect(codeLabel(rec({ compose_approval: approval('approved', 'ECCF') }), labels)).toBe('release-2026.12.03.1')
    expect(codeLabel(rec({ compose_hash: 'bb19c75e19907b84', compose_approval: approval('rejected', '0f6a') }), labels)).toBe('compose bb19c75e')
  })
})

describe('approvalBasis', () => {
  it('says which rule decided', () => {
    expect(approvalBasis(undefined, '')).toContain('Interim rule')
    expect(approvalBasis(approval('approved', 'eccf', true), 'release-2026.12.03.1')).toBe(
      'Approved in the staging registry 0xB6aE7a…, record “release-2026.12.03.1” (the certificate predates the contract, so it is judged by backfilled records)',
    )
    expect(approvalBasis(approval('rejected', '0f6a'), '')).toBe('Not approved in the staging registry 0xB6aE7a…')
    expect(approvalBasis(approval('unknown', '0f6a'), '')).toBe('The staging registry 0xB6aE7a… could not be read')
  })
})

describe('headline', () => {
  it('names the first failing step', () => {
    const r = rec({ outcome: 'fail', steps: steps(['pass', 'pass', 'pass', 'pass', 'pass', 'fail']) })
    expect(headline(cert('attestation_failed', [r]), labels)).toBe('The check failed: the code version it ran was not approved when the certificate was issued.')
  })
  it('names the first incomplete step', () => {
    const r = rec({ outcome: 'incomplete', steps: steps(['pass', 'incomplete', 'pass', 'pass', 'pass', 'pass']) })
    expect(headline(cert('attestation_incomplete', [r]), labels)).toContain('the hardware report could not be checked')
  })
  it('says what passed', () => {
    const r = rec({ release: 'release-2026.12.03.1', os_image: 'dstack-0.6.5' })
    expect(headline(cert('attested', [r]), labels)).toContain('code version release-2026.12.03.1 on the OS image dstack-0.6.5.')
  })
  it('says a revoked certificate is over, and that its evidence still verifies', () => {
    const r = rec({ release: 'release-2026.12.03.1' })
    expect(headline({ ...cert('revoked', [r]), revocation: revokedAt('cessationOfOperation') }, labels)).toBe(
      'Its CA revoked this certificate on 2026-12-24 03:27 UTC (cessationOfOperation), so it is not to be trusted from then on. Its evidence still verifies: its key was generated inside an Intel TDX trusted execution environment, on a machine running the published code version release-2026.12.03.1.',
    )
  })
  it('says a failing certificate is revoked too, without trading one for the other', () => {
    const r = rec({ outcome: 'fail', steps: steps(['pass', 'pass', 'pass', 'pass', 'pass', 'fail']) })
    expect(headline({ ...cert('attestation_failed', [r]), revocation: revokedAt() }, labels)).toBe(
      'The check failed: the code version it ran was not approved when the certificate was issued. Its CA has also revoked it, on 2026-12-24 03:27 UTC.',
    )
    expect(headline({ ...cert('no_record', []), revocation: revokedAt() }, labels)).toContain('Its CA has also revoked it')
  })
  it('says a compromised key is not to be trusted at any time', () => {
    const text = headline({ ...cert('revoked', [rec({})]), revocation: revokedAt('keyCompromise') }, labels)
    expect(text).toContain('its private key was reported compromised. When that happened is not known, so it is not to be trusted at any time.')
    expect(text).not.toContain('from then on')
  })
  it('says when only the CA could not be asked', () => {
    const c = { ...cert('attestation_incomplete', [rec({})]), revocation: { state: 'unknown', detail: 'CRL not obtained' } as RevocationReport }
    expect(headline(c, labels)).toContain('the evidence verifies, but whether the CA has revoked this certificate could not be determined')
  })
  it('has no record to rest on', () => {
    expect(headline(cert('no_record', []), labels)).toContain('holds no evidence for this certificate')
  })
})

describe('normalizeFingerprint', () => {
  const h = '05bd9f458eff6f6df0de3e5e0cf1c2a5bb84e688652a70809cbbdcd14c95c0ce'
  it('accepts what browsers and openssl print', () => {
    expect(normalizeFingerprint(h.toUpperCase().match(/../g)!.join(':'))).toBe(h)
    expect(normalizeFingerprint(`sha256 Fingerprint=${h.toUpperCase().match(/../g)!.join(':')}`)).toBe(h)
    expect(normalizeFingerprint(h.match(/../g)!.join(' '))).toBe(h)
  })
  it('refuses anything else', () => {
    expect(normalizeFingerprint(h.slice(2))).toBeNull()
    expect(normalizeFingerprint(`${h}00`)).toBeNull()
    expect(normalizeFingerprint('')).toBeNull()
  })
})

describe('validityAt, resultOf and worstTone', () => {
  it('places a time against the validity', () => {
    const r = rec({})
    expect(validityAt(r, new Date('2026-12-01T00:00:00Z'))).toBe('before')
    expect(validityAt(r, new Date('2026-12-05T00:00:00Z'))).toBe('valid')
    expect(validityAt(r, new Date('2027-04-01T00:00:00Z'))).toBe('after')
    expect(validityAt(null, new Date())).toBe('unknown')
  })
  it('is calm about a revoked certificate only when its evidence verifies', () => {
    expect(resultOf('revoked', true)).toEqual({ label: 'Revoked', tone: 'off' })
    expect(resultOf('attestation_failed', true)).toEqual({ label: 'Failed, revoked', tone: 'bad' })
    // What the check needs may just be unreachable: as much of a problem as without the revocation.
    expect(resultOf('attestation_incomplete', true, 'cessationOfOperation')).toEqual({ label: 'Incomplete, revoked', tone: 'warn' })
    expect(resultOf('attestation_incomplete', false)).toEqual({ label: 'Incomplete', tone: 'warn' })
  })
  it('is alarmed by a compromised key, whatever the evidence says', () => {
    expect(resultOf('revoked', true, 'keyCompromise')).toEqual({ label: 'Key compromised', tone: 'bad' })
    expect(resultOf('attestation_incomplete', true, 'keyCompromise')).toEqual({ label: 'Incomplete, key compromised', tone: 'bad' })
    expect(resultOf('revoked', true, 'unspecified')).toEqual({ label: 'Revoked', tone: 'off' })
  })
  it('lets a revoked certificate neither hide trouble nor cause it', () => {
    expect(worstTone(['ok', 'off'])).toBe('ok')
    expect(worstTone(['off', 'warn'])).toBe('warn')
    expect(worstTone(['warn', 'bad', 'off'])).toBe('bad')
    expect(worstTone(['off'])).toBe('off')
    expect(worstTone([])).toBe('')
  })
})

describe('the trust chain', () => {
  const rec = (outcomes: StepOutcome[]): RecordReport => ({
    quote_sha256: 'q',
    outcome: 'pass',
    steps: outcomes.map((o, i) => ({ step: `V${i + 1}`, title: '', outcome: o, detail: `d${i + 1}` })),
  })
  it('covers each of the six steps exactly once, in order', () => {
    expect(CHAIN.flatMap((l) => l.steps)).toEqual(STEPS.map((s) => s.step))
    expect(STEPS.map((s) => s.step)).toEqual(['V1', 'V2', 'V3', 'V4', 'V5', 'V6'])
  })
  it('says in plain words what every link establishes', () => {
    for (const l of CHAIN) expect(l.plain).toMatch(/\.$/)
    for (const l of CHAIN) expect(l.plain).not.toMatch(/\bV\d\b|RTMR|MRTD/)
  })
  it('takes the worst step of a link', () => {
    const r = rec(['pass', 'pass', 'incomplete', 'pass', 'skipped', 'fail'])
    expect(linkOutcome(r, ['V2', 'V3'])).toBe('incomplete')
    expect(linkOutcome(r, ['V6'])).toBe('fail')
    expect(linkOutcome(r, ['V5'])).toBe('skipped')
    expect(linkOutcome(null, ['V1'])).toBe('')
    expect(linkOutcome(rec([]), ['V1'])).toBe('')
  })
  it('says why a link did not pass', () => {
    const r = rec(['pass', 'pass', 'pass', 'pass', 'pass', 'fail'])
    expect(linkReason(r, ['V6'])).toBe('the code version it ran was not approved when the certificate was issued')
    expect(linkReason(r, ['V2', 'V3'])).toBe('')
  })
})
