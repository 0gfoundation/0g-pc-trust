import { describe, expect, it } from 'vitest'
import { atTime, CHECK_DATA_FORMAT, countByGroup, covers, findInHistory, findOnFile, historyStart, lookup, revokedBy, validAt, type CertSummary, type CheckData, type OnFileCert } from './check'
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
    { sha: 'blue', code: 'v1.4.0', status: 'attested' as const },
    { sha: 'green', code: 'v1.5.0', status: 'attested' as const },
    { sha: 'old', code: 'v1.4.0', status: 'attested' as const },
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

describe('the answer /check/ gives', () => {
  const history = [
    onFile('blue', 'attested', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z', { also: ['blue-pre'] }),
    onFile('green', 'attested', '2026-12-03T00:00:00Z', '2027-03-03T00:00:00Z'),
    onFile('wild', 'wildcard_gap', '2026-11-01T00:00:00Z', '2027-01-30T00:00:00Z', { dns_names: ['*.0g.ai'] }),
    onFile('listed', 'known', '2026-11-20T00:00:00Z', '2027-02-18T00:00:00Z', { reason: 'issued before archiving began' }),
    onFile('stray', 'unexplained', '2026-12-02T00:00:00Z', '2027-03-02T00:00:00Z', { first_seen: '2026-12-10T00:00:00Z' }),
  ]
  const summary = (env: string, sha: string, code: string, nb: string, na: string, status: CertSummary['status'] = 'attested'): CertSummary => ({
    env,
    domain: env === 'mainnet' ? 'router-api.0g.ai' : 'router-api-staging.0g.ai',
    sha,
    status,
    label: status === 'attested' ? 'Verified' : 'Failed',
    tone: status === 'attested' ? 'ok' : 'bad',
    headline: `headline of ${sha}`,
    notBefore: nb,
    notAfter: na,
    issued: nb,
    code,
    os: '',
    appId: '',
    instanceId: '',
    links: [],
  })
  const data: CheckData = {
    format: CHECK_DATA_FORMAT,
    generated_at: '2026-12-16T10:41:00Z',
    inputs: { evidence_commit: 'e', pcverify_commit: 'p' },
    envs: [
      { env: 'mainnet', domain: 'router-api.0g.ai', internal: false },
      { env: 'staging', domain: 'router-api-staging.0g.ai', internal: true },
    ],
    certs: [
      summary('mainnet', 'blue', 'v1.4.0', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z'),
      summary('mainnet', 'green', 'v1.5.0', '2026-12-03T00:00:00Z', '2027-03-03T00:00:00Z'),
      summary('staging', 'sblue', 'v1.6.0', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z', 'attestation_failed'),
    ],
    history: {
      mainnet: history,
      staging: [onFile('wild', 'wildcard_gap', '2026-11-01T00:00:00Z', '2027-01-30T00:00:00Z', { dns_names: ['*.0g.ai'] })],
    },
  }
  const q = (env: string, t: string | null, fp: string | null) => ({ env, t: t ? at(t) : null, fp })

  it('answers nothing without a time or a fingerprint', () => {
    expect(lookup(data, q('mainnet', null, null))).toBeNull()
  })

  it('speaks with the verdict of an archived certificate, found by its precertificate too', () => {
    const a = lookup(data, q('mainnet', '2026-12-12T00:00:00Z', 'blue-pre'))
    expect(a?.kind).toBe('archived')
    if (a?.kind !== 'archived') return
    expect([a.cert.sha, a.cert.code, a.outside]).toEqual(['blue', 'v1.4.0', null])
    const late = lookup(data, q('mainnet', '2027-04-01T00:00:00Z', 'blue'))
    expect(late?.kind === 'archived' && late.outside).toBe('after')
    const early = lookup(data, q('mainnet', '2026-11-01T00:00:00Z', 'blue'))
    expect(early?.kind === 'archived' && [early.outside, early.notices]).toEqual([
      'before',
      [{ tone: 'warn', text: 'That time is before this certificate became valid (2026-12-01 00:00 UTC), so the request cannot have used it. Check the time or the fingerprint.' }],
    ])
    // Another environment's certificate: the answer says so by cert.env.
    const other = lookup(data, q('mainnet', null, 'sblue'))
    expect(other?.kind === 'archived' && [other.env, other.cert.env, other.notices]).toEqual([
      'mainnet',
      'staging',
      [{ tone: 'info', text: 'This certificate is for router-api-staging.0g.ai (staging), not the service you chose.' }],
    ])
  })

  it('says what accounts for a certificate on file that no archive holds', () => {
    const stray = lookup(data, q('mainnet', null, 'stray'))
    expect(stray?.kind).toBe('on_file')
    if (stray?.kind !== 'on_file') return
    expect([stray.tone, stray.headline]).toEqual(['bad', 'Nothing explains this certificate.'])
    expect(stray.text).toContain('If your connection used it, report it.')
    const listed = lookup(data, q('mainnet', null, 'listed'))
    expect(listed?.kind === 'on_file' && [listed.tone, listed.text]).toEqual([
      'warn',
      'It is listed in the records repository with a public reason: issued before archiving began. A connection that used it was not served by a gateway machine.',
    ])
    const wild = lookup(data, q('staging', null, 'wild'))
    expect(wild?.kind === 'on_file' && [wild.foundIn, wild.headline]).toEqual(['staging', 'This is a wildcard certificate, not obtained inside a gateway machine.'])
    expect(wild?.kind === 'on_file' && wild.text).toContain('It is for *.0g.ai. Whoever holds it can serve router-api-staging.0g.ai')
    // A staging lookup for a certificate on file only for mainnet.
    const elsewhere = lookup(data, q('staging', null, 'listed'))
    expect(elsewhere?.kind === 'on_file' && [elsewhere.env, elsewhere.foundIn, elsewhere.notices]).toEqual([
      'staging',
      'mainnet',
      [{ tone: 'info', text: 'This certificate is on file for the mainnet service, not the one you chose.' }],
    ])
  })

  it('lists what could have served a request at a time, and the versions', () => {
    const a = lookup(data, q('mainnet', '2026-12-12T00:00:00Z', null))
    expect(a?.kind).toBe('at_time')
    if (a?.kind !== 'at_time') return
    expect(a.gateway.map((c) => c.sha)).toEqual(['blue', 'green'])
    expect(a.versions).toEqual(['v1.4.0', 'v1.5.0'])
    expect(a.others.map((c) => c.cert_sha256)).toEqual(['stray', 'listed', 'wild'])
    expect([a.valid, a.tone, a.headline, a.beforeHistory, a.historyStart]).toEqual([5, 'bad', 'Whichever gateway machine served it, it verified.', false, '2026-12-10T00:00:00Z'])
    expect(a.text).toBe(
      'At 2026-12-12 00:00 UTC, 2 certificates obtained inside gateway machines were valid for router-api.0g.ai. The gateway runs blue and green sides, each with its own certificate; a request that reached it was served by one of them.' +
        ' 3 other certificates were valid then (1 needing attention, 1 listed with a reason, 1 wildcard): a server holding one could have answered for router-api.0g.ai instead. The fingerprint of your connection tells which certificate it used.',
    )
  })

  it('says when nothing on file was valid, and when the time is before the history', () => {
    const a = lookup(data, q('mainnet', '2026-06-01T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.valid, a.tone, a.headline, a.beforeHistory]).toEqual([
      0,
      'warn',
      'No certificate on file for router-api.0g.ai was valid at 2026-06-01 00:00 UTC.',
      true,
    ])
    expect(a?.kind === 'at_time' && a.text).toBe('If that is within the last hour, it may not have been checked yet (results as of 2026-12-16 10:41 UTC).')
  })

  it('looks a time up over the archive alone where there is no history', () => {
    const noHistory = { ...data, history: { mainnet: null, staging: null } }
    const a = lookup(noHistory, q('staging', '2026-12-12T00:00:00Z', null))
    expect(a?.kind).toBe('archived_at_time')
    if (a?.kind !== 'archived_at_time') return
    expect([a.valid.map((c) => c.sha), a.tone, a.headline]).toEqual([['sblue'], 'warn', 'Not every certificate valid then verified. A fingerprint tells which one you had.'])
  })

  it('says a fingerprint is nowhere on file, with what was valid at the time', () => {
    const a = lookup(data, q('mainnet', '2026-12-12T00:00:00Z', 'nope'))
    expect(a?.kind).toBe('not_found')
    if (a?.kind !== 'not_found') return
    expect([a.fp, a.history, a.atTime?.kind, a.atTime?.versions]).toEqual(['nope', true, 'at_time', ['v1.4.0', 'v1.5.0']])
    const noTime = lookup(data, q('mainnet', null, 'nope'))
    expect(noTime?.kind === 'not_found' && noTime.atTime).toBeNull()
    const archiveOnly = lookup({ ...data, history: { mainnet: null } }, q('mainnet', '2026-12-12T00:00:00Z', 'nope'))
    expect(archiveOnly?.kind === 'not_found' && [archiveOnly.history, archiveOnly.atTime]).toEqual([false, null])
  })

  // The blue side's release was retired, and its certificate revoked at the CA.
  const REVOKED = '2026-12-14T09:00:00Z'
  const withBlue = (over: Partial<CertSummary>): CheckData => ({
    ...data,
    certs: data.certs.map((c) => (c.sha === 'blue' ? { ...c, ...over } : c)),
    history: { ...data.history, mainnet: history.filter((c) => c.status !== 'unexplained') },
  })
  const retired = withBlue({ status: 'revoked', label: 'Revoked', tone: 'off', revokedAt: REVOKED, revocationReason: 'cessationOfOperation' })

  it('dates a revocation from the moment the CA gives', () => {
    expect(revokedBy({ status: 'revoked', revokedAt: REVOKED }, at('2026-12-14T08:59:59Z'))).toBe(false)
    expect(revokedBy({ status: 'revoked', revokedAt: REVOKED }, at(REVOKED))).toBe(true)
    // Revoked, with no time to tell by: never called good.
    expect(revokedBy({ status: 'revoked' }, at('2026-12-01T00:00:00Z'))).toBe(true)
    expect(revokedBy({ status: 'attested' }, at(REVOKED))).toBe(false)
  })

  it('counts a certificate revoked later as good at the time', () => {
    const a = lookup(retired, q('mainnet', '2026-12-12T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.gateway.map((c) => c.sha), a.revoked, a.versions, a.tone, a.headline]).toEqual([
      ['blue', 'green'],
      [],
      ['v1.4.0', 'v1.5.0'],
      'ok',
      'Whichever gateway machine served it, it verified.',
    ])
    const fp = lookup(retired, q('mainnet', '2026-12-12T00:00:00Z', 'blue'))
    expect(fp?.kind === 'archived' && fp.notices).toEqual([
      { tone: 'info', text: 'That time is before the CA revoked this certificate (2026-12-14 09:00 UTC), so it was still good then.' },
    ])
  })

  it('keeps one revoked by then apart, without an alarm for the side still in force', () => {
    const a = lookup(retired, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(a?.kind).toBe('at_time')
    if (a?.kind !== 'at_time') return
    expect([a.gateway.map((c) => c.sha), a.revoked.map((c) => c.sha), a.versions, a.valid, a.tone]).toEqual([['green'], ['blue'], ['v1.5.0'], 4, 'ok'])
    expect(a.text).toContain(
      ' 1 gateway certificate that had not expired had been revoked at the CA by then: a connection that used it should not have been trusted, though most browsers do not check.',
    )
    const fp = lookup(retired, q('mainnet', '2026-12-15T00:00:00Z', 'blue'))
    expect(fp?.kind === 'archived' && fp.notices).toEqual([
      {
        tone: 'warn',
        text: 'By that time the CA had revoked this certificate (2026-12-14 09:00 UTC), so a connection that used it should not have been trusted. Most browsers do not check, and accept it until it expires.',
      },
    ])
    // The revoked one could have served the request: the headline must not vouch for it.
    expect(a.headline).toBe('The gateway certificates still in force then verified; others had been revoked. A fingerprint tells which one you had.')
    expect(a.text).toContain('served by one of them, or by one revoked by then.')
    // Outside its validity the time is wrong, and the revocation is beside the point.
    const late = lookup(retired, q('mainnet', '2027-04-01T00:00:00Z', 'blue'))
    expect(late?.kind === 'archived' && late.notices.map((n) => n.text)).toEqual([expect.stringContaining('after this certificate expired')])
  })

  it('says the same over the archive alone', () => {
    const archive = (d: CheckData, t: string) => lookup({ ...d, history: { mainnet: null } }, q('mainnet', t, null))
    const a = archive(retired, '2026-12-15T00:00:00Z')
    expect(a?.kind === 'archived_at_time' && [a.valid.map((c) => c.sha), a.revoked.map((c) => c.sha), a.tone, a.headline]).toEqual([
      ['green'],
      ['blue'],
      'ok',
      'The certificates still in force then verified; others had been revoked. A fingerprint tells which one you had.',
    ])
    const other = archive(withBlue({ status: 'revoked', revokedAt: REVOKED, revocationReason: 'unspecified' }), '2026-12-15T00:00:00Z')
    expect(other?.kind === 'archived_at_time' && other.tone).toBe('warn')
    const leaked = archive(withBlue({ status: 'revoked', revokedAt: REVOKED, revocationReason: 'keyCompromise' }), '2026-12-12T00:00:00Z')
    expect(leaked?.kind === 'archived_at_time' && [leaked.tone, leaked.headline]).toEqual(['warn', 'Not every certificate valid then can be trusted. A fingerprint tells which one you had.'])
  })

  it('warns beside a revocation that is not one of ours', () => {
    const a = lookup(withBlue({ status: 'revoked', revokedAt: REVOKED, revocationReason: 'unspecified' }), q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.revoked.map((c) => c.sha), a.tone]).toEqual([['blue'], 'warn'])
  })

  it('never calls a certificate with a compromised key good, at any time', () => {
    const leaked = withBlue({ status: 'revoked', label: 'Key compromised', tone: 'bad', revokedAt: REVOKED, revocationReason: 'keyCompromise' })
    const before = lookup(leaked, q('mainnet', '2026-12-12T00:00:00Z', null))
    expect(before?.kind === 'at_time' && [before.gateway.map((c) => c.sha), before.tone, before.headline]).toEqual([
      ['blue', 'green'],
      'warn',
      'Not every gateway certificate valid then can be trusted. A fingerprint tells which one you had.',
    ])
    expect(before?.kind === 'at_time' && before.text).toContain('The private key of 1 of these certificates has been reported compromised. When it was compromised is not known')
    const notices = (t: string, d = leaked) => {
      const a = lookup(d, q('mainnet', t, 'blue'))
      return a?.kind === 'archived' ? a.notices : null
    }
    expect(notices('2026-12-12T00:00:00Z')).toEqual([
      {
        tone: 'warn',
        text: 'The CA revoked this certificate (2026-12-14 09:00 UTC) because its private key was reported compromised. When it was compromised is not known, so whether a connection that used it could be trusted cannot be determined.',
      },
    ])
    // Once revoked there is nothing to wonder about.
    expect(notices('2026-12-15T00:00:00Z')?.[0]?.text).toContain('By that time the CA had revoked this certificate')
    const after = lookup(leaked, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(after?.kind === 'at_time' && after.tone).toBe('warn')
  })

  it('distrusts a verified certificate whose key another one was revoked for', () => {
    const reason = 'same public key as cccc…, which is revoked by its CA on 2026-12-14 (keyCompromise)'
    const shared = withBlue({ leakedWith: reason })
    shared.history.mainnet = [...shared.history.mainnet!, { ...history[1]!, cert_sha256: 'sib', status: 'key_compromised', reason, not_before: '2027-02-01T00:00:00Z' }]
    const a = lookup(shared, q('mainnet', '2026-12-12T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.tone, a.headline]).toEqual(['warn', 'Not every gateway certificate valid then can be trusted. A fingerprint tells which one you had.'])
    const fp = lookup(shared, q('mainnet', '2026-12-12T00:00:00Z', 'blue'))
    expect(fp?.kind === 'archived' && fp.notices.map((n) => n.text)).toEqual([expect.stringContaining(`reported compromised (${reason})`)])
    const noTime = lookup(shared, q('mainnet', null, 'blue'))
    expect(noTime?.kind === 'archived' && noTime.notices).toHaveLength(1)
    const sib = lookup(shared, q('mainnet', null, 'sib'))
    expect(sib?.kind === 'on_file' && [sib.tone, sib.headline]).toEqual(['bad', "This certificate's private key was reported compromised."])
  })

  it('says so when the key of a certificate revoked by then was compromised, by its own revocation or another', () => {
    const t = '2026-12-15T00:00:00Z'
    const reason = 'same public key as cccc…, which is revoked by its CA on 2026-12-14 (keyCompromise)'
    for (const extra of [{ revocationReason: 'cessationOfOperation', leakedWith: reason }, { revocationReason: 'keyCompromise' }]) {
      const d = withBlue({ status: 'revoked', revokedAt: REVOKED, ...extra })
      const a = lookup(d, q('mainnet', t, null))
      expect(a?.kind === 'at_time' && [a.revoked.map((c) => c.sha), a.tone]).toEqual([['blue'], 'warn'])
      expect(a?.kind === 'at_time' && a.text).toContain('The private key of that certificate has been reported compromised.')
      const archive = lookup({ ...d, history: {} }, q('mainnet', t, null))
      expect(archive?.kind === 'archived_at_time' && [archive.tone, archive.text]).toEqual(['warn', expect.stringContaining('The private key of that certificate has been reported compromised.')])
    }
    const fp = lookup(withBlue({ status: 'revoked', revokedAt: REVOKED, revocationReason: 'cessationOfOperation', leakedWith: reason }), q('mainnet', t, 'blue'))
    expect(fp?.kind === 'archived' && fp.notices.map((n) => n.text)).toEqual([
      `This certificate's private key was reported compromised (${reason}).`,
      expect.stringContaining('By that time the CA had revoked this certificate'),
    ])
  })

  it('says of a certificate not archived whether it or the one with its key was revoked', () => {
    const answer = (status: CTStatus, revoked: boolean) => {
      const d = withBlue({})
      d.history.mainnet = [...d.history.mainnet!, { ...history[1]!, cert_sha256: 'sib', status, revoked, reason: 'why' }]
      const a = lookup(d, q('mainnet', null, 'sib'))
      return a?.kind === 'on_file' ? a : null
    }
    expect(answer('revoked', true)?.headline).toBe('Its CA has revoked this certificate, which has the key of a certificate obtained inside a gateway machine.')
    expect(answer('revoked', false)?.headline).toBe('This certificate has the key of a gateway certificate that its CA has revoked.')
    expect(answer('revoked', true)?.notices).toEqual([])
    const when = (t: string | null) => {
      const d = withBlue({})
      d.history.mainnet = [...d.history.mainnet!, { ...history[1]!, cert_sha256: 'sib', status: 'revoked', revoked: true, revocation: { time: REVOKED, reason: 'unspecified' } }]
      const a = lookup(d, q('mainnet', t, 'sib'))
      return a?.kind === 'on_file' ? a.text : ''
    }
    expect(when('2026-12-15T00:00:00Z')).toContain('It was revoked 2026-12-14 09:00 UTC (unspecified). A connection made since should not have been trusted.')
    expect(when('2026-12-12T00:00:00Z')).toContain('The time you gave is before that.')
    // Where its status is about something else, a notice says it.
    for (const s of ['known', 'unexplained', 'bundle_incomplete', 'wildcard_gap'] as const) {
      expect(answer(s, true)?.notices).toEqual([{ tone: 'warn', text: expect.stringContaining('Its CA has revoked this certificate') }])
      expect(answer(s, false)?.notices).toEqual([])
    }
  })

  it.each(['attestation_incomplete', 'attestation_failed'] as const)('says a certificate that is %s had been revoked by then', (status) => {
    const d = withBlue({ status, revokedAt: REVOKED, revocationReason: 'cessationOfOperation' })
    const notices = (t: string) => {
      const a = lookup(d, q('mainnet', t, 'blue'))
      return a?.kind === 'archived' ? a.notices.map((n) => [n.tone, n.text]) : null
    }
    expect(notices('2026-12-15T00:00:00Z')).toEqual([['warn', expect.stringContaining('By that time the CA had revoked this certificate (2026-12-14 09:00 UTC)')]])
    // Before it, only its own result speaks: it is not "still good".
    expect(notices('2026-12-12T00:00:00Z')).toEqual([])
    const a = lookup(d, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(a?.kind === 'at_time' && a.text).toContain('1 of them had been revoked at the CA by then.')
  })

  it('says when every gateway certificate valid then had been revoked', () => {
    const only = { ...retired, history: { ...retired.history, mainnet: [history[0]!] } }
    const a = lookup(only, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.gateway, a.versions, a.tone, a.headline]).toEqual([[], [], 'warn', 'Every certificate from a gateway machine that was valid then had been revoked.'])
    const archive = lookup({ ...only, certs: retired.certs.filter((c) => c.sha !== 'green'), history: { mainnet: null } }, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(archive?.kind === 'archived_at_time' && [archive.valid, archive.revoked.map((c) => c.sha), archive.tone, archive.headline]).toEqual([
      [],
      ['blue'],
      'warn',
      'Every archived certificate valid then had been revoked.',
    ])
  })

  it('keeps a revoked certificate whose evidence fails in sight', () => {
    const failed = withBlue({ status: 'attestation_failed', label: 'Failed, revoked', tone: 'bad', revokedAt: REVOKED })
    const a = lookup(failed, q('mainnet', '2026-12-15T00:00:00Z', null))
    expect(a?.kind === 'at_time' && [a.gateway.map((c) => c.sha), a.revoked, a.tone]).toEqual([['blue', 'green'], [], 'warn'])
    // Nor does a failure become good for the time before the revocation.
    const before = lookup(failed, q('mainnet', '2026-12-12T00:00:00Z', null))
    expect(before?.kind === 'at_time' && before.tone).toBe('warn')
  })

  it('survives a trip through JSON, as /check/data.json carries it', () => {
    const t = q('mainnet', '2026-12-12T00:00:00Z', null)
    expect(lookup(JSON.parse(JSON.stringify(data)) as CheckData, t)).toEqual(lookup(data, t))
  })
})
