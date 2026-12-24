// scripts/pcverify-report.sh, which CI writes the site's reports with, run against a
// pcverify that answers from a list.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { summarize } from './reports'

const SCRIPT = fileURLToPath(new URL('../../scripts/pcverify-report.sh', import.meta.url))

const sha = { a: 'a'.repeat(64), b: 'b'.repeat(64) }
type Revocation = { state: string; [k: string]: unknown }

/** A report with one certificate that is fine, and b, whose evidence passes unless outcome says otherwise. */
const report = (revocation: Revocation, status: string, outcome = 'pass') => ({
  status,
  generated_at: '2026-12-24T07:00:00Z',
  certificates: [
    { cert_sha256: sha.a, status: 'attested', records: [{ outcome: 'pass' }], revocation: { state: 'not_revoked', detail: '' } },
    { cert_sha256: sha.b, status, records: [{ outcome }], revocation },
    { cert_sha256: 'c'.repeat(64), status: 'no_record', records: [] },
  ],
})
const good = report({ state: 'not_revoked', detail: '' }, 'attested')
const unread = report({ state: 'unknown', url: 'http://crl.example/1.crl', detail: 'CRL not obtained: timeout' }, 'attestation_incomplete')

/** What the site publishes: hours old, with b as given. */
const site = (b: object | null, hours = 1) => ({
  generated_at: new Date(Date.now() - hours * 3.6e6).toISOString().replace(/\.\d+Z$/, 'Z'),
  certs: [{ sha: sha.a, status: 'attested' }, ...(b ? [{ sha: sha.b, ...b }] : [])],
})
const verified = { status: 'attested' }

/** Runs the script; the nth pcverify run gives the nth answer. */
function run(answers: { exit: number; body: unknown }[], last: object = site(verified)) {
  const dir = mkdtempSync(path.join(tmpdir(), 'pcverify-'))
  answers.forEach((a, i) => writeFileSync(path.join(dir, `${i + 1}.json`), JSON.stringify(a.body)))
  writeFileSync(path.join(dir, 'exits'), answers.map((a) => a.exit).join('\n') + '\n')
  writeFileSync(path.join(dir, 'last.json'), JSON.stringify(last))
  const fake = path.join(dir, 'pcverify')
  writeFileSync(fake, `#!/usr/bin/env bash\ncd "${dir}"\necho "$*" >> args\nn=$(wc -l < args)\ncat "$n.json"\nexit "$(sed -n "$((n))p" exits)"\n`, { mode: 0o755 })
  // As macOS has it: without a file (- is one), an error. People run the script too, not only CI.
  writeFileSync(path.join(dir, 'paste'), `#!/bin/sh\nfor a; do case $a in -?*) ;; *) PATH=\${PATH#*:}; exec paste "$@" ;; esac; done\necho 'usage: paste [-s] [-d delimiters] file ...' >&2\nexit 1\n`, { mode: 0o755 })
  const out = path.join(dir, 'out.json')
  const p = spawnSync('bash', [SCRIPT, fake, 'router-api.0g.ai', 'arch', path.join(dir, 'last.json'), out], { encoding: 'utf8', env: { ...process.env, PATH: `${dir}:${process.env.PATH}`, ATTEMPTS: '3', RETRY_DELAY: '0' } })
  const args = existsSync(path.join(dir, 'args')) ? readFileSync(path.join(dir, 'args'), 'utf8').trim().split('\n') : []
  return { code: p.status, log: p.stdout + p.stderr, args, out: existsSync(out) ? readFileSync(out, 'utf8') : '' }
}
const always = (body: unknown, exit = 3) => Array(4).fill({ exit, body })

describe('pcverify-report.sh', () => {
  it('keeps the first report when every revocation was determined', () => {
    // 1: a certificate failed or is revoked. A result, like 0.
    const body = report({ state: 'revoked', revoked_at: '2026-12-24T03:27:18Z', reason: 'cessationOfOperation', detail: '' }, 'revoked')
    const r = run([{ exit: 1, body }])
    expect([r.code, r.args]).toEqual([0, ['cert -domain router-api.0g.ai -archive arch -all -json']])
    expect(JSON.parse(r.out)).toEqual(body)
  })

  it('tries again when a verified certificate would go out as incomplete', () => {
    const r = run([
      { exit: 3, body: unread },
      { exit: 0, body: { ...good, generated_at: '2026-12-24T07:01:00Z' } },
    ])
    expect([r.code, r.args.length]).toEqual([0, 2])
    // Made when the first run was: a list it read is no newer than that.
    expect(JSON.parse(r.out)).toEqual(good)
  })

  describe('when the list stays unread', () => {
    const hours = (n: number) => new Date(Date.now() + n * 3.6e6).toISOString()
    const read = (ago: number, until = 48) => ({
      status: 'attested',
      notRevoked: { read_at: hours(-ago), url: 'http://crl.example/1.crl', this_update: hours(-ago - 1), next_update: hours(until) },
    })
    const b = (out: string) => JSON.parse(out).certificates[1]

    it('goes by what it said last, for a while, saying which list and why', () => {
      const was = read(5)
      const r = run(always(unread), site(was))
      expect([r.code, r.args.length]).toEqual([0, 3])
      expect(r.log).toContain(`${'b'.repeat(16)}… http://crl.example/1.crl: CRL not obtained: timeout`)
      // read_at is kept, so that the builds after this one do not start the time again.
      expect(b(r.out)).toMatchObject({ status: 'attested', revocation: { state: 'not_revoked', recorded: true, ...was.notRevoked } })
      expect(b(r.out).revocation.detail).toContain('CRL not obtained: timeout')
    })

    it.each([
      ['it was read too long ago', read(7)],
      ['it is over itself', read(5, -1)],
      ['no build had read it', verified],
      ['the certificate is new', null],
    ])('is incomplete when %s', (_, was) => {
      const r = run(always(unread), site(was))
      expect([r.code, b(r.out)]).toEqual([0, unread.certificates[1]])
      expect(r.log).toContain('::warning::')
    })

    it('publishes evidence that stopped verifying at once', () => {
      const failed = report(unread.certificates[1]!.revocation!, 'attestation_failed', 'fail')
      const r = run(always(failed, 1), site(read(1)))
      expect([r.code, r.args.length, b(r.out).status]).toEqual([0, 1, 'attestation_failed'])
      // Nor does it make good evidence that is incomplete itself.
      const part = report(unread.certificates[1]!.revocation!, 'attestation_incomplete', 'incomplete')
      expect(b(run(always(part), site(read(1))).out)).toMatchObject({ status: 'attestation_incomplete', records: [{ outcome: 'incomplete' }] })
    })

    it('keeps what the list said last over a build in which the evidence was not checked to the end', () => {
      const was = read(3)
      const site2 = (out: string) => {
        // As the build publishes it.
        const { status, revocation } = b(out)
        const s = summarize('mainnet', { domain: 'router-api.0g.ai', cert_sha256: sha.b, status, records: [], revocation }, {}, new Date().toISOString())
        return site({ status: s.status, notRevoked: s.notRevoked })
      }
      for (const revocation of [unread.certificates[1]!.revocation, undefined]) {
        const part = report(revocation as Revocation, 'attestation_incomplete', 'incomplete')
        const first = run(always(part), site(was))
        const second = run(always(unread), site2(first.out))
        expect([b(first.out).status, b(second.out).status]).toEqual(['attestation_incomplete', 'attested'])
        expect(b(second.out).revocation).toMatchObject(was.notRevoked)
      }
    })

    it('publishes the failure of another certificate at once', () => {
      const body = structuredClone(unread)
      Object.assign(body.certificates[0]!, { status: 'attestation_failed', records: [{ outcome: 'fail' }] })
      const r = run(always(body, 1), site(read(1)))
      expect([r.code, JSON.parse(r.out).certificates[0].status, b(r.out).status]).toEqual([0, 'attestation_failed', 'attested'])
    })

    it('keeps the report it has when running again breaks', () => {
      const r = run([{ exit: 3, body: unread }, { exit: 2, body: {} }], site(read(1)))
      expect([r.code, r.args.length, b(r.out).status]).toEqual([0, 2, 'attested'])
    })
  })

  describe('a revocation the site has published', () => {
    const was = { status: 'revoked', revokedAt: '2026-12-24T03:27:18Z', revocationReason: 'keyCompromise' }
    const b = (out: string) => JSON.parse(out).certificates[1]
    const expired = { state: 'expired', detail: 'expired' }

    it('outlives the certificate, which its CA then drops from the list', () => {
      const r = run([{ exit: 0, body: report(expired, 'attested') }], site(was))
      expect(r.code).toBe(0)
      expect(b(r.out)).toMatchObject({ status: 'revoked', revocation: { state: 'revoked', revoked_at: was.revokedAt, reason: 'keyCompromise', recorded: true } })
      // The others are left alone.
      expect(JSON.parse(r.out).certificates[0]).toEqual(good.certificates[0])
    })

    it('keeps the verdict of evidence that does not verify', () => {
      const r = run([{ exit: 1, body: report(expired, 'attestation_failed', 'fail') }], site({ ...was, status: 'attestation_failed' }))
      expect(b(r.out)).toMatchObject({ status: 'attestation_failed', revocation: { state: 'revoked' } })
    })

    it('stands while the list cannot be read', () => {
      const r = run(always(unread), site(was))
      expect([r.code, r.args.length, b(r.out).status]).toEqual([0, 1, 'revoked'])
    })

    it('stands against a list from before it', () => {
      const older = report({ state: 'not_revoked', this_update: '2026-12-24T00:00:00Z', next_update: '2027-01-02T00:00:00Z', detail: "not on the CA's CRL" }, 'attested')
      for (const status of ['revoked', 'attestation_incomplete'])
        expect(b(run([{ exit: 0, body: older }], site({ ...was, status })).out)).toMatchObject({ status: 'revoked', revocation: { state: 'revoked', reason: 'keyCompromise', recorded: true } })
    })

    it('stays a compromised key when a list gives the reason from before', () => {
      const routine = { state: 'revoked', revoked_at: was.revokedAt, reason: 'cessationOfOperation', detail: '' }
      expect(b(run([{ exit: 1, body: report(routine, 'revoked') }], site(was)).out).revocation).toMatchObject({ reason: 'keyCompromise', recorded: true })
      // The other way round, the CA's word is news.
      const leaked = { ...routine, reason: 'keyCompromise' }
      expect(b(run([{ exit: 1, body: report(leaked, 'revoked') }], site({ ...was, revocationReason: 'cessationOfOperation' })).out).revocation).toEqual(leaked)
    })
  })

  it('keeps what an earlier run found when a later one reads less', () => {
    // a verified and b revoked; then b unread, and a the other way round.
    const two = (a: Revocation, b: Revocation) => {
      const status = (r: Revocation) => ({ revoked: 'revoked', not_revoked: 'attested' })[r.state] ?? 'attestation_incomplete'
      const doc = report(b, status(b))
      Object.assign(doc.certificates[0]!, { status: status(a), revocation: a })
      return doc
    }
    const none = { state: 'unknown', detail: 'CRL not obtained: timeout' }
    const ok = { state: 'not_revoked', detail: '' }
    const gone = (reason: string) => ({ state: 'revoked', revoked_at: '2026-12-24T03:27:18Z', reason, detail: '' })
    const go = (...docs: unknown[]) => {
      const r = run(docs.map((body) => ({ exit: 3, body })))
      return [r.args.length, ...JSON.parse(r.out).certificates.slice(0, 2).flatMap((c: { status: string; revocation: Revocation }) => [c.status, c.revocation.reason])]
    }
    // Lost to a run that could not read its list, and to an older list.
    expect(go(two(none, gone('keyCompromise')), two(ok, none))).toEqual([2, 'attested', undefined, 'revoked', 'keyCompromise'])
    expect(go(two(none, gone('keyCompromise')), two(ok, ok))).toEqual([2, 'attested', undefined, 'revoked', 'keyCompromise'])
    expect(go(two(none, gone('keyCompromise')), two(ok, gone('unspecified')))).toEqual([2, 'attested', undefined, 'revoked', 'keyCompromise'])
    // Lists read in different runs add up, and so does a revocation only the last one has.
    expect(go(two(none, ok), two(ok, none))).toEqual([2, 'attested', undefined, 'attested', undefined])
    expect(go(two(none, ok), two(ok, gone('keyCompromise')))).toEqual([2, 'attested', undefined, 'revoked', 'keyCompromise'])
  })

  it('keeps the evidence an earlier run checked to the end', () => {
    const withB = (status: string, outcome: string) => {
      const doc = report({ state: 'not_revoked', detail: '' }, status, outcome)
      Object.assign(doc.certificates[0]!, { status: 'attestation_incomplete', revocation: { state: 'unknown', detail: 'CRL not obtained: timeout' } })
      return doc
    }
    const b = (...docs: unknown[]) => JSON.parse(run(docs.map((body) => ({ exit: 3, body }))).out).certificates[1].status
    const [fail, part, pass] = [withB('attestation_failed', 'fail'), withB('attestation_incomplete', 'incomplete'), withB('attested', 'pass')]
    expect(b(fail, part, part)).toBe('attestation_failed')
    expect(b(pass, part, part)).toBe('attested')
    expect(b(part, part, pass)).toBe('attested')
    expect(b(part, fail, part)).toBe('attestation_failed')
  })

  it('fails at once on a broken run, or without what the site publishes', () => {
    const r = run([{ exit: 2, body: {} }])
    expect([r.code, r.args.length]).toEqual([1, 1])
    const none = run([{ exit: 0, body: good }], {})
    expect([none.code === 0, none.args.length]).toEqual([false, 0])
  })
})
