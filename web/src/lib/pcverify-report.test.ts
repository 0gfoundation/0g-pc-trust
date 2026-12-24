// scripts/pcverify-report.sh, which CI writes the site's reports with, run against a
// pcverify that answers from a list.
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const SCRIPT = fileURLToPath(new URL('../../scripts/pcverify-report.sh', import.meta.url))

const report = (state: string) => ({
  status: state === 'unknown' ? 'attestation_incomplete' : 'attested',
  certificates: [
    { cert_sha256: 'a'.repeat(64), status: 'attested', revocation: { state: 'not_revoked', detail: '' } },
    { cert_sha256: 'b'.repeat(64), status: 'attested', revocation: { state, url: 'http://crl.example/1.crl', detail: 'CRL not obtained: timeout' } },
    { cert_sha256: 'c'.repeat(64), status: 'no_record' },
  ],
})

/** Runs the script; the nth pcverify run gives the nth answer. */
function run(answers: { exit: number; body: unknown }[]) {
  const dir = mkdtempSync(path.join(tmpdir(), 'pcverify-'))
  answers.forEach((a, i) => writeFileSync(path.join(dir, `${i + 1}.json`), JSON.stringify(a.body)))
  writeFileSync(path.join(dir, 'exits'), answers.map((a) => a.exit).join('\n') + '\n')
  const fake = path.join(dir, 'pcverify')
  writeFileSync(fake, `#!/usr/bin/env bash\ncd "${dir}"\necho "$*" >> args\nn=$(wc -l < args)\ncat "$n.json"\nexit "$(sed -n "$((n))p" exits)"\n`, { mode: 0o755 })
  const out = path.join(dir, 'out.json')
  const p = spawnSync('bash', [SCRIPT, fake, 'router-api.0g.ai', 'arch', out], { encoding: 'utf8', env: { ...process.env, ATTEMPTS: '3', RETRY_DELAY: '0' } })
  const args = readFileSync(path.join(dir, 'args'), 'utf8').trim().split('\n')
  return { code: p.status, log: p.stdout, args, out: existsSync(out) ? readFileSync(out, 'utf8') : '' }
}

describe('pcverify-report.sh', () => {
  it('keeps the first report when every revocation was determined', () => {
    // 1: a certificate failed or is revoked. A result, like 0.
    const r = run([{ exit: 1, body: report('revoked') }])
    expect([r.code, r.args]).toEqual([0, ['cert -domain router-api.0g.ai -archive arch -all -json']])
    expect(JSON.parse(r.out)).toEqual(report('revoked'))
  })

  it('tries again when a revocation list was not read', () => {
    const r = run([
      { exit: 3, body: report('unknown') },
      { exit: 0, body: report('not_revoked') },
    ])
    expect([r.code, r.args.length]).toEqual([0, 2])
    expect(JSON.parse(r.out)).toEqual(report('not_revoked'))
  })

  it('fails, saying which list and why, when it stays unread', () => {
    const r = run(Array(4).fill({ exit: 3, body: report('unknown') }))
    expect([r.code, r.args.length]).toEqual([1, 3])
    expect(r.log).toContain(`${'b'.repeat(16)}… http://crl.example/1.crl: CRL not obtained: timeout`)
    expect(r.log).toContain('::error::router-api.0g.ai:')
  })

  it('fails at once on a broken run', () => {
    const r = run([{ exit: 2, body: {} }])
    expect([r.code, r.args.length]).toEqual([1, 1])
  })
})
