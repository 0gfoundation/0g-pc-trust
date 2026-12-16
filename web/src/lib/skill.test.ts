// The pc-trust-check skill (skills/pc-trust-check) runs /check/'s lookup outside the
// site: from copies of src/lib that scripts/build-skill.mjs generates. These tests
// hold the copies to the source and the skill's answers to the page's.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { MODULES, OUT, transpile } from '../../scripts/build-skill.mjs'
import { CHECK_DATA_FORMAT, lookup, type CertSummary, type CheckData, type OnFileCert } from './check'

const SCRIPT = path.join(OUT, '..', 'check.mjs')

describe('the lookup the skill carries', () => {
  it.each(MODULES)('is src/lib/%s.ts as it is now (pnpm skill)', (name) => {
    expect(readFileSync(path.join(OUT, `${name}.mjs`), 'utf8')).toBe(transpile(name))
  })
})

describe('the skill', () => {
  const cert = (sha: string, nb: string, na: string, extra: Partial<OnFileCert> = {}): OnFileCert => ({
    id: 'ct-history',
    cert_sha256: sha,
    pubkey_sha256: `k-${sha}`,
    dns_names: ['router-api.0g.ai'],
    not_before: nb,
    not_after: na,
    revoked: false,
    issuer: { friendly_name: "Let's Encrypt", name: 'CN=E1' },
    status: 'attested',
    first_seen: '2026-12-10T00:00:00Z',
    ...extra,
  })
  const summary = (sha: string, code: string, nb: string, na: string): CertSummary => ({
    env: 'mainnet',
    domain: 'router-api.0g.ai',
    sha,
    status: 'attested',
    label: 'Verified',
    tone: 'ok',
    headline: 'Approved on chain.',
    notBefore: nb,
    notAfter: na,
    issued: nb,
    code,
    os: 'dstack 0.5',
    appId: 'app',
    instanceId: `i-${sha.slice(0, 4)}`,
    links: ['pass'],
  })
  const blue = 'b'.repeat(64)
  const green = 'a'.repeat(64)
  const wild = 'c'.repeat(64)
  const data: CheckData = {
    format: CHECK_DATA_FORMAT,
    generated_at: '2026-12-16T10:41:00Z',
    inputs: { evidence_commit: 'e', pcverify_commit: 'p', known_commit: 'k', run_url: 'https://example.invalid/run' },
    envs: [
      { env: 'mainnet', domain: 'router-api.0g.ai', internal: false },
      { env: 'staging', domain: 'router-api-staging.0g.ai', internal: true },
    ],
    certs: [summary(blue, 'release-1', '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z'), summary(green, 'release-2', '2026-12-03T00:00:00Z', '2027-03-03T00:00:00Z')],
    history: {
      mainnet: [
        cert(blue, '2026-12-01T00:00:00Z', '2027-03-01T00:00:00Z'),
        cert(green, '2026-12-03T00:00:00Z', '2027-03-03T00:00:00Z'),
        cert(wild, '2026-11-01T00:00:00Z', '2027-05-30T00:00:00Z', { dns_names: ['*.0g.ai'], status: 'wildcard_gap', reason: '*.0g.ai' }),
      ],
      staging: null,
    },
  }
  const dir = mkdtempSync(path.join(tmpdir(), 'pc-trust-check-'))
  afterAll(() => rmSync(dir, { recursive: true, force: true }))
  const file = (name: string, body: unknown) => {
    const p = path.join(dir, name)
    writeFileSync(p, JSON.stringify(body))
    return p
  }
  const DATA = file('data.json', data)
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--data', DATA, ...args], { encoding: 'utf8' })
    return { code: r.status, out: r.stdout ? JSON.parse(r.stdout) : null, err: r.stderr }
  }

  it("answers a time as the page does, and links to the page's lookup", () => {
    const r = run('--time', '2026-12-12T08:00:00+08:00')
    expect(r.code).toBe(0)
    const t = new Date('2026-12-12T00:00:00Z')
    expect(r.out.answer).toEqual(JSON.parse(JSON.stringify(lookup(data, { env: 'mainnet', t, fp: null }))))
    expect(r.out.answer.versions).toEqual(['release-1', 'release-2'])
    expect(r.out.query).toEqual({ env: 'mainnet', domain: 'router-api.0g.ai', time: '2026-12-12T00:00:00.000Z', fingerprint: null })
    expect(r.out.data).toEqual({ source: DATA, generated_at: data.generated_at, inputs: data.inputs })
    expect(r.out.page).toBe('https://0gfoundation.github.io/0g-pc-trust/check/?env=mainnet&t=2026-12-12T00%3A00%3A00.000Z')
    expect(r.out.notes).toEqual([])
  })

  it('takes a zone in any of the forms ISO 8601 writes it', () => {
    for (const t of ['2026-12-12T00:00:00Z', '2026-12-12 00:00z', '2026-12-12T08:00+0800', '2026-12-11T19:00:00.000-05:00'])
      expect(run('--time', t).out?.query.time, t).toBe('2026-12-12T00:00:00.000Z')
  })

  it('answers a fingerprint as the page does, written any way a browser shows it', () => {
    const shown = blue.toUpperCase().match(/../g)!.join(':')
    const r = run('--fp', shown, '--env', 'Router-API.0g.ai.', '--time', '2027-04-01T00:00:00Z')
    expect(r.code).toBe(0)
    expect(r.out.answer).toEqual(JSON.parse(JSON.stringify(lookup(data, { env: 'mainnet', t: new Date('2027-04-01T00:00:00Z'), fp: blue }))))
    expect([r.out.answer.kind, r.out.answer.outside, r.out.answer.cert.code]).toEqual(['archived', 'after', 'release-1'])
    expect(r.out.notes).toEqual(['The request time is after these results were built (2026-12-16 10:41 UTC): a certificate issued since is not in them. They are rebuilt every hour.'])
  })

  it('refuses a time without a zone, and anything else it cannot read, rather than guess', () => {
    for (const args of [['--time', '2026-12-12T08:00'], ['--time', 'yesterday'], ['--fp', 'abc'], [], ['--env', 'testnet', '--time', 'now'], ['--bogus']]) {
      const r = run(...args)
      expect(r.code, args.join(' ')).toBe(2)
      expect(r.out).toBeNull()
    }
  })

  it('refuses data in a format it was not built for', () => {
    for (const body of [{ ...data, format: CHECK_DATA_FORMAT + 1 }, { ...data, format: undefined }, []]) {
      const r = spawnSync(process.execPath, [SCRIPT, '--data', file('other.json', body), '--time', 'now'], { encoding: 'utf8' })
      expect(r.status).toBe(1)
      expect(r.stderr).toContain(`this skill reads format ${CHECK_DATA_FORMAT}`)
    }
  })
})
