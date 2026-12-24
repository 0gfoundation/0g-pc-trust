// Build time only (Node): the certificate reports this site republishes. CI writes them
// (.github/workflows/web.yml): `pcverify cert -all -json` over the evidence archive, one
// document per environment, plus build.json naming the inputs. Without them (a local
// build) the site says there is no result yet.
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { CHECK_DATA_FORMAT, covers, shasOf, type CertSummary, type CheckData, type OnFileCert } from './check'
import { expiredAt, type CTCert } from './ct'
import domains from './domains.json'
import { environments } from './site'
import { isInternal } from './visibility'
import {
  CHAIN,
  codeLabel,
  headline,
  keyCompromised,
  leaked,
  linkOutcome,
  osLabel,
  primaryRecord,
  resultOf,
  type CertReport,
  type Labels,
  type ReportDocument,
  type StepOutcome,
  type Tone,
  worstTone,
} from './verdict'

const DIR = process.env.REPORTS_DIR || path.join(process.cwd(), 'reports')

export { EVIDENCE_REPO, PCVERIFY_REPO } from './links'

/** What the reports were computed from: written by the workflow beside them. */
export interface BuildInputs {
  evidence_commit: string
  evidence_committed_at?: string
  pcverify_commit: string
  /** 0g-pc-records main, whose ct/<domain>.json the CT check read. */
  known_commit?: string
  run_url?: string
  built_at: string
}

export type { CertSummary }

export interface EnvReport {
  env: string
  domain: string
  doc: ReportDocument | null
  certs: CertSummary[]
  labels: Labels
}

export function domainOf(env: string): string {
  return (domains as Record<string, string>)[env] ?? ''
}

export function buildInputs(): BuildInputs | null {
  const p = path.join(DIR, 'build.json')
  return existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as BuildInputs) : null
}

/** Record id → the version records.json gives it, for the environment's registry. */
export function labelsOf(env: string): Labels {
  const e = environments().find((x) => x.name === env)
  const out: Labels = {}
  for (const m of e?.manifest ?? []) out[m.id.slice(2).toLowerCase()] = m.version
  return out
}

/** readAt: when the report was made, and so its revocation lists read. */
export function summarize(env: string, c: CertReport, labels: Labels, readAt: string): CertSummary {
  const rv = c.revocation
  const r = primaryRecord(c)
  const revoked = c.revocation?.state === 'revoked'
  return {
    env,
    domain: c.domain,
    sha: c.cert_sha256,
    status: c.status,
    ...resultOf(c.status, revoked, c.revocation?.reason, c.leaked_with),
    headline: headline(c, labels),
    notBefore: r?.not_before ?? '',
    notAfter: r?.not_after ?? '',
    issued: r?.issued ?? '',
    code: codeLabel(r, labels),
    os: osLabel(r, labels),
    appId: r?.app_id ?? '',
    instanceId: r?.instance_id ?? '',
    ...(revoked ? { revokedAt: c.revocation?.revoked_at, revocationReason: c.revocation?.reason || 'unspecified' } : {}),
    ...(rv?.state === 'not_revoked' ? { notRevoked: { read_at: rv.read_at ?? readAt, url: rv.url, this_update: rv.this_update, next_update: rv.next_update } } : {}),
    ...(c.leaked_with !== undefined ? { leakedWith: c.leaked_with } : {}),
    links: CHAIN.map((l) => linkOutcome(r, l.steps)),
  }
}

/** The newest certificate that has neither expired at `now` nor been revoked: what the gateway runs. certs are newest first. */
export function newestInForce(certs: CertSummary[], now: string): CertSummary | undefined {
  return certs.find((c) => !isRevoked(c) && !expiredAt(c, now))
}

const isRevoked = (c: CertSummary) => c.status === 'revoked' || !!c.revokedAt || !!c.revocationReason

/** Whether a certificate counts as verified: its evidence is, and its key is not reported compromised. */
export const isVerified = (c: CertSummary) => c.status === 'attested' && !leaked(c)

/** Why no certificate is in force at `now`: "every certificate …". '' when one is, or there is none at all. */
export function noneInForce(certs: CertSummary[], now: string): string {
  if (!certs.length || newestInForce(certs, now)) return ''
  const expired = certs.filter((c) => expiredAt(c, now)).length
  return `every certificate ${expired === 0 ? 'is revoked' : expired === certs.length ? 'has expired' : 'is revoked or has expired'}`
}

/** How an environment is shown as a whole: by its certificates and what CT adds, and never all well when none is in force. */
export function envTone(certs: CertSummary[], ct: Tone, now: string): Tone {
  return worstTone([...certs.map((c) => c.tone), ct, noneInForce(certs, now) ? 'warn' : ''])
}

/** The version the gateway runs, by its newest certificate in force at `now`, or why none is named. */
export function runningVersion(certs: CertSummary[], now: string): string {
  const why = noneInForce(certs, now)
  return why ? `None: ${why}` : newestInForce(certs, now)?.code || '—'
}

/**
 * The certificates the monitor finds to share the public key of one revoked for a
 * compromised key, by SHA-256, with its words for which. pcverify judges each
 * certificate alone, so its report does not say this.
 */
function leaks(env: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const c of [...(ctReport(env) ?? []), ...(historyReport(env) ?? [])])
    if (c.status === 'key_compromised') for (const sha of shasOf(c)) out.set(sha, c.reason ?? '')
  return out
}

/**
 * c with its CA's revocation as Cert Spotter reports it (rv), if it says more than what
 * pcverify read: either may read the CA's list before the other, or fail to. As the
 * monitor does (ApplyVerdicts).
 */
function withCT(c: CertReport, rv: CTCert['revocation'] | undefined): CertReport {
  if (!rv || (c.revocation?.state === 'revoked' && (keyCompromised(c.revocation.reason) || !keyCompromised(rv.reason)))) return c
  return {
    ...c,
    // Its evidence verifies: then what the CA says decides.
    status: c.status === 'attested' || c.records.some((r) => r.outcome === 'pass') ? 'revoked' : c.status,
    revocation: {
      state: 'revoked',
      revoked_at: rv.time,
      reason: rv.reason || 'unspecified',
      reported_by: 'Cert Spotter',
      detail: `revoked, as Cert Spotter reports; pcverify: ${c.revocation?.detail ?? 'not checked'}`,
    },
  }
}

/** What Cert Spotter says of each certificate its CA has revoked, by SHA-256. */
function revokedInCT(env: string): Map<string, NonNullable<CTCert['revocation']>> {
  const out = new Map<string, NonNullable<CTCert['revocation']>>()
  for (const c of [...(historyReport(env) ?? []), ...(ctReport(env) ?? [])])
    if (c.revoked)
      for (const sha of shasOf(c)) if (!keyCompromised(out.get(sha)?.reason)) out.set(sha, c.revocation ?? {})
  return out
}

export function envReport(env: string): EnvReport {
  const domain = domainOf(env)
  const labels = labelsOf(env)
  const p = path.join(DIR, `${env}.json`)
  if (!existsSync(p)) return { env, domain, doc: null, certs: [], labels }
  const doc = JSON.parse(readFileSync(p, 'utf8')) as ReportDocument
  if (doc.domain !== domain) throw new Error(`${p} is for ${doc.domain}, not ${domain}`)
  const leak = leaks(env)
  const revoked = revokedInCT(env)
  doc.certificates = doc.certificates.map((found) => {
    const c = withCT(found, revoked.get(found.cert_sha256))
    const own = c.revocation?.state === 'revoked' && keyCompromised(c.revocation.reason)
    const why = own ? undefined : leak.get(c.cert_sha256)
    return why === undefined ? c : { ...c, leaked_with: why }
  })
  // Newest first: the order a reader looks for.
  const certs = doc.certificates.map((c) => summarize(env, c, labels, doc.generated_at)).sort((a, b) => (a.issued < b.issued ? 1 : -1))
  return { env, domain, doc, certs, labels }
}

/**
 * The Certificate Transparency check for env (<env>.ct.json, newest first), or null
 * when this build has none: a local build, or a run in which Cert Spotter could not
 * be reached.
 */
export function ctReport(env: string): CTCert[] | null {
  const p = path.join(DIR, `${env}.ct.json`)
  if (!existsSync(p)) return null
  const certs = JSON.parse(readFileSync(p, 'utf8')) as CTCert[]
  return [...certs].sort((a, b) => (a.not_before < b.not_before ? 1 : -1))
}

/**
 * What is on file for env, expired or not, one per issuance (<env>.history.json, from
 * `ctcheck -from-history`; newest first), or null when this build has none: a local
 * build, or an environment whose history has not begun.
 */
export function historyReport(env: string): OnFileCert[] | null {
  const p = path.join(DIR, `${env}.history.json`)
  if (!existsSync(p)) return null
  const certs = JSON.parse(readFileSync(p, 'utf8')) as OnFileCert[]
  const domain = domainOf(env)
  for (const c of certs) if (!covers(c.dns_names, domain)) throw new Error(`${p} lists ${c.cert_sha256}, which is not for ${domain}`)
  return [...certs].sort((a, b) => (a.not_before < b.not_before ? 1 : -1))
}

/** What /check/ looks up, for the page and for /check/data.json alike. */
export function checkData(): CheckData {
  const reports = allReports()
  const build = buildInputs()
  return {
    format: CHECK_DATA_FORMAT,
    generated_at: build?.built_at ?? reports.find((r) => r.doc)?.doc?.generated_at ?? '',
    inputs: {
      evidence_commit: build?.evidence_commit,
      pcverify_commit: build?.pcverify_commit,
      known_commit: build?.known_commit,
      run_url: build?.run_url,
    },
    envs: reports.map((r) => ({ env: r.env, domain: r.domain, internal: isInternal(r.env) })),
    certs: reports.flatMap((r) => r.certs),
    history: Object.fromEntries(reports.map((r) => [r.env, historyReport(r.env)])),
  }
}

export function allReports(): EnvReport[] {
  return environments().map((e) => envReport(e.name))
}

export function certReport(env: string, sha: string): CertReport | null {
  return envReport(env).doc?.certificates.find((c) => c.cert_sha256 === sha) ?? null
}
