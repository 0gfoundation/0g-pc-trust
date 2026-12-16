// The lookup on /check/, over what is on file for a domain: `pctrust-monitor ctcheck
// -from-history -json` (CI, .github/workflows/web.yml) lists every record of the
// Certificate Transparency history 0g-pc-records keeps, and every certificate
// archived from a gateway machine that the history lacks, expired or not, one per
// issuance, sorted as the live check sorts. Pure, so the client component can
// import it.
import { CT_GROUPS, CT_STATUS, groupOf, type CTCert } from './ct'
import { fmtUTC, type CertStatus, type StepOutcome, type Tone } from './verdict'

/** One issuance on file. */
export interface OnFileCert extends CTCert {
  /** Where it is listed from: 'ct-history' (a record of the history) or 'archive' (a leaf only the archive holds). */
  id: string
  /** What is on file for this issuance is its precertificate, whose SHA-256 is not the fingerprint a browser shows. */
  precert?: boolean
  /** The other certificates on file for the same issuance (its certificate or precertificate). */
  also?: string[]
  /** When the history first filed it. Absent for a certificate only the archive holds. */
  first_seen?: string
}

/** What a gateway certificate needs to be matched to its archived evidence. */
export interface Archived {
  sha: string
  code: string
}

/**
 * Whether a certificate naming names is valid for domain, as the monitor decides it
 * (cthistory.Covers): the domain itself, or a wildcard whose single label the domain
 * fills, in any case, a trailing dot ignored.
 */
export function covers(names: string[], domain: string): boolean {
  const norm = (s: string) => s.toLowerCase().replace(/\.$/, '')
  const d = norm(domain)
  const dot = d.indexOf('.')
  return names.some((raw) => {
    const n = norm(raw)
    return n === d || (n.startsWith('*.') && dot > 0 && n.slice(2) === d.slice(dot + 1))
  })
}

/** Every SHA-256 an issuance is on file under. */
export function shasOf(c: OnFileCert): string[] {
  return [c.cert_sha256, ...(c.also ?? [])]
}

/** Whether t falls within a certificate's validity, both ends included (RFC 5280 §4.1.2.5). */
export function validAt(c: { not_before: string; not_after: string }, t: Date): boolean {
  const nb = Date.parse(c.not_before)
  const na = Date.parse(c.not_after)
  return !Number.isNaN(nb) && !Number.isNaN(na) && nb <= t.getTime() && t.getTime() <= na
}

/** The issuance a fingerprint names, by any certificate on file for it. */
export function findOnFile(certs: OnFileCert[], fp: string): OnFileCert | null {
  return certs.find((c) => shasOf(c).includes(fp)) ?? null
}

/**
 * The issuance a fingerprint names, in the chosen environment first: a wildcard
 * covers every environment's domain, and is on file for each.
 */
export function findInHistory(history: Record<string, OnFileCert[] | null>, env: string, fp: string): { env: string; c: OnFileCert } | null {
  const envs = [env, ...Object.keys(history).filter((e) => e !== env)]
  for (const e of envs) {
    const c = history[e] ? findOnFile(history[e], fp) : null
    if (c) return { env: e, c }
  }
  return null
}

/**
 * When the history began: its earliest record. Every certificate valid from then on
 * is on file. One that had expired by then is on file only if the archive holds it,
 * since Certificate Transparency services list only certificates that have not.
 */
export function historyStart(certs: OnFileCert[]): string | null {
  let first: string | null = null
  for (const c of certs) if (c.first_seen && (!first || Date.parse(c.first_seen) < Date.parse(first))) first = c.first_seen
  return first
}

const ORDER = CT_GROUPS.map((g) => g.key)

export interface AtTime<A extends Archived> {
  /** Every issuance on file valid at t. */
  valid: OnFileCert[]
  /** Those obtained inside a gateway machine, each with its archived evidence. */
  gateway: { c: OnFileCert; archived: A }[]
  /** The rest, what needs attention first: anything holding one could have answered for the domain. */
  others: OnFileCert[]
  /** The versions the gateway certificates ran, each once, in the order first met. '' is a version not known. */
  versions: string[]
  /** t is before the history began: certificates that had expired by then may be missing. */
  beforeHistory: boolean
}

/** What could have served a request at t. */
export function atTime<A extends Archived>(certs: OnFileCert[], archived: A[], t: Date): AtTime<A> {
  const bySha = new Map(archived.map((a) => [a.sha, a]))
  const valid = certs.filter((c) => validAt(c, t))
  const gateway: AtTime<A>['gateway'] = []
  const others: OnFileCert[] = []
  for (const c of valid) {
    const a = shasOf(c)
      .map((s) => bySha.get(s))
      .find((x) => x)
    if (a) gateway.push({ c, archived: a })
    else others.push(c)
  }
  others.sort((x, y) => ORDER.indexOf(groupOf(x.status)) - ORDER.indexOf(groupOf(y.status)))
  const versions = [...new Set(gateway.map((g) => g.archived.code))]
  const start = historyStart(certs)
  return { valid, gateway, others, versions, beforeHistory: !!start && t.getTime() < Date.parse(start) }
}

/** "15 wildcard, 2 listed": what the others are, by group, in the order a page shows groups. */
export function countByGroup(certs: CTCert[]): string {
  return CT_GROUPS.map((g) => {
    const n = certs.filter((c) => groupOf(c.status) === g.key).length
    return n ? `${n} ${GROUP_NOUN[g.key]}` : ''
  })
    .filter(Boolean)
    .join(', ')
}

const GROUP_NOUN: Record<(typeof CT_GROUPS)[number]['key'], string> = {
  attention: 'needing attention',
  verified: 'with an archived key',
  listed: 'listed with a reason',
  wildcard: 'wildcard',
}

/** A certificate archived from a gateway machine, reduced to what a list or the lookup shows. Serializable. */
export interface CertSummary {
  env: string
  domain: string
  sha: string
  status: CertStatus
  label: string
  tone: Tone
  headline: string
  notBefore: string
  notAfter: string
  issued: string
  code: string
  os: string
  appId: string
  instanceId: string
  /** The outcome of each link of the trust chain, in CHAIN's order. */
  links: StepOutcome[]
}

/** Changes when CheckData changes in a way an older reader would misread. */
export const CHECK_DATA_FORMAT = 1

/**
 * Everything /check/ looks up, as the page embeds it and publishes it at
 * /check/data.json: the archived certificates (pcverify's verdicts) and what is on
 * file for each environment. Serializable.
 */
export interface CheckData {
  /** CHECK_DATA_FORMAT: a reader built for another format must not guess. */
  format: number
  /** When the reports were built. */
  generated_at: string
  /** What they were computed from: the evidence, pcverify and known-certificates commits, the run. */
  inputs: {
    evidence_commit?: string
    pcverify_commit?: string
    known_commit?: string
    run_url?: string
  }
  envs: { env: string; domain: string; internal: boolean }[]
  certs: CertSummary[]
  history: Record<string, OnFileCert[] | null>
}

export interface CheckQuery {
  env: string
  /** The time of the request. */
  t: Date | null
  /** A certificate's SHA-256, normalized (see normalizeFingerprint). */
  fp: string | null
}

/** Where t falls against a certificate's validity, when it is outside it. */
export type Outside = 'before' | 'after' | null

function outside(t: Date | null, notBefore: string, notAfter: string): Outside {
  if (!t || !notBefore || !notAfter || validAt({ not_before: notBefore, not_after: notAfter }, t)) return null
  return t < new Date(notBefore) ? 'before' : 'after'
}

/** A notice the page shows above an answer, in its words. */
export interface Notice {
  tone: 'info' | 'warn'
  text: string
}

function outsideNotice(o: Outside, notBefore: string, notAfter: string): Notice[] {
  if (!o) return []
  const why =
    o === 'before'
      ? `That time is before this certificate became valid (${fmtUTC(notBefore)})`
      : `That time is after this certificate expired (${fmtUTC(notAfter)})`
  return [{ tone: 'warn', text: `${why}, so the request cannot have used it. Check the time or the fingerprint.` }]
}

/** The fingerprint is of a certificate archived from a gateway machine: its verdict speaks. */
export interface ArchivedAnswer {
  kind: 'archived'
  env: string
  domain: string
  /** The certificate, whose env and domain may not be the ones asked about: notices says so. */
  cert: CertSummary
  outside: Outside
  notices: Notice[]
}

/** The fingerprint is of a certificate on file that no gateway machine's archive holds. */
export interface OnFileAnswer {
  kind: 'on_file'
  env: string
  domain: string
  /** The environment it is on file for, which may not be env. */
  foundIn: string
  cert: OnFileCert
  outside: Outside
  notices: Notice[]
  tone: Tone
  headline: string
  text: string
}

/** A lookup by time, over everything on file. */
export interface AtTimeAnswer {
  kind: 'at_time'
  env: string
  domain: string
  t: string
  /** How many certificates on file were valid at t. */
  valid: number
  /** The gateway certificates among them, with their archived evidence. */
  gateway: CertSummary[]
  /** The others, what needs attention first. */
  others: OnFileCert[]
  /** The versions the gateway certificates ran. '' is a version not known. */
  versions: string[]
  historyStart: string | null
  beforeHistory: boolean
  tone: Tone
  headline: string
  text: string
}

/** A lookup by time where there is no history: the archived certificates alone. */
export interface ArchivedAtAnswer {
  kind: 'archived_at_time'
  env: string
  domain: string
  t: string
  valid: CertSummary[]
  tone: Tone
  headline: string
  text: string
}

/** No certificate with the fingerprint is on file; with a time, what was valid then. */
export interface NotFoundAnswer {
  kind: 'not_found'
  env: string
  domain: string
  fp: string
  /** Whether the history was searched, or only the archive. */
  history: boolean
  atTime: AtTimeAnswer | null
}

export type Answer = ArchivedAnswer | OnFileAnswer | AtTimeAnswer | ArchivedAtAnswer | NotFoundAnswer

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many)

/**
 * The answer /check/ gives: a fingerprint names a certificate (the archive's first,
 * then what is on file, the chosen environment first); a time lists what could have
 * served the request then. Null when the query has neither.
 */
export function lookup(data: CheckData, q: CheckQuery): Answer | null {
  const domain = data.envs.find((e) => e.env === q.env)?.domain ?? ''
  const onFile = data.history[q.env] ?? null
  if (q.fp) {
    const fp = q.fp
    const found = findInHistory(data.history, q.env, fp)
    const hit =
      data.certs.find((c) => c.sha === fp) ?? (found ? data.certs.find((c) => c.env === found.env && shasOf(found.c).includes(c.sha)) : undefined)
    if (hit) {
      const o = outside(q.t, hit.notBefore, hit.notAfter)
      const other: Notice[] = hit.env !== q.env ? [{ tone: 'info', text: `This certificate is for ${hit.domain} (${hit.env}), not the service you chose.` }] : []
      return { kind: 'archived', env: q.env, domain, cert: hit, outside: o, notices: [...other, ...outsideNotice(o, hit.notBefore, hit.notAfter)] }
    }
    if (found) return onFileAnswer(q, domain, found)
    return {
      kind: 'not_found',
      env: q.env,
      domain,
      fp,
      history: !!onFile,
      atTime: q.t && onFile ? atTimeAnswer(q.env, domain, q.t, onFile, data.certs, data.generated_at) : null,
    }
  }
  if (!q.t) return null
  if (onFile) return atTimeAnswer(q.env, domain, q.t, onFile, data.certs, data.generated_at)
  return archivedAtAnswer(q.env, domain, q.t, data.certs, data.generated_at)
}

function onFileAnswer(q: CheckQuery, domain: string, found: { env: string; c: OnFileCert }): OnFileAnswer {
  const c = found.c
  const st = CT_STATUS[c.status]
  const names = c.dns_names.join(', ')
  let headline: string
  let text: string
  switch (groupOf(c.status)) {
    case 'verified':
      // A certificate whose key is an archived one's, not archived itself.
      headline = 'This certificate has the key of a certificate obtained inside a gateway machine.'
      text = `It is not archived itself: ${c.reason || "its public key is an archived certificate's"}. Look that certificate up on Certificates.`
      break
    case 'listed':
      headline = 'This certificate was not obtained inside a gateway machine.'
      text = `It is listed in the records repository with a public reason: ${c.reason || 'none given'}. A connection that used it was not served by a gateway machine.`
      break
    case 'wildcard':
      headline = 'This is a wildcard certificate, not obtained inside a gateway machine.'
      text = `It is for ${names}. Whoever holds it can serve ${domain}, so a connection that used it was not served by a gateway machine. Wildcards are a known gap this site reports but cannot close.`
      break
    default:
      headline = c.status === 'unexplained' ? 'Nothing explains this certificate.' : st.label
      text =
        c.status === 'unexplained'
          ? `It is logged in Certificate Transparency for ${names}, but it was neither obtained inside a gateway machine nor listed with a reason. If your connection used it, report it.`
          : c.reason || ''
  }
  const o = outside(q.t, c.not_before, c.not_after)
  const other: Notice[] = found.env !== q.env ? [{ tone: 'info', text: `This certificate is on file for the ${found.env} service, not the one you chose.` }] : []
  return {
    kind: 'on_file',
    env: q.env,
    domain,
    foundIn: found.env,
    cert: c,
    outside: o,
    notices: [...other, ...outsideNotice(o, c.not_before, c.not_after)],
    tone: st.tone || 'warn',
    headline,
    text,
  }
}

function atTimeAnswer(env: string, domain: string, t: Date, onFile: OnFileCert[], certs: CertSummary[], generatedAt: string): AtTimeAnswer {
  const r = atTime(
    onFile,
    certs.filter((c) => c.env === env),
    t,
  )
  const when = fmtUTC(t.toISOString())
  const base = {
    kind: 'at_time' as const,
    env,
    domain,
    t: t.toISOString(),
    valid: r.valid.length,
    gateway: r.gateway.map((g) => g.archived),
    others: r.others,
    versions: r.versions,
    historyStart: historyStart(onFile),
    beforeHistory: r.beforeHistory,
  }
  if (r.valid.length === 0)
    return {
      ...base,
      tone: 'warn',
      headline: `No certificate on file for ${domain} was valid at ${when}.`,
      text: `If that is within the last hour, it may not have been checked yet (results as of ${fmtUTC(generatedAt)}).`,
    }
  const gwOk = r.gateway.length > 0 && r.gateway.every((g) => g.archived.status === 'attested')
  const bad = r.others.some((c) => CT_STATUS[c.status].tone === 'bad')
  const headline = r.gateway.length
    ? gwOk
      ? 'Whichever gateway machine served it, it verified.'
      : 'Not every gateway certificate valid then verified. A fingerprint tells which one you had.'
    : 'No certificate from a gateway machine was valid then.'
  const first = r.gateway.length
    ? `At ${when}, ${r.gateway.length} ${plural(r.gateway.length, 'certificate obtained inside a gateway machine was', 'certificates obtained inside gateway machines were')} valid for ${domain}. The gateway runs blue and green sides, each with its own certificate; a request that reached it was served by one of them.`
    : `At ${when}, none of the certificates valid for ${domain} was obtained inside a gateway machine.`
  const rest = r.others.length
    ? ` ${r.others.length} other ${plural(r.others.length, 'certificate was', 'certificates were')} valid then (${countByGroup(r.others)}): a server holding one could have answered for ${domain} instead. The fingerprint of your connection tells which certificate it used.`
    : ''
  return { ...base, tone: bad ? 'bad' : gwOk ? 'ok' : 'warn', headline, text: first + rest }
}

function archivedAtAnswer(env: string, domain: string, t: Date, certs: CertSummary[], generatedAt: string): ArchivedAtAnswer {
  const valid = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter))
  const allOk = valid.length > 0 && valid.every((c) => c.status === 'attested')
  const when = fmtUTC(t.toISOString())
  const base = { kind: 'archived_at_time' as const, env, domain, t: t.toISOString(), valid }
  if (valid.length === 0)
    return {
      ...base,
      tone: 'warn',
      headline: `No archived certificate for ${domain} was valid at ${when}.`,
      text: `If that is within the last hour, it may not have been checked yet (results as of ${fmtUTC(generatedAt)}).`,
    }
  return {
    ...base,
    tone: allOk ? 'ok' : 'warn',
    headline: allOk ? 'Whichever machine served it, it verified.' : 'Not every certificate valid then verified. A fingerprint tells which one you had.',
    text: `At ${when}, ${valid.length} certificate${valid.length === 1 ? ' was' : 's were'} valid for ${domain}. The gateway runs blue and green sides, each with its own certificate; your connection used one of them.`,
  }
}
