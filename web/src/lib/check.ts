// The lookup on /check/, over what is on file for a domain: `pctrust-monitor ctcheck
// -from-history -json` (CI, .github/workflows/web.yml) lists every record of the
// Certificate Transparency history 0g-pc-records keeps, and every certificate
// archived from a gateway machine that the history lacks, expired or not, one per
// issuance, sorted as the live check sorts. Pure, so the client component can
// import it.
import { CT_GROUPS, CT_STATUS, groupOf, type CTCert } from './ct'
import { fmtUTC, leaked, ROUTINE_REASON, type CertStatus, type StepOutcome, type Tone } from './verdict'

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
  status: CertStatus
  /** When its CA revoked it, if it has. */
  revokedAt?: string
  /** The reason its CA gives (RFC 5280 CRLReason). */
  revocationReason?: string
  /** Another certificate with its key was revoked for a compromised key: which. */
  leakedWith?: string
}

/** Whether a certificate's CA had revoked it by t. From then on it is not to be trusted, whatever its validity says. */
export function revokedBy(c: { status: CertStatus; revokedAt?: string }, t: Date): boolean {
  if (!c.revokedAt) return c.status === 'revoked'
  return Date.parse(c.revokedAt) <= t.getTime()
}

/**
 * Whether a certificate was good at t: its evidence verifies, and its CA had not revoked
 * it. Never for one whose key was compromised: since when is not known.
 */
function goodAt(c: { status: CertStatus; revokedAt?: string; revocationReason?: string; leakedWith?: string }, t: Date): boolean {
  return !leaked(c) && (c.status === 'attested' || c.status === 'revoked') && !revokedBy(c, t)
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
export function shasOf(c: { cert_sha256: string; also?: string[] }): string[] {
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
  /**
   * Those of ours the CA had revoked by t, kept apart: the machines behind them had been
   * retired, so they say nothing about what the gateway ran, but most browsers would
   * still have accepted them.
   */
  revoked: { c: OnFileCert; archived: A }[]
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
  const revoked: AtTime<A>['revoked'] = []
  const others: OnFileCert[] = []
  for (const c of valid) {
    const a = shasOf(c)
      .map((s) => bySha.get(s))
      .find((x) => x)
    // Only one whose evidence verifies: a failing one stays in sight, revoked or not.
    if (a) (a.status === 'revoked' && revokedBy(a, t) ? revoked : gateway).push({ c, archived: a })
    else others.push(c)
  }
  others.sort((x, y) => ORDER.indexOf(groupOf(x.status)) - ORDER.indexOf(groupOf(y.status)))
  const versions = [...new Set(gateway.map((g) => g.archived.code))]
  const start = historyStart(certs)
  return { valid, gateway, revoked, others, versions, beforeHistory: !!start && t.getTime() < Date.parse(start) }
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
  revoked: 'with a revoked key',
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
  /** When its CA revoked it. Absent when it has not, or that is not known. */
  revokedAt?: string
  /** The reason its CA gives (RFC 5280 CRLReason; 'unspecified' for none). With revokedAt. */
  revocationReason?: string
  /**
   * The CA's list that did not have it, and when a build read it: for the next builds,
   * should they not be able to read one (scripts/pcverify-report.sh).
   */
  notRevoked?: { read_at: string; url?: string; this_update?: string; next_update?: string }
  /**
   * Another certificate with its public key was revoked because the key was compromised:
   * the monitor's words for which. Absent when its own revocation says so.
   */
  leakedWith?: string
  /** The outcome of each link of the trust chain, in CHAIN's order. */
  links: StepOutcome[]
}

/** Changes when CheckData changes in a way an older reader would misread. */
export const CHECK_DATA_FORMAT = 2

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

const UNKNOWN_SINCE = 'When it was compromised is not known, so whether a connection that used it could be trusted cannot be determined.'

/** What a revocation, of the certificate or of another with its key, means for a request at t. */
function revocationNotices(t: Date | null, c: CertSummary): Notice[] {
  const out: Notice[] = []
  // Once revoked, it was not to be trusted whenever the key got out.
  const revokedThen = !!t && !outside(t, c.notBefore, c.notAfter) && revokedBy(c, t)
  if (c.leakedWith !== undefined)
    out.push({ tone: 'warn', text: `This certificate's private key was reported compromised${c.leakedWith ? ` (${c.leakedWith})` : ''}.${revokedThen ? '' : ` ${UNKNOWN_SINCE}`}` })
  if (!t || outside(t, c.notBefore, c.notAfter) || !c.revokedAt) return out
  const when = fmtUTC(c.revokedAt)
  // Whatever its evidence says: from then on it was not to be trusted.
  if (revokedThen)
    out.push({ tone: 'warn', text: `By that time the CA had revoked this certificate (${when}), so a connection that used it should not have been trusted. Most browsers do not check, and accept it until it expires.` })
  else if (c.status === 'attestation_failed' || c.status === 'no_record' || c.leakedWith !== undefined)
    // Not to be trusted before it either, which the result or the notice above says.
    return out
  else if (leaked(c))
    out.push({ tone: 'warn', text: `The CA revoked this certificate (${when}) because its private key was reported compromised. ${UNKNOWN_SINCE}` })
  else if (c.status === 'revoked')
    out.push({ tone: 'info', text: `That time is before the CA revoked this certificate (${when}), so it was still good then.` })
  return out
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
  /** Gateway certificates the CA had revoked by t. Not in gateway, nor in versions. */
  revoked: CertSummary[]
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
  /** Those the CA had revoked by t. Not in valid. */
  revoked: CertSummary[]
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
      return { kind: 'archived', env: q.env, domain, cert: hit, outside: o, notices: [...other, ...outsideNotice(o, hit.notBefore, hit.notAfter), ...revocationNotices(q.t, hit)] }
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

/** When Cert Spotter says a certificate that is not archived was revoked, and what that means for a request at t. */
function ctRevocation(c: OnFileCert, t: Date | null): string {
  const { time, reason } = c.revocation ?? {}
  const after = 'connection made since should not have been trusted.'
  if (!time) return `When is not on file${reason ? ` (${reason})` : ''}. A ${after}`
  const when = `It was revoked ${fmtUTC(time)}${reason ? ` (${reason})` : ''}.`
  return t && t.getTime() < Date.parse(time) ? `${when} The time you gave is before that.` : `${when} A ${after}`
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
    case 'revoked':
      // Not archived itself: another certificate with a revoked one's key, or the build
      // has no report of it. The reason says which, and what was revoked when.
      if (c.revoked) {
        headline = 'Its CA has revoked this certificate, which has the key of a certificate obtained inside a gateway machine.'
        text = `${ctRevocation(c, q.t)} ${c.reason ?? ''}`.trim()
        break
      }
      headline = 'This certificate has the key of a gateway certificate that its CA has revoked.'
      text = `A connection made since should not have been trusted. ${c.reason ?? ''}`.trim()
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
      if (c.status === 'unexplained') {
        headline = 'Nothing explains this certificate.'
        text = `It is logged in Certificate Transparency for ${names}, but it was neither obtained inside a gateway machine nor listed with a reason. If your connection used it, report it.`
      } else if (c.status === 'key_compromised') {
        headline = "This certificate's private key was reported compromised."
        text = `${UNKNOWN_SINCE} ${c.reason ?? ''}`.trim()
      } else {
        headline = st.label
        text = c.reason || ''
      }
  }
  const o = outside(q.t, c.not_before, c.not_after)
  // The answer above is about where it came from, not this.
  const revoked: Notice[] =
    c.revoked && c.status !== 'revoked'
      ? [{ tone: 'warn', text: `Its CA has revoked this certificate, as Cert Spotter reports. ${ctRevocation(c, q.t)}` }]
      : []
  const other: Notice[] = found.env !== q.env ? [{ tone: 'info', text: `This certificate is on file for the ${found.env} service, not the one you chose.` }] : []
  return {
    kind: 'on_file',
    env: q.env,
    domain,
    foundIn: found.env,
    cert: c,
    outside: o,
    notices: [...other, ...outsideNotice(o, c.not_before, c.not_after), ...revoked],
    tone: st.tone || 'warn',
    headline,
    text,
  }
}

/** What the answers by time say about gateway certificates revoked by then, or ''. */
function revokedSentence(revoked: CertSummary[]): string {
  const n = revoked.length
  if (n === 0) return ''
  const nLeaked = revoked.filter(leaked).length
  const key = nLeaked ? ` The private key of ${n === 1 ? 'that certificate' : `${nLeaked} of those ${n}`} has been reported compromised.` : ''
  return ` ${n} gateway ${plural(n, 'certificate', 'certificates')} that had not expired had been revoked at the CA by then: a connection that used ${plural(n, 'it', 'one')} should not have been trusted, though most browsers do not check.${key}`
}

/** How a time's answer is shown when what was in force verified: revocations of ours are routine; others, and any of a compromised key, are not. */
function toneBeside(revoked: CertSummary[]): Tone {
  return revoked.every((c) => c.revocationReason === ROUTINE_REASON && !leaked(c)) ? 'ok' : 'warn'
}

/** What the answers by time say about certificates counted as in force, their evidence not verifying, that had been revoked by then, or ''. */
function alsoRevokedSentence(certs: CertSummary[], t: Date): string {
  const n = certs.filter((c) => revokedBy(c, t)).length
  return n ? ` ${n} of them had been revoked at the CA by then.` : ''
}

/** What the answers by time say about certificates in force then whose key was compromised, or ''. */
function compromisedSentence(n: number): string {
  if (n === 0) return ''
  return ` The private key of ${n} of these certificates has been reported compromised. When it was compromised is not known, so whether a connection that used ${plural(n, 'it', 'one')} could be trusted cannot be determined.`
}

/** "; a request … was served by one of them": which certificates could have served it. */
const orRevoked = (n: number) => (n ? ', or by one revoked by then' : '')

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
    revoked: r.revoked.map((g) => g.archived),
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
  const nLeaked = r.gateway.filter((g) => leaked(g.archived)).length
  const gwOk = r.gateway.length > 0 && r.gateway.every((g) => goodAt(g.archived, t))
  const bad = r.others.some((c) => CT_STATUS[c.status].tone === 'bad')
  const headline = r.gateway.length
    ? gwOk
      ? r.revoked.length
        ? 'The gateway certificates still in force then verified; others had been revoked. A fingerprint tells which one you had.'
        : 'Whichever gateway machine served it, it verified.'
      : nLeaked
        ? 'Not every gateway certificate valid then can be trusted. A fingerprint tells which one you had.'
        : 'Not every gateway certificate valid then verified. A fingerprint tells which one you had.'
    : r.revoked.length
      ? 'Every certificate from a gateway machine that was valid then had been revoked.'
      : 'No certificate from a gateway machine was valid then.'
  const first = r.gateway.length
    ? `At ${when}, ${r.gateway.length} ${plural(r.gateway.length, 'certificate obtained inside a gateway machine was', 'certificates obtained inside gateway machines were')} ${r.revoked.length ? 'in force' : 'valid'} for ${domain}. The gateway runs blue and green sides, each with its own certificate; a request that reached it was served by one of them${orRevoked(r.revoked.length)}.${alsoRevokedSentence(base.gateway, t)}${compromisedSentence(nLeaked)}`
    : r.revoked.length
      ? `At ${when}, no certificate obtained inside a gateway machine was in force for ${domain}.`
      : `At ${when}, none of the certificates valid for ${domain} was obtained inside a gateway machine.`
  const rest = r.others.length
    ? ` ${r.others.length} other ${plural(r.others.length, 'certificate was', 'certificates were')} valid then (${countByGroup(r.others)}): a server holding one could have answered for ${domain} instead. The fingerprint of your connection tells which certificate it used.`
    : ''
  return { ...base, tone: bad ? 'bad' : gwOk ? toneBeside(base.revoked) : 'warn', headline, text: first + revokedSentence(base.revoked) + rest }
}

function archivedAtAnswer(env: string, domain: string, t: Date, certs: CertSummary[], generatedAt: string): ArchivedAtAnswer {
  const all = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter))
  const revoked = all.filter((c) => c.status === 'revoked' && revokedBy(c, t))
  const valid = all.filter((c) => !revoked.includes(c))
  const allOk = valid.length > 0 && valid.every((c) => goodAt(c, t))
  const nLeaked = valid.filter(leaked).length
  const when = fmtUTC(t.toISOString())
  const base = { kind: 'archived_at_time' as const, env, domain, t: t.toISOString(), valid, revoked }
  if (all.length === 0)
    return {
      ...base,
      tone: 'warn',
      headline: `No archived certificate for ${domain} was valid at ${when}.`,
      text: `If that is within the last hour, it may not have been checked yet (results as of ${fmtUTC(generatedAt)}).`,
    }
  if (valid.length === 0)
    return {
      ...base,
      tone: 'warn',
      headline: 'Every archived certificate valid then had been revoked.',
      text: `At ${when}, no archived certificate was in force for ${domain}.${revokedSentence(revoked)}`,
    }
  return {
    ...base,
    tone: allOk ? toneBeside(revoked) : 'warn',
    headline: allOk
      ? revoked.length
        ? 'The certificates still in force then verified; others had been revoked. A fingerprint tells which one you had.'
        : 'Whichever machine served it, it verified.'
      : nLeaked
        ? 'Not every certificate valid then can be trusted. A fingerprint tells which one you had.'
        : 'Not every certificate valid then verified. A fingerprint tells which one you had.',
    text: `At ${when}, ${valid.length} certificate${valid.length === 1 ? ' was' : 's were'} ${revoked.length ? 'in force' : 'valid'} for ${domain}. The gateway runs blue and green sides, each with its own certificate; your connection used one of them${orRevoked(revoked.length)}.${alsoRevokedSentence(valid, t)}${compromisedSentence(nLeaked)}${revokedSentence(revoked)}`,
  }
}
