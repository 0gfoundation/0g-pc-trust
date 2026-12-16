// The lookup on /check/, over what is on file for a domain: `pctrust-monitor ctcheck
// -from-history -json` (CI, .github/workflows/web.yml) lists every record of the
// Certificate Transparency history 0g-pc-records keeps, and every certificate
// archived from a gateway machine that the history lacks, expired or not, one per
// issuance, sorted as the live check sorts. Pure, so the client component can
// import it.
import { CT_GROUPS, groupOf, type CTCert } from './ct'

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
