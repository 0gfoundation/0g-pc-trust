// Certificate Transparency, as `pctrust-monitor ctcheck -verified -json` reports it:
// every unexpired certificate for the domain from any CA, wildcards that cover it
// included, each sorted by what explains it. The same check 0g-pc-records runs on
// its archive; CI (.github/workflows/web.yml) runs it at build time. Pure, so client
// components can import it.
import { leaked, resultOf, worstTone, type CertStatus, type Tone } from './verdict'

export type CTStatus =
  | 'attested'
  | 'revoked'
  | 'key_compromised'
  | 'bundle_failed'
  | 'bundle_incomplete'
  | 'bundle_unverified'
  | 'known'
  | 'wildcard_gap'
  | 'unexplained'

/** One certificate, as ctcheck writes it (Cert Spotter's issuance plus a status). */
export interface CTCert {
  cert_sha256: string
  pubkey_sha256: string
  dns_names: string[]
  not_before: string
  not_after: string
  /** Its CA has revoked it, by Cert Spotter. */
  revoked: boolean
  /** When, and the RFC 5280 CRLReason, as far as Cert Spotter knows. */
  revocation?: { time?: string; reason?: string }
  issuer: { friendly_name: string; name: string }
  status: CTStatus
  /** For a listed certificate, its label in ct/<domain>.json; otherwise why. */
  reason?: string
}

export const CT_STATUS: Record<CTStatus, { label: string; tone: Tone }> = {
  attested: { label: 'Archived, verified', tone: 'ok' },
  revoked: { label: 'Archived, revoked', tone: 'off' },
  key_compromised: { label: 'Key compromised', tone: 'bad' },
  bundle_failed: { label: 'Archived, failed', tone: 'bad' },
  bundle_incomplete: { label: 'Archived, incomplete', tone: 'warn' },
  bundle_unverified: { label: 'Archived', tone: '' },
  known: { label: 'Listed', tone: '' },
  wildcard_gap: { label: 'Wildcard', tone: '' },
  unexplained: { label: 'Unexplained', tone: 'bad' },
}

/** The groups a page shows, in this order. Attention first: it is why the check exists. */
export const CT_GROUPS = [
  {
    key: 'attention',
    title: 'Needs attention',
    statuses: ['unexplained', 'key_compromised', 'bundle_failed', 'bundle_incomplete'],
    text: 'Not explained by anything below; or archived, but the evidence does not verify, the check could not be finished, or the private key was reported compromised. Each says which.',
  },
  {
    key: 'verified',
    title: 'Verified in a gateway machine',
    statuses: ['attested', 'bundle_unverified'],
    text: 'Obtained inside a gateway machine running approved code, as its archived evidence shows link by link.',
  },
  {
    key: 'revoked',
    title: 'Revoked',
    statuses: ['revoked'],
    text: 'Obtained inside a gateway machine, and revoked at the CA since, as when the version it ran is retired. Not to be trusted from then on, though most browsers do not check and still accept it until it expires.',
  },
  {
    key: 'listed',
    title: 'Listed with a reason',
    statuses: ['known'],
    text: 'Legitimately not from a gateway machine, each named with a public reason in the records repository: mostly certificates issued before archiving began. Some may still be usable, such as a rollback target outside a TEE: its reason says so.',
  },
  {
    key: 'wildcard',
    title: 'Wildcard certificates',
    statuses: ['wildcard_gap'],
    text: 'Certificates for *.0g.ai, not obtained inside a gateway machine. Whoever holds one could serve this domain without a new certificate appearing: a known gap, which this check reports but cannot close.',
  },
] as const satisfies readonly { key: string; title: string; statuses: readonly CTStatus[]; text: string }[]

export type CTGroupKey = (typeof CT_GROUPS)[number]['key']

export function groupOf(s: CTStatus): CTGroupKey {
  return CT_GROUPS.find((g) => (g.statuses as readonly CTStatus[]).includes(s))!.key
}

/** What a summary line needs: totals, the certificates to flag, and the tone. */
export function tallyCT(certs: CTCert[]): { total: number; by: Record<CTGroupKey, number>; alerts: CTCert[]; tone: Tone } {
  const by = { attention: 0, verified: 0, revoked: 0, listed: 0, wildcard: 0 } as Record<CTGroupKey, number>
  for (const c of certs) by[groupOf(c.status)]++
  const alerts = certs.filter((c) => groupOf(c.status) === 'attention')
  const tone: Tone = alerts.some((c) => CT_STATUS[c.status].tone === 'bad') ? 'bad' : alerts.length ? 'warn' : 'ok'
  return { total: certs.length, by, alerts, tone }
}

/** The latest not_after among certs: when the last of them stops being valid. */
export function lastExpiry(certs: CTCert[]): string {
  return certs.reduce((m, c) => (c.not_after > m ? c.not_after : m), '')
}

/** An archived certificate, as much of it as certView needs. */
export interface ArchivedCert {
  sha: string
  notAfter: string
  status: CertStatus
  /** When its CA revoked it, if it has: also for a certificate whose status says something else. */
  revokedAt?: string
  /** The reason its CA gives (RFC 5280 CRLReason). */
  revocationReason?: string
  /** Another certificate with its key was revoked for a compromised key: which. */
  leakedWith?: string
}

/** Whether a certificate has expired at `now`. Not when its expiry is not known (no record to read it from). */
export function expiredAt(c: { notAfter: string }, now: string): boolean {
  return !!c.notAfter && Date.parse(c.notAfter) <= Date.parse(now)
}

/** The group an archived certificate belongs in by pcverify's verdict, where CT does not list it. */
export function groupOfArchived(c: ArchivedCert): CTGroupKey {
  if (leaked(c)) return 'attention'
  return c.status === 'attested' ? 'verified' : c.status === 'revoked' ? 'revoked' : 'attention'
}

/** The certificates of a domain as the site counts them: CT's, and the archive's that CT does not list. */
export interface CertView<A extends ArchivedCert> {
  ct: ReturnType<typeof tallyCT>
  /**
   * Archived and still valid at `now`, but not in the CT report: Cert Spotter lists a
   * certificate some time after it is issued, and the report is hourly. Counted with
   * the rest by pcverify's verdict, so a new certificate is neither hidden nor excused.
   */
  pending: A[]
  /** Archived and no longer valid at `now`. */
  earlier: A[]
  /** Every certificate that has not expired, the revoked ones included. */
  total: number
  /** Those of them no CA has revoked, whatever group they are in. */
  valid: number
  verified: number
  /** The group: ours, revoked, and no more to it. Others revoked need attention. */
  revoked: number
  attention: number
  tone: Tone
}

/** Splits the archive against the CT report, as of `now` (the build's time, not the reader's). */
export function certView<A extends ArchivedCert>(ct: CTCert[], archived: A[], now: string): CertView<A> {
  const t = tallyCT(ct)
  const inCT = new Set(ct.map((c) => c.cert_sha256))
  const expired = (c: A) => expiredAt(c, now)
  // Its CA has revoked it, by the CA's list (the archive's) or by Cert Spotter.
  const over = (c: ArchivedCert) => c.status === 'revoked' || c.revocationReason !== undefined || !!c.revokedAt
  const goneArchived = new Set(archived.filter(over).map((c) => c.sha))
  const goneCT = ct.filter((c) => c.revoked || c.status === 'revoked' || goneArchived.has(c.cert_sha256))
  const outside = archived.filter((c) => !inCT.has(c.sha))
  const pending = outside.filter((c) => !expired(c))
  const pendingIn = (k: CTGroupKey) => pending.filter((c) => groupOfArchived(c) === k)
  const pendingBad = pendingIn('attention')
  return {
    ct: t,
    pending,
    earlier: outside.filter(expired),
    total: t.total + pending.length,
    valid: t.total + pending.length - goneCT.length - pending.filter(over).length,
    verified: t.by.verified + pendingIn('verified').length,
    revoked: t.by.revoked + pendingIn('revoked').length,
    attention: t.alerts.length + pendingBad.length,
    tone: worstTone([t.tone, ...pendingBad.map((c) => resultOf(c.status, !!c.revokedAt, c.revocationReason, c.leakedWith).tone)]),
  }
}
