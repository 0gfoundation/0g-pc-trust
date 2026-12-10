// Certificate Transparency, as `pctrust-monitor ctcheck -verified -json` reports it:
// every unexpired certificate for the domain from any CA, wildcards that cover it
// included, each sorted by what explains it. The same check 0g-pc-records runs on
// its archive; CI (.github/workflows/web.yml) runs it at build time. Pure, so client
// components can import it.
import type { Tone } from './verdict'

export type CTStatus =
  | 'attested'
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
  revoked: boolean
  issuer: { friendly_name: string; name: string }
  status: CTStatus
  /** For a listed certificate, its label in ct/<domain>.json; otherwise why. */
  reason?: string
}

export const CT_STATUS: Record<CTStatus, { label: string; tone: Tone }> = {
  attested: { label: 'Archived, verified', tone: 'ok' },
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
    statuses: ['unexplained', 'bundle_failed', 'bundle_incomplete'],
    text: 'Not explained by anything below, or archived with evidence that does not verify.',
  },
  {
    key: 'verified',
    title: 'Verified in a gateway machine',
    statuses: ['attested', 'bundle_unverified'],
    text: 'Obtained inside a gateway machine running approved code, as its archived evidence shows link by link.',
  },
  {
    key: 'listed',
    title: 'Listed with a reason',
    statuses: ['known'],
    text: 'Legitimately not from a gateway machine, each named with a public reason in the records repository: mostly certificates issued before archiving began.',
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
  const by = { attention: 0, verified: 0, listed: 0, wildcard: 0 } as Record<CTGroupKey, number>
  for (const c of certs) by[groupOf(c.status)]++
  const alerts = certs.filter((c) => groupOf(c.status) === 'attention')
  const tone: Tone = alerts.some((c) => CT_STATUS[c.status].tone === 'bad') ? 'bad' : alerts.length ? 'warn' : 'ok'
  return { total: certs.length, by, alerts, tone }
}

/** The latest not_after among certs: when the last of them stops being valid. */
export function lastExpiry(certs: CTCert[]): string {
  return certs.reduce((m, c) => (c.not_after > m ? c.not_after : m), '')
}
