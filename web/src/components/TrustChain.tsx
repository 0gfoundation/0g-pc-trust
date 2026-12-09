import Link from 'next/link'
import { ArrowRight, Cpu, FileCode2, HardDrive, Lock, ScrollText } from 'lucide-react'
import { StatusIcon } from '@/components/ui'
import { CHAIN, linkOutcome, linkReason, short, STEP_OUTCOME, type RecordReport } from '@/lib/verdict'

const ICONS = { cert: Lock, intel: Cpu, boot: ScrollText, code: FileCode2, os: HardDrive }

/**
 * The five links from a certificate to an approved version, each with the result of the
 * steps behind it. `values` is what to show under each title (a fingerprint, a version).
 * `certPath` is the certificate page the cards open, at the link's steps; on that page
 * itself pass '' and the cards only change the hash (OpenOnHash opens the steps).
 */
export function TrustChain({
  record,
  values,
  certPath,
}: {
  record: RecordReport | null
  values: Partial<Record<string, string>>
  certPath: string
}) {
  return (
    <ol className="chain">
      {CHAIN.map((l, i) => {
        const o = linkOutcome(record, l.steps)
        const tone = STEP_OUTCOME[o].tone
        const why = linkReason(record, l.steps)
        const I = ICONS[l.key as keyof typeof ICONS]
        return (
          <li key={l.key} className={`link tone-${tone}`}>
            {i > 0 ? <ArrowRight className="arrow" size={16} aria-hidden /> : null}
            {certPath ? (
              <Link href={`${certPath}#link-${l.key}`} className="link-hit" aria-label={`${l.title}: how it was checked`} />
            ) : (
              <a href={`#link-${l.key}`} className="link-hit" aria-label={`${l.title}: how it was checked`} />
            )}
            <div className="link-head">
              <I size={20} strokeWidth={1.6} aria-hidden />
              <StatusIcon tone={tone} size={18} />
            </div>
            <span className="kicker">{l.kicker}</span>
            <strong>{l.title}</strong>
            <span className="plain">{l.plain}</span>
            <span className="value mono">{values[l.key] || '—'}</span>
            {why ? <span className="why">{why}</span> : null}
          </li>
        )
      })}
    </ol>
  )
}

/** What a record shows under each link. */
export function chainValues(r: RecordReport | null, sha: string, code: string, os: string): Record<string, string> {
  return {
    cert: `${short(sha, 12)}…`,
    intel: r?.timestamp
      ? `attested ${new Date(r.timestamp).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })}`
      : 'Intel TDX',
    boot: r?.app_id ? `app id ${short(r.app_id, 10)}…` : '',
    code,
    os,
  }
}
