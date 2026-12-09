import { ArrowRight } from 'lucide-react'
import Link from 'next/link'
import type { CertSummary } from '@/lib/reports'
import { CHAIN, fmtUTC, short, STEP_OUTCOME } from '@/lib/verdict'
import { StatusIcon } from './ui'

/** The five links of a certificate's trust chain as five small marks. */
export function MiniChain({ links }: { links: CertSummary['links'] }) {
  return (
    <span className="mini-chain">
      {CHAIN.map((l, i) => {
        const o = STEP_OUTCOME[links[i] ?? '']
        return (
          <span key={l.key} className={`mini-link tone-${o.tone}`} title={`${l.title}: ${o.label}`}>
            <i />
            <span>{l.title}</span>
          </span>
        )
      })}
    </span>
  )
}

/** A certificate in a list: its result, what it ran, where, and the chain at a glance. */
export function CertRow({ c, note }: { c: CertSummary; note?: React.ReactNode }) {
  return (
    <Link href={`/${c.env}/cert/${c.sha}/`} className={`cert-row tone-${c.tone}`}>
      <StatusIcon tone={c.tone} size={22} />
      <div className="cert-main">
        <div className="cert-title">
          <span className={`label tone-${c.tone}`}>{c.label}</span>
          <span className="mono">{short(c.sha, 16)}…</span>
        </div>
        <div className="cert-meta">
          <span>
            <span className="kicker">Running</span> <span className="mono">{c.code || '—'}</span>
          </span>
          <span>
            <span className="kicker">Issued</span> {fmtUTC(c.issued)}
          </span>
          <span>
            <span className="kicker">Machine</span> <span className="mono">{c.appId ? `app ${short(c.appId, 8)}` : '—'}</span>
          </span>
        </div>
        {note ? <div className="cert-note">{note}</div> : null}
      </div>
      <MiniChain links={c.links} />
      <ArrowRight className="go" size={18} aria-hidden />
    </Link>
  )
}
