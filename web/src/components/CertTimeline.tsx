import Link from 'next/link'
import type { CertSummary } from '@/lib/reports'
import { short } from '@/lib/verdict'

const DAY = 86_400_000

/**
 * Each machine is a lane; each certificate a bar from its issuance to now (or its expiry),
 * coloured by its result. Laid out at build time in percentages, so it needs no script.
 */
export function CertTimeline({ env, certs, now, mark }: { env: string; certs: CertSummary[]; now: string; mark?: string }) {
  const end = new Date(now).getTime()
  const issued = certs.map((c) => new Date(c.issued || c.notBefore).getTime()).filter((t) => !Number.isNaN(t))
  if (issued.length === 0) return <p className="muted small">No certificates archived yet.</p>
  const m = mark ? new Date(mark).getTime() : NaN
  const first = Math.min(...issued, ...(Number.isNaN(m) ? [] : [m]))
  const span = Math.max(14 * DAY, end - first + 2 * DAY)
  const start = Math.floor((end + DAY - span) / DAY) * DAY
  const total = end + DAY - start
  const pct = (t: number) => `${(((t - start) / total) * 100).toFixed(2)}%`

  const lanes = new Map<string, CertSummary[]>()
  for (const c of certs) {
    const k = c.appId || 'unknown'
    lanes.set(k, [...(lanes.get(k) ?? []), c])
  }
  const days = Math.round(total / DAY)
  const every = days <= 16 ? 2 : 7
  const ticks: number[] = []
  for (let t = start; t <= end; t += DAY) if (Math.round((t - start) / DAY) % every === 0) ticks.push(t)

  return (
    <div className={`timeline${Number.isNaN(m) ? '' : ' marked'}`} role="img" aria-label={`Certificates of ${env} over time, one lane per machine`}>
      <div className="tl-axis">
        {ticks.map((t) => (
          <span key={t} style={{ left: pct(t) }}>
            {new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })}
          </span>
        ))}
      </div>
      {[...lanes.entries()].map(([app, cs]) => (
        <div key={app} className="tl-lane">
          <span className="tl-label mono">{app === 'unknown' ? 'machine ?' : `app ${short(app, 6)}`}</span>
          <div className="tl-track">
            {ticks.map((t) => (
              <i key={t} className="tl-grid" style={{ left: pct(t) }} />
            ))}
            {cs.map((c) => {
              const from = new Date(c.issued || c.notBefore).getTime()
              const exp = new Date(c.notAfter).getTime()
              const to = Number.isNaN(exp) ? end : Math.min(exp, end)
              const open = Number.isNaN(exp) || exp > end
              return (
                <Link
                  key={c.sha}
                  href={`/${env}/cert/${c.sha}/`}
                  className={`tl-bar tone-${c.tone}${open ? ' open' : ''}`}
                  style={{ left: pct(from), width: `calc(${pct(to)} - ${pct(from)})` }}
                  title={`${c.label}: ${c.sha}`}
                >
                  <span className="mono">{short(c.sha, 8)}</span>
                  {c.code ? <span className="tl-code">{c.code}</span> : null}
                </Link>
              )
            })}
          </div>
        </div>
      ))}
      {!Number.isNaN(m) && m >= start && m <= end + DAY ? (
        <i className="tl-mark" style={{ left: `calc(var(--tl-label) + (100% - var(--tl-label)) * ${((m - start) / total).toFixed(4)})` }}>
          <span>your request</span>
        </i>
      ) : null}
      <i className="tl-now" style={{ left: `calc(var(--tl-label) + (100% - var(--tl-label)) * ${((end - start) / total).toFixed(4)})` }}>
        <span>now</span>
      </i>
    </div>
  )
}
