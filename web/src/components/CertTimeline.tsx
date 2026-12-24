'use client'

import { ChevronLeft, ChevronRight } from 'lucide-react'
import Link from 'next/link'
import { useState } from 'react'
import type { CertSummary } from '@/lib/reports'
import { clip, DAY, pageOf, windowAt } from '@/lib/timeline'
import { short } from '@/lib/verdict'

const fmtDay = (t: number) => new Date(t).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' })

/**
 * Each machine is a lane; each certificate a bar from its issuance to now (or its expiry,
 * or its revocation), coloured by its result. It shows WINDOW_DAYS days at a time (lib/timeline.ts), the
 * newest first, so a long history does not squeeze every bar into a sliver; "Earlier"
 * pages back. With `mark` (a moment a visitor asked about) it opens on the window that
 * holds it.
 */
export function CertTimeline({ env, certs, now, mark }: { env: string; certs: CertSummary[]; now: string; mark?: string }) {
  const end = new Date(now).getTime()
  const issued = certs.map((c) => new Date(c.issued || c.notBefore).getTime()).filter((t) => !Number.isNaN(t))
  const m = mark ? new Date(mark).getTime() : NaN
  const first = issued.length ? Math.min(...issued, ...(Number.isNaN(m) ? [] : [m])) : end
  const [page, setPage] = useState(() => (Number.isNaN(m) ? 0 : pageOf(m, first, end)))
  if (issued.length === 0) return <p className="muted small">No certificates archived yet.</p>

  const w = windowAt(first, end, page)
  const total = w.end - w.start
  const frac = (t: number) => (t - w.start) / total
  const pct = (t: number) => `${(frac(t) * 100).toFixed(2)}%`

  const lanes = new Map<string, { c: CertSummary; from: number; to: number; open: boolean }[]>()
  for (const c of certs) {
    const from = new Date(c.issued || c.notBefore).getTime()
    const exp = new Date(c.notAfter).getTime()
    const revoked = c.revokedAt ? Date.parse(c.revokedAt) : NaN
    const over = Math.min(Number.isNaN(exp) ? Infinity : exp, Number.isNaN(revoked) ? Infinity : revoked)
    const to = Math.min(over, end)
    const seen = clip(from, to, w)
    if (!seen) continue
    const k = c.appId || 'unknown'
    lanes.set(k, [...(lanes.get(k) ?? []), { c, from: seen[0], to: seen[1], open: over > end && seen[1] === to }])
  }
  const days = Math.round(total / DAY)
  const every = days <= 16 ? 2 : 5
  const ticks: number[] = []
  for (let t = w.start; t <= w.end - DAY; t += DAY) if (Math.round((t - w.start) / DAY) % every === 0) ticks.push(t)

  return (
    <div>
      <div className={`timeline${Number.isNaN(m) ? '' : ' marked'}`} role="img" aria-label={`Certificates of ${env} from ${fmtDay(w.start)} to ${fmtDay(Math.min(w.end, end))}, one lane per machine`}>
        <div className="tl-axis">
          {ticks.map((t) => (
            <span key={t} style={{ left: pct(t) }}>
              {fmtDay(t)}
            </span>
          ))}
        </div>
        {[...lanes.entries()].map(([app, bars]) => (
          <div key={app} className="tl-lane">
            <span className="tl-label mono">{app === 'unknown' ? 'machine ?' : `app ${short(app, 6)}`}</span>
            <div className="tl-track">
              {ticks.map((t) => (
                <i key={t} className="tl-grid" style={{ left: pct(t) }} />
              ))}
              {bars.map(({ c, from, to, open }) => (
                <Link
                  key={c.sha}
                  href={`/cert/${c.sha}/`}
                  className={`tl-bar tone-${c.tone}${open ? ' open' : ''}`}
                  style={{ left: pct(from), width: `calc(${pct(to)} - ${pct(from)})` }}
                  title={`${c.label}: ${c.sha}`}
                >
                  <span className="mono">{short(c.sha, 8)}</span>
                  {c.code ? <span className="tl-code">{c.code}</span> : null}
                </Link>
              ))}
            </div>
          </div>
        ))}
        {lanes.size === 0 ? <p className="muted small tl-empty">No certificate was live in these days.</p> : null}
        {!Number.isNaN(m) && m >= w.start && m <= w.end ? (
          <i className="tl-mark" style={{ left: `calc(var(--tl-label) + (100% - var(--tl-label)) * ${frac(m).toFixed(4)})` }}>
            <span>your request</span>
          </i>
        ) : null}
        {end >= w.start && end <= w.end ? (
          <i className="tl-now" style={{ left: `calc(var(--tl-label) + (100% - var(--tl-label)) * ${frac(end).toFixed(4)})` }}>
            <span>now</span>
          </i>
        ) : null}
      </div>
      {w.pages > 1 ? (
        <div className="tl-pager">
          <button type="button" className="show-more" onClick={() => setPage((p) => p + 1)} disabled={page >= w.pages - 1}>
            <ChevronLeft size={14} aria-hidden /> Earlier
          </button>
          <span className="muted small mono">
            {fmtDay(w.start)} – {fmtDay(Math.min(w.end, end))}
          </span>
          <button type="button" className="show-more" onClick={() => setPage((p) => p - 1)} disabled={page <= 0}>
            Later <ChevronRight size={14} aria-hidden />
          </button>
        </div>
      ) : null}
    </div>
  )
}
