'use client'

// The lookup runs over the certificate summaries built into this page: nothing the
// visitor types leaves the browser.
import { useRouter, useSearchParams } from 'next/navigation'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { CertSummary } from '@/lib/reports'
import { fmtUTC, normalizeFingerprint } from '@/lib/verdict'
import { Lock, Search } from 'lucide-react'
import { CertRow } from './CertRow'
import { CertTimeline } from './CertTimeline'
import { useEnv } from './Internal'
import { Terminal } from './Terminal'
import { StatusIcon } from './ui'

interface EnvOption {
  env: string
  domain: string
  hasReport: boolean
  /** Listed only on browsers that show internal environments, or when the link names it. */
  internal: boolean
}

/** A datetime-local value in the visitor's zone, or in UTC → a Date. */
function parseLocal(v: string, utc: boolean): Date | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v)) return null
  const d = new Date(utc ? `${v.length === 16 ? `${v}:00` : v}Z` : v)
  return Number.isNaN(d.getTime()) ? null : d
}

function toLocalInput(d: Date, utc: boolean): string {
  if (utc) return d.toISOString().slice(0, 16)
  const off = d.getTimezoneOffset() * 60_000
  return new Date(d.getTime() - off).toISOString().slice(0, 16)
}

export function CheckView({ envs, certs, generatedAt }: { envs: EnvOption[]; certs: CertSummary[]; generatedAt: string }) {
  const router = useRouter()
  const q = useSearchParams()
  const zone = typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : ''

  // The query string holds a submitted lookup, so a result can be linked to.
  // Without ?env=, the environment this browser has selected (mainnet unless switched).
  const fallback = envs.find((o) => !o.internal)?.env ?? envs[0]?.env ?? ''
  const selected = useEnv(fallback)
  const qEnv = q.get('env') ?? selected
  const qT = q.get('t') ? new Date(q.get('t')!) : null
  const qFp = q.get('fp') ?? ''

  const env = qEnv
  // Flipping the site-wide switch wins over a linked ?env=: the lookup is for the other environment, so drop it.
  // useEnv starts at the fallback and catches up to <html data-env> after mount; only a later change is a flip.
  const lastSelected = useRef<string | null>(null)
  useEffect(() => {
    if (selected !== document.documentElement.dataset.env) return
    if (lastSelected.current === null || lastSelected.current === selected) {
      lastSelected.current = selected
      return
    }
    lastSelected.current = selected
    if (q.get('env') && q.get('env') !== selected) router.replace('?', { scroll: false })
  }, [selected, q, router])
  const [utc, setUtc] = useState(false)
  const [time, setTime] = useState(qT && !Number.isNaN(qT.getTime()) ? toLocalInput(qT, false) : '')
  const [fp, setFp] = useState(qFp)
  const [error, setError] = useState('')

  const submitted = useMemo(() => {
    if (!q.get('t') && !q.get('fp')) return null
    const t = qT && !Number.isNaN(qT.getTime()) ? qT : null
    return { env: qEnv, t, fp: qFp ? normalizeFingerprint(qFp) : null, fpRaw: qFp }
  }, [q, qEnv, qT, qFp])

  function submit(e: React.FormEvent) {
    e.preventDefault()
    const t = time ? parseLocal(time, utc) : null
    if (time && !t) return setError('That time is not in a format this page reads')
    if (fp && !normalizeFingerprint(fp)) return setError('A fingerprint is a SHA-256: 64 hex digits (colons and spaces are fine)')
    if (!t && !fp) return setError('Give a time, a fingerprint, or both')
    setError('')
    const p = new URLSearchParams({ env })
    if (t) p.set('t', t.toISOString())
    if (fp) p.set('fp', normalizeFingerprint(fp)!)
    router.replace(`?${p.toString()}`, { scroll: false })
  }

  // Which environment is checked follows the site-wide switch (or a linked ?env=); this only names its service.
  const options = envs.filter((o) => o.env === env)
  const domain = envs.find((x) => x.env === env)?.domain
  return (
    <>
      <form className="panel check-form" onSubmit={submit}>
        <div className="field">
          <span className="step-n">1</span>
          <label>Service</label>
          <div className="seg" role="radiogroup">
            {options.map((o) => (
              <button type="button" key={o.env} className={env === o.env ? 'on' : ''} role="radio" aria-checked={env === o.env}>
                {o.domain}
              </button>
            ))}
          </div>
        </div>
        <div className="field">
          <span className="step-n">2</span>
          <label htmlFor="t">When was the request sent?</label>
          <input id="t" type="datetime-local" value={time} onChange={(e) => setTime(e.target.value)} />
          <div className="hint">
            In{' '}
            <a href="#" onClick={(e) => { e.preventDefault(); setUtc(!utc) }}>
              {utc ? 'UTC' : `your time zone (${zone || 'local'})`}
            </a>
            ; click to switch
          </div>
        </div>
        <div className="field">
          <span className="step-n">3</span>
          <label htmlFor="fp">
            Certificate fingerprint <span className="muted">(optional, pins down the machine)</span>
          </label>
          <input id="fp" className="mono" value={fp} onChange={(e) => setFp(e.target.value)} placeholder="SHA-256, e.g. 05:BD:9F:45:…" spellCheck={false} />
          <div className="hint">
            <a href="#fingerprint">How to get it</a>
          </div>
        </div>
        <div className="form-foot">
          <button className="button" type="submit">
            <Search size={16} aria-hidden /> Check
          </button>
          {error ? <span className="tone-bad">{error}</span> : null}
          <span className="muted small">
            <Lock size={13} aria-hidden /> Runs in your browser; nothing you type is sent. Results as of {fmtUTC(generatedAt) || '—'}.
          </span>
        </div>
      </form>

      {submitted ? <Result env={submitted.env} domain={envs.find((x) => x.env === submitted.env)?.domain ?? domain ?? ''} t={submitted.t} fp={submitted.fp} certs={certs} generatedAt={generatedAt} /> : null}

      <section id="fingerprint">
        <h2>Getting the fingerprint</h2>
        <div className="split-2">
          <div className="panel">
            <span className="kicker">In a browser</span>
            <ol className="howto">
              <li>Open https://{domain}</li>
              <li>Click the padlock, or the site settings icon, by the address</li>
              <li>Open the certificate and copy its SHA-256 fingerprint</li>
            </ol>
          </div>
          <div className="panel">
            <span className="kicker">On the command line</span>
            <Terminal lines={[`openssl s_client -connect ${domain}:443 \\`, `    -servername ${domain} </dev/null 2>/dev/null \\`, '  | openssl x509 -noout -fingerprint -sha256']} />
          </div>
        </div>
        <p className="muted small">
          A past request needs the fingerprint from that connection. Without it, a lookup by time lists every certificate
          valid then.
        </p>
      </section>
    </>
  )
}

function Result({ env, domain, t, fp, certs, generatedAt }: { env: string; domain: string; t: Date | null; fp: string | null; certs: CertSummary[]; generatedAt: string }) {
  if (fp) {
    const hit = certs.find((c) => c.sha === fp)
    if (!hit) return <NotFound fp={fp} domain={domain} generatedAt={generatedAt} />
    const when = t ? (t < new Date(hit.notBefore) ? 'before' : t > new Date(hit.notAfter) ? 'after' : 'valid') : null
    return (
      <section className="result">
        <h2>Result</h2>
        {hit.env !== env ? <div className="notice info">This certificate is for {hit.domain} ({hit.env}), not the service you chose.</div> : null}
        {when === 'before' ? <div className="notice warn">That time is before this certificate became valid ({fmtUTC(hit.notBefore)}), so the request cannot have used it. Check the time or the fingerprint.</div> : null}
        {when === 'after' ? <div className="notice warn">That time is after this certificate expired ({fmtUTC(hit.notAfter)}), so the request cannot have used it. Check the time or the fingerprint.</div> : null}
        <div className={`answer tone-${hit.tone}`}>
          <StatusIcon tone={hit.tone} size={28} />
          <div>
            <strong>{hit.label}</strong>
            <p>{hit.headline}</p>
          </div>
        </div>
        <div className="cert-list">
          <CertRow c={hit} />
        </div>
      </section>
    )
  }
  if (!t) return null
  const valid = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter))
  const allOk = valid.length > 0 && valid.every((c) => c.status === 'attested')
  return (
    <section className="result">
      <h2>Result</h2>
      {valid.length === 0 ? (
        <div className="notice warn">
          No archived certificate for {domain} was valid at {fmtUTC(t.toISOString())}. If that is within the last hour, it may
          not have been checked yet (results as of {fmtUTC(generatedAt)}).
        </div>
      ) : (
        <div className={`answer tone-${allOk ? 'ok' : 'warn'}`}>
          <StatusIcon tone={allOk ? 'ok' : 'warn'} size={28} />
          <div>
            <strong>
              {allOk
                ? `Whichever machine served it, it verified.`
                : 'Not every certificate valid then verified. A fingerprint tells which one you had.'}
            </strong>
            <p>
              At {fmtUTC(t.toISOString())}, {valid.length} certificate{valid.length === 1 ? ' was' : 's were'} valid for {domain}.
              The gateway runs blue and green sides, each with its own certificate; your connection used one of them.
            </p>
          </div>
        </div>
      )}
      <div className="panel">
        <CertTimeline env={env} certs={certs.filter((c) => c.env === env)} now={generatedAt || new Date().toISOString()} mark={t.toISOString()} />
      </div>
      <div className="cert-list">
        {valid.map((c) => (
          <CertRow key={c.sha} c={c} />
        ))}
      </div>
      <p className="muted small">
        Only archived certificates are listed here. For every certificate Certificate Transparency has logged for this
        domain, see <a href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.
      </p>
    </section>
  )
}

function NotFound({ fp, domain, generatedAt }: { fp: string; domain: string; generatedAt: string }) {
  return (
    <section className="result">
      <h2>Result</h2>
      <div className="answer tone-bad">
        <StatusIcon tone="bad" size={28} />
        <div>
          <strong>The archive holds no certificate with this fingerprint.</strong>
          <p className="mono">{fp}</p>
        </div>
      </div>
      <div className="panel">
        <h3>What that can mean</h3>
        <ul className="reasons">
          <li>The fingerprint was mistyped, or it belongs to another certificate in the chain (an intermediate). What is needed is the SHA-256 of the site&apos;s own certificate.</li>
          <li>The certificate is new and not checked yet. Evidence is archived every 15 minutes and checked here every hour (results as of {fmtUTC(generatedAt)}). Try again later.</li>
          <li>Your connection went through a corporate proxy, a debugging proxy or security software, which presents its own certificate in place of ours. Take the fingerprint again from another network.</li>
        </ul>
        <p>
          If none of these apply, this is exactly what the site is here to catch. Look the certificate up in{' '}
          <a href={`https://crt.sh/?q=${fp}`}>Certificate Transparency</a> to see who issued it to whom, and{' '}
          <a href="https://github.com/0gfoundation/0g-pc-trust/issues">report it on GitHub</a>.
          {domain ? <> Every certificate for this domain: <a href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.</> : null}
        </p>
      </div>
    </section>
  )
}
