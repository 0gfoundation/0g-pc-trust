'use client'

// The lookup runs over the certificate summaries built into this page: nothing the
// visitor types leaves the browser.
import Link from 'next/link'
import { useRouter, useSearchParams } from 'next/navigation'
import { useMemo, useState } from 'react'
import type { CertSummary } from '@/lib/reports'
import { fmtUTC, normalizeFingerprint, short } from '@/lib/verdict'
import { Badge } from './ui'

interface EnvOption {
  env: string
  domain: string
  hasReport: boolean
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
  const qEnv = q.get('env') ?? envs[0]?.env ?? ''
  const qT = q.get('t') ? new Date(q.get('t')!) : null
  const qFp = q.get('fp') ?? ''

  const [env, setEnv] = useState(qEnv)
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

  const domain = envs.find((x) => x.env === env)?.domain
  return (
    <>
      <div className="card">
        <form className="check" onSubmit={submit}>
          <div className="full">
            <label>Service</label>
            <div className="seg" role="radiogroup">
              {envs.map((o) => (
                <button type="button" key={o.env} className={env === o.env ? 'on' : ''} onClick={() => setEnv(o.env)} role="radio" aria-checked={env === o.env}>
                  {o.domain}
                </button>
              ))}
            </div>
          </div>
          <div>
            <label htmlFor="t">Time of the request</label>
            <input id="t" type="datetime-local" value={time} onChange={(e) => setTime(e.target.value)} />
            <div className="hint">
              Read as{' '}
              <a href="#" onClick={(e) => { e.preventDefault(); setUtc(!utc) }}>
                {utc ? 'UTC' : `your time zone (${zone || 'local'})`}
              </a>
              ; click to switch
            </div>
          </div>
          <div>
            <label htmlFor="fp">Certificate fingerprint (SHA-256, optional)</label>
            <input id="fp" className="mono" value={fp} onChange={(e) => setFp(e.target.value)} placeholder="e.g. 05:BD:9F:45:…" spellCheck={false} />
            <div className="hint">
              <a href="#fingerprint">How to get it</a>
            </div>
          </div>
          <div className="full" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <button className="button" type="submit">
              Check
            </button>
            {error ? <span className="tone-bad">{error}</span> : null}
            <span className="muted small">Results as of {fmtUTC(generatedAt) || '—'}.</span>
          </div>
        </form>
      </div>

      {submitted ? <Result env={submitted.env} domain={envs.find((x) => x.env === submitted.env)?.domain ?? domain ?? ''} t={submitted.t} fp={submitted.fp} certs={certs} generatedAt={generatedAt} /> : null}

      <h2 id="fingerprint">How to get the certificate fingerprint</h2>
      <div className="two">
        <div className="card">
          <h3>In a browser</h3>
          <p className="muted">
            Open https://{domain}, click the padlock (or site settings) icon by the address → the certificate → its SHA-256
            fingerprint. This is the certificate your connection uses right now.
          </p>
        </div>
        <div className="card">
          <h3>On the command line</h3>
          <pre className="cmd">{`openssl s_client -connect ${domain}:443 \\
  -servername ${domain} </dev/null 2>/dev/null \\
  | openssl x509 -noout -fingerprint -sha256`}</pre>
        </div>
      </div>
      <p className="muted small">
        To check a past request you need the fingerprint from that connection. If your client did not record it, a lookup
        by time lists every certificate that was valid then.
      </p>
    </>
  )
}

function Result({ env, domain, t, fp, certs, generatedAt }: { env: string; domain: string; t: Date | null; fp: string | null; certs: CertSummary[]; generatedAt: string }) {
  if (fp) {
    const hit = certs.find((c) => c.sha === fp)
    if (!hit) return <NotFound fp={fp} domain={domain} generatedAt={generatedAt} />
    const when = t ? (t < new Date(hit.notBefore) ? 'before' : t > new Date(hit.notAfter) ? 'after' : 'valid') : null
    return (
      <>
        <h2>Result</h2>
        {hit.env !== env ? <div className="notice info">This certificate is for {hit.domain} ({hit.env}), not the service you chose.</div> : null}
        {when === 'before' ? <div className="notice warn">That time is before this certificate became valid ({fmtUTC(hit.notBefore)}), so the request cannot have used it. Check the time or the fingerprint.</div> : null}
        {when === 'after' ? <div className="notice warn">That time is after this certificate expired ({fmtUTC(hit.notAfter)}), so the request cannot have used it. Check the time or the fingerprint.</div> : null}
        <CertCard c={hit} />
      </>
    )
  }
  if (!t) return null
  const valid = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter))
  const allOk = valid.length > 0 && valid.every((c) => c.status === 'attested')
  return (
    <>
      <h2>Result</h2>
      {valid.length === 0 ? (
        <div className="notice warn">
          No archived certificate for {domain} was valid at {fmtUTC(t.toISOString())}. If that is within the last hour, it may
          not have been checked yet (results as of {fmtUTC(generatedAt)}).
        </div>
      ) : (
        <div className={`notice ${allOk ? 'ok' : 'warn'}`}>
          At {fmtUTC(t.toISOString())}, {valid.length} certificate{valid.length === 1 ? ' was' : 's were'} valid for {domain}{' '}
          (the gateway runs blue and green sides, each with its own certificate). Your connection used one of them; a
          fingerprint pins down which.{' '}
          {allOk ? 'Whichever it was, it verified.' : 'Not all of them verified, so use the fingerprint to see which one you had.'}
        </div>
      )}
      <div style={{ display: 'grid', gap: 12 }}>
        {valid.map((c) => (
          <CertCard key={c.sha} c={c} />
        ))}
      </div>
      <p className="muted small">
        Only archived certificates are listed here. For every certificate Certificate Transparency has logged for this
        domain, see <a href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.
      </p>
    </>
  )
}

function CertCard({ c }: { c: CertSummary }) {
  return (
    <div className={`card verdict tone-${c.tone}`}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <Badge tone={c.tone}>{c.label}</Badge>
        <Link href={`/${c.env}/cert/${c.sha}/`} className="mono">
          {short(c.sha, 16)}…
        </Link>
      </div>
      <p className="say">{c.headline}</p>
      <dl className="kv small" style={{ marginTop: 10 }}>
        <dt>Valid</dt>
        <dd>
          {fmtUTC(c.notBefore)} — {fmtUTC(c.notAfter)}
        </dd>
        <dt>Machine</dt>
        <dd className="mono">{c.appId ? `app ${short(c.appId, 12)} · instance ${short(c.instanceId, 12)}` : '—'}</dd>
        <dt>Running</dt>
        <dd>{c.code || '—'}</dd>
      </dl>
      <div className="links">
        <Link href={`/${c.env}/cert/${c.sha}/`}>Every step →</Link>
      </div>
    </div>
  )
}

function NotFound({ fp, domain, generatedAt }: { fp: string; domain: string; generatedAt: string }) {
  return (
    <>
      <h2>Result</h2>
      <div className="notice warn">The archive holds no certificate with fingerprint <span className="mono">{short(fp, 16)}…</span>.</div>
      <div className="card">
        <h3>What that can mean</h3>
        <ul className="plain">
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
    </>
  )
}
