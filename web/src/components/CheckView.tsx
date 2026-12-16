'use client'

// The lookup runs over the certificate summaries built into this page: nothing the
// visitor types leaves the browser.
import { useRouter, useSearchParams } from 'next/navigation'
import { useMemo, useState } from 'react'
import Link from 'next/link'
import { atTime, countByGroup, findInHistory, historyStart, shasOf, validAt, type OnFileCert } from '@/lib/check'
import { CT_GROUPS, CT_STATUS, groupOf } from '@/lib/ct'
import type { CertSummary } from '@/lib/reports'
import { fmtUTC, normalizeFingerprint } from '@/lib/verdict'
import { Lock, Search } from 'lucide-react'
import { CertRow } from './CertRow'
import { CertTimeline } from './CertTimeline'
import { CTRow } from './CTSection'
import { useEnv } from './Internal'
import { Terminal } from './Terminal'
import { StatusIcon } from './ui'
import { NEW_TAB } from '@/lib/links'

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

/** What is on file for each environment (see lib/check), or null where this build has none. */
type History = Record<string, OnFileCert[] | null>

export function CheckView({ envs, certs, history, generatedAt }: { envs: EnvOption[]; certs: CertSummary[]; history: History; generatedAt: string }) {
  const router = useRouter()
  const q = useSearchParams()
  const zone = typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : ''

  // The query string holds a submitted lookup, so a result can be linked to.
  // Without ?env=, the environment this browser has selected (mainnet unless switched).
  const fallback = envs.find((o) => !o.internal)?.env ?? envs[0]?.env ?? ''
  const selected = useEnv(fallback)
  const named = q.get('env')
  const qEnv = named && envs.some((o) => o.env === named) ? named : selected
  const qT = q.get('t') ? new Date(q.get('t')!) : null
  const qFp = q.get('fp') ?? ''

  const env = qEnv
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

      {submitted ? (
        <Result
          env={submitted.env}
          domain={envs.find((x) => x.env === submitted.env)?.domain ?? domain ?? ''}
          t={submitted.t}
          fp={submitted.fp}
          certs={certs}
          history={history}
          generatedAt={generatedAt}
        />
      ) : null}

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
          A past request needs the fingerprint from that connection. Without it, a lookup by time lists every
          certificate on file that was valid then, and the versions the gateway machines among them ran.
        </p>
      </section>
    </>
  )
}

function Result({
  env,
  domain,
  t,
  fp,
  certs,
  history,
  generatedAt,
}: {
  env: string
  domain: string
  t: Date | null
  fp: string | null
  certs: CertSummary[]
  history: History
  generatedAt: string
}) {
  const onFile = history[env] ?? null
  if (fp) {
    // On file for any environment: a fingerprint for the other service says so.
    const found = findInHistory(history, env, fp)
    const hit = certs.find((c) => c.sha === fp) ?? (found ? certs.find((c) => c.env === found.env && shasOf(found.c).includes(c.sha)) : undefined)
    if (hit) return <ArchivedHit env={env} t={t} hit={hit} />
    if (found) return <OnFileHit env={env} domain={domain} t={t} found={found} />
    return (
      <>
        <NotFound fp={fp} domain={domain} generatedAt={generatedAt} history={!!onFile} />
        {t && onFile ? <OnFileAt env={env} domain={domain} t={t} onFile={onFile} certs={certs} generatedAt={generatedAt} /> : null}
      </>
    )
  }
  if (!t) return null
  if (onFile) return <OnFileAt env={env} domain={domain} t={t} onFile={onFile} certs={certs} generatedAt={generatedAt} />
  return <ArchivedAt env={env} domain={domain} t={t} certs={certs} generatedAt={generatedAt} />
}

/** A notice when t falls outside a certificate's validity: the request cannot have used it. */
function OutsideValidity({ t, notBefore, notAfter }: { t: Date | null; notBefore: string; notAfter: string }) {
  if (!t || !notBefore || !notAfter || validAt({ not_before: notBefore, not_after: notAfter }, t)) return null
  return t < new Date(notBefore) ? (
    <div className="notice warn">That time is before this certificate became valid ({fmtUTC(notBefore)}), so the request cannot have used it. Check the time or the fingerprint.</div>
  ) : (
    <div className="notice warn">That time is after this certificate expired ({fmtUTC(notAfter)}), so the request cannot have used it. Check the time or the fingerprint.</div>
  )
}

/** The fingerprint is of a certificate archived from a gateway machine. */
function ArchivedHit({ env, t, hit }: { env: string; t: Date | null; hit: CertSummary }) {
  return (
    <section className="result">
      <h2>Result</h2>
      {hit.env !== env ? <div className="notice info">This certificate is for {hit.domain} ({hit.env}), not the service you chose.</div> : null}
      <OutsideValidity t={t} notBefore={hit.notBefore} notAfter={hit.notAfter} />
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

/** The fingerprint is of a certificate on file that no gateway machine's archive holds. */
function OnFileHit({ env, domain, t, found }: { env: string; domain: string; t: Date | null; found: { env: string; c: OnFileCert } }) {
  const c = found.c
  const st = CT_STATUS[c.status]
  const names = c.dns_names.join(', ')
  let strong: string
  let text: string
  const tone = st.tone || 'warn'
  switch (groupOf(c.status)) {
    case 'verified':
      // A certificate whose key is an archived one's, not archived itself.
      strong = 'This certificate has the key of a certificate obtained inside a gateway machine.'
      text = `It is not archived itself: ${c.reason || 'its public key is an archived certificate\'s'}. Look that certificate up on Certificates.`
      break
    case 'listed':
      strong = 'This certificate was not obtained inside a gateway machine.'
      text = `It is listed in the records repository with a public reason: ${c.reason || 'none given'}. A connection that used it was not served by a gateway machine.`
      break
    case 'wildcard':
      strong = 'This is a wildcard certificate, not obtained inside a gateway machine.'
      text = `It is for ${names}. Whoever holds it can serve ${domain}, so a connection that used it was not served by a gateway machine. Wildcards are a known gap this site reports but cannot close.`
      break
    default:
      strong = c.status === 'unexplained' ? 'Nothing explains this certificate.' : st.label
      text =
        c.status === 'unexplained'
          ? `It is logged in Certificate Transparency for ${names}, but it was neither obtained inside a gateway machine nor listed with a reason. If your connection used it, report it.`
          : c.reason || ''
  }
  return (
    <section className="result">
      <h2>Result</h2>
      {found.env !== env ? <div className="notice info">This certificate is on file for the {found.env} service, not the one you chose.</div> : null}
      <OutsideValidity t={t} notBefore={c.not_before} notAfter={c.not_after} />
      <div className={`answer tone-${tone}`}>
        <StatusIcon tone={tone} size={28} />
        <div>
          <strong>{strong}</strong>
          <p>{text}</p>
        </div>
      </div>
      <div className="ct-list">
        <CTRow c={c} note={rowNote(c)} />
      </div>
      {c.status === 'unexplained' ? (
        <p className="muted small">
          <a {...NEW_TAB} href="https://github.com/0gfoundation/0g-pc-trust/issues">Report it on GitHub</a>.
        </p>
      ) : null}
    </section>
  )
}

/** What a row adds about how an issuance is on file. */
function rowNote(c: OnFileCert): string | undefined {
  return c.precert ? 'on file as its precertificate' : undefined
}

/** A lookup by time, over everything on file. */
function OnFileAt({ env, domain, t, onFile, certs, generatedAt }: { env: string; domain: string; t: Date; onFile: OnFileCert[]; certs: CertSummary[]; generatedAt: string }) {
  const archived = certs.filter((c) => c.env === env)
  const r = atTime(onFile, archived, t)
  const start = historyStart(onFile)
  const when = fmtUTC(t.toISOString())
  const gwOk = r.gateway.length > 0 && r.gateway.every((g) => g.archived.status === 'attested')
  const bad = r.others.some((c) => CT_STATUS[c.status].tone === 'bad')
  const tone = bad ? 'bad' : gwOk ? 'ok' : 'warn'
  const strong = r.gateway.length
    ? gwOk
      ? 'Whichever gateway machine served it, it verified.'
      : 'Not every gateway certificate valid then verified. A fingerprint tells which one you had.'
    : 'No certificate from a gateway machine was valid then.'
  const plural = (n: number, one: string, many: string) => (n === 1 ? one : many)
  return (
    <section className="result">
      <h2>Result</h2>
      {r.beforeHistory && start ? (
        <div className="notice info">
          The Certificate Transparency history began on {fmtUTC(start)}. A certificate that had expired by then is listed here only
          if a gateway machine&apos;s archive holds it, so others valid at {when} may be missing: every one ever logged is on{' '}
          <a {...NEW_TAB} href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.
        </div>
      ) : null}
      {r.valid.length === 0 ? (
        <div className="notice warn">
          No certificate on file for {domain} was valid at {when}. If that is within the last hour, it may not have been checked
          yet (results as of {fmtUTC(generatedAt)}).
        </div>
      ) : (
        <div className={`answer tone-${tone}`}>
          <StatusIcon tone={tone} size={28} />
          <div>
            <strong>{strong}</strong>
            <p>
              {r.gateway.length ? (
                <>
                  At {when}, {r.gateway.length} {plural(r.gateway.length, 'certificate obtained inside a gateway machine was', 'certificates obtained inside gateway machines were')}{' '}
                  valid for {domain}. The gateway runs blue and green sides, each with its own certificate; a request that reached
                  it was served by one of them.{' '}
                </>
              ) : (
                <>At {when}, none of the certificates valid for {domain} was obtained inside a gateway machine. </>
              )}
              {r.others.length ? (
                <>
                  {r.others.length} other {plural(r.others.length, 'certificate was', 'certificates were')} valid then ({countByGroup(r.others)}): a
                  server holding one could have answered for {domain} instead. The fingerprint of your connection tells which
                  certificate it used.
                </>
              ) : null}
            </p>
          </div>
        </div>
      )}
      {r.gateway.length ? (
        <div className="panel">
          <span className="kicker">{plural(r.versions.length, 'The version the gateway ran then', 'The versions the gateway could have run then')}</span>
          <div className="timelocks">
            {r.versions.map((v) => (
              <span key={v} className="chip mono">
                {v || 'not known'}
              </span>
            ))}
          </div>
        </div>
      ) : null}
      <div className="panel">
        <CertTimeline env={env} certs={archived} now={generatedAt || new Date().toISOString()} mark={t.toISOString()} />
      </div>
      <div className="cert-list">
        {r.gateway.map((g) => (
          <CertRow key={g.archived.sha} c={g.archived} />
        ))}
      </div>
      {r.others.length ? (
        <>
          <h3>Other certificates valid then</h3>
          <p className="muted small">Not obtained inside a gateway machine; each with what accounts for it. What needs attention is open.</p>
          {CT_GROUPS.map((g) => {
            const list = r.others.filter((c) => groupOf(c.status) === g.key)
            if (!list.length) return null
            return (
              <details key={g.key} className="ct-group" open={g.key === 'attention'}>
                <summary>
                  {g.title} ({list.length})
                </summary>
                <p className="muted small">{g.text}</p>
                <div className="ct-list">
                  {list.map((c) => (
                    <CTRow key={c.cert_sha256} c={c} note={rowNote(c)} />
                  ))}
                </div>
              </details>
            )
          })}
        </>
      ) : null}
      <p className="muted small">
        Listed: every certificate for this domain on file, from the Certificate Transparency history 0g-pc-records keeps
        {start ? ` (since ${fmtUTC(start)})` : ''} and the archive of gateway machines, expired or not. What accounts for each is
        decided as on <Link href="/certificates/#ct">Certificates</Link>.
      </p>
    </section>
  )
}

/** A lookup by time where this build has no history: the archived certificates alone. */
function ArchivedAt({ env, domain, t, certs, generatedAt }: { env: string; domain: string; t: Date; certs: CertSummary[]; generatedAt: string }) {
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
        Only archived certificates, obtained inside a gateway machine, are listed here. Every certificate valid now for
        this domain, and what accounts for each, is on <Link href="/certificates/#ct">Certificates</Link>; every one ever
        logged is on <a {...NEW_TAB} href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.
      </p>
    </section>
  )
}

function NotFound({ fp, domain, generatedAt, history }: { fp: string; domain: string; generatedAt: string; history: boolean }) {
  return (
    <section className="result">
      <h2>Result</h2>
      <div className="answer tone-bad">
        <StatusIcon tone="bad" size={28} />
        <div>
          <strong>{history ? 'No certificate on file has this fingerprint.' : 'The archive holds no certificate with this fingerprint.'}</strong>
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
          <a {...NEW_TAB} href={`https://crt.sh/?q=${fp}`}>Certificate Transparency</a> to see who issued it to whom, and{' '}
          <a {...NEW_TAB} href="https://github.com/0gfoundation/0g-pc-trust/issues">report it on GitHub</a>.
          {domain ? <> Every certificate for this domain: <a {...NEW_TAB} href={`https://crt.sh/?q=${domain}`}>crt.sh</a>.</> : null}
        </p>
      </div>
    </section>
  )
}
