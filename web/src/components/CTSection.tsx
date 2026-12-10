import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { StatusIcon } from '@/components/ui'
import { CT_GROUPS, CT_STATUS, groupOf, tallyCT, type CTCert } from '@/lib/ct'
import { EVIDENCE_REPO, NEW_TAB, REPO_RECORDS_CT } from '@/lib/links'
import type { BuildInputs } from '@/lib/reports'
import { fmtUTC, short } from '@/lib/verdict'

/**
 * Every unexpired certificate Certificate Transparency lists for the domain, sorted
 * by what explains it. The archive above is only what was collected; this is what
 * exists, and what nothing explains is the alert.
 */
export function CTSection({ domain, certs, build }: { domain: string; certs: CTCert[] | null; build: BuildInputs | null }) {
  return (
    <section id="ct">
      <div className="section-head">
        <h2>Every certificate in Certificate Transparency</h2>
        <a {...NEW_TAB} href={`https://crt.sh/?q=${domain}`} className="more">
          crt.sh <ArrowUpRight size={14} aria-hidden />
        </a>
      </div>
      <p className="muted">
        Every publicly trusted certificate for {domain} is logged in Certificate Transparency, whoever obtained it. Each one
        still valid is accounted for here; one that nothing accounts for is what this check exists to find.
      </p>
      {certs === null ? (
        <div className="notice info">The Certificate Transparency check did not run in this build.</div>
      ) : (
        <CTBody domain={domain} certs={certs} build={build} />
      )}
    </section>
  )
}

function CTBody({ domain, certs, build }: { domain: string; certs: CTCert[]; build: BuildInputs | null }) {
  const t = tallyCT(certs)
  return (
    <>
      {t.alerts.length ? (
        <div className={`notice ${t.tone}`}>
          {t.alerts.length} of {t.total} {t.total === 1 ? 'certificate needs' : 'certificates need'} attention.
        </div>
      ) : (
        <div className="notice ok">All {t.total} valid certificates are accounted for.</div>
      )}
      {CT_GROUPS.map((g) => {
        const rows = certs.filter((c) => groupOf(c.status) === g.key)
        if (!rows.length) return null
        const list = (
          <div className="ct-list">
            {rows.map((c) => (
              <CTRow key={c.cert_sha256} c={c} />
            ))}
          </div>
        )
        const head = (
          <>
            <strong>{g.title}</strong> <span className="muted">· {rows.length}</span>
          </>
        )
        // What needs attention and what is archived stay open; the long tail folds.
        return g.key === 'attention' || g.key === 'archived' ? (
          <div key={g.key} className="ct-group">
            <h3>{head}</h3>
            <p className="muted small">{g.text}</p>
            {list}
          </div>
        ) : (
          <details key={g.key} className="fold ct-group">
            <summary>{head}</summary>
            <p className="muted small">{g.text}</p>
            {list}
          </details>
        )
      })}
      <p className="muted small">
        Checked {build ? `at ${fmtUTC(build.built_at)}` : 'at build time'} against Cert Spotter, with{' '}
        <code>pctrust-monitor ctcheck</code>, the check the{' '}
        <a {...NEW_TAB} href={`${EVIDENCE_REPO}/actions`}>
          records repository
        </a>{' '}
        runs. The reasons are{' '}
        <a {...NEW_TAB} href={REPO_RECORDS_CT(domain, build?.known_commit)}>
          ct/{domain}.json
        </a>
        , changed only through reviewed pull requests.
      </p>
    </>
  )
}

function CTRow({ c }: { c: CTCert }) {
  const st = CT_STATUS[c.status]
  const archived = c.status.startsWith('bundle_') || c.status === 'attested'
  const id = <span className="mono">{short(c.cert_sha256, 16)}</span>
  return (
    <div className={`ct-row tone-${st.tone}`}>
      <StatusIcon tone={st.tone} />
      {archived ? (
        <Link href={`/cert/${c.cert_sha256}/`}>{id}</Link>
      ) : (
        <a {...NEW_TAB} href={`https://crt.sh/?q=${c.cert_sha256}`}>
          {id}
        </a>
      )}
      <span className="small">{c.issuer.friendly_name}</span>
      <span className="small muted mono">
        {c.not_before.slice(0, 10)} → {c.not_after.slice(0, 10)}
      </span>
      <span className="small ct-why">
        <span className={`tone-${st.tone}`}>{st.label}</span>
        {c.status === 'known' || c.status === 'unexplained' || c.status === 'bundle_failed' || c.status === 'bundle_incomplete'
          ? c.reason
            ? `: ${c.reason}`
            : ''
          : c.status === 'wildcard_gap'
            ? `: ${c.dns_names.join(', ')}`
            : ''}
      </span>
    </div>
  )
}
