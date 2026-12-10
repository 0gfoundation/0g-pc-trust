import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { CertRow } from '@/components/CertRow'
import { StatusIcon } from '@/components/ui'
import { CT_GROUPS, CT_STATUS, groupOf, lastExpiry, tallyCT, type CTCert } from '@/lib/ct'
import { EVIDENCE_REPO, NEW_TAB, REPO_RECORDS_CT } from '@/lib/links'
import type { BuildInputs, CertSummary } from '@/lib/reports'
import { fmtUTC, short } from '@/lib/verdict'

/**
 * Every valid certificate for the domain, as Certificate Transparency lists them,
 * sorted by what accounts for each. A certificate archived from a gateway machine
 * shows its evidence link by link; the rest show their reason. Archived certificates
 * that are no longer valid fold away at the end: past connections are checked
 * against them.
 *
 * Without a CT check (a local build; CI does not deploy one) it falls back to the
 * archived certificates alone and says so.
 */
export function CertificateList({
  domain,
  ct,
  archived,
  build,
}: {
  domain: string
  ct: CTCert[] | null
  archived: CertSummary[]
  build: BuildInputs | null
}) {
  return (
    <section id="ct">
      <div className="section-head">
        <h2>Every valid certificate</h2>
        <a {...NEW_TAB} href={`https://crt.sh/?q=${domain}`} className="more">
          crt.sh <ArrowUpRight size={14} aria-hidden />
        </a>
      </div>
      {ct === null ? (
        <>
          <div className="notice info">
            This build carries no Certificate Transparency check, so only the archived certificates are listed.
          </div>
          <RichList certs={archived} />
        </>
      ) : (
        <CTBody domain={domain} ct={ct} archived={archived} build={build} />
      )}
    </section>
  )
}

function CTBody({ domain, ct, archived, build }: { domain: string; ct: CTCert[]; archived: CertSummary[]; build: BuildInputs | null }) {
  const t = tallyCT(ct)
  const bySha = new Map(archived.map((c) => [c.sha, c]))
  const valid = new Set(ct.map((c) => c.cert_sha256))
  const earlier = archived.filter((c) => !valid.has(c.sha))
  const inGroup = (k: string) => ct.filter((c) => groupOf(c.status) === k)
  const until = (k: string) => lastExpiry(inGroup(k)).slice(0, 10)
  return (
    <>
      <p className="muted">
        Every publicly trusted certificate is logged in Certificate Transparency, whoever obtained it. {domain} has{' '}
        {t.total} valid now: {t.by.verified} verified in a gateway machine
        {t.by.listed ? `, ${t.by.listed} listed with a reason (the last expires ${until('listed')})` : ''}
        {t.by.wildcard ? `, ${t.by.wildcard} wildcard (the last expires ${until('wildcard')})` : ''}
        {t.by.attention ? `, ${t.by.attention} needing attention` : ''}.
      </p>
      {t.alerts.length ? (
        <div className={`notice ${t.tone}`}>
          {t.alerts.length} of {t.total} {t.total === 1 ? 'certificate needs' : 'certificates need'} attention.
        </div>
      ) : (
        <div className="notice ok">All {t.total} valid certificates are accounted for.</div>
      )}
      {CT_GROUPS.map((g) => {
        const rows = inGroup(g.key)
        if (!rows.length) return null
        // Archived with a report of its own: the evidence, link by link. Anything else
        // (unexplained, listed, wildcard, or judged by another certificate's bundle
        // for the same key): one line and its reason.
        const rich = rows.flatMap((c) => bySha.get(c.cert_sha256) ?? [])
        const plain = rows.filter((c) => !bySha.has(c.cert_sha256))
        const body = (
          <>
            <p className="muted small">{g.text}</p>
            {rich.length ? <RichList certs={rich} /> : null}
            {plain.length ? (
              <div className="ct-list">
                {plain.map((c) => (
                  <CTRow key={c.cert_sha256} c={c} />
                ))}
              </div>
            ) : null}
          </>
        )
        const head = (
          <>
            <strong>{g.title}</strong> <span className="muted">· {rows.length}</span>
          </>
        )
        // What needs attention and what is verified stay open; the long tail folds.
        return g.key === 'attention' || g.key === 'verified' ? (
          <div key={g.key} className="ct-group">
            <h3>{head}</h3>
            {body}
          </div>
        ) : (
          <details key={g.key} className="fold ct-group">
            <summary>{head}</summary>
            {body}
          </details>
        )
      })}
      {earlier.length ? (
        <details className="fold ct-group">
          <summary>
            <strong>Earlier archived certificates</strong> <span className="muted">· {earlier.length}</span>
          </summary>
          <p className="muted small">
            Archived certificates that are no longer valid. They stay here, and on the timeline, so that a past connection can
            still be <Link href="/check/">checked</Link>.
          </p>
          <RichList certs={earlier} />
        </details>
      ) : null}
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

function RichList({ certs }: { certs: CertSummary[] }) {
  return (
    <div className="cert-list">
      {certs.map((c) => (
        <CertRow key={c.sha} c={c} />
      ))}
    </div>
  )
}

function CTRow({ c }: { c: CTCert }) {
  const st = CT_STATUS[c.status]
  const why = c.status === 'wildcard_gap' ? c.dns_names.join(', ') : c.reason
  // A one-line certificate has no page of its own here (one with a bundle of its own
  // is shown in full instead), so it links to its CT entry.
  return (
    <div className={`ct-row tone-${st.tone}`}>
      <StatusIcon tone={st.tone} />
      <a {...NEW_TAB} href={`https://crt.sh/?q=${c.cert_sha256}`}>
        <span className="mono">{short(c.cert_sha256, 16)}</span>
      </a>
      <span className="small">{c.issuer.friendly_name}</span>
      <span className="small muted mono">
        {c.not_before.slice(0, 10)} → {c.not_after.slice(0, 10)}
      </span>
      <span className="small ct-why">
        <span className={`tone-${st.tone}`}>{st.label}</span>
        {why ? `: ${why}` : ''}
      </span>
    </div>
  )
}
