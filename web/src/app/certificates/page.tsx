import type { Metadata } from 'next'
import { ArrowUpRight } from 'lucide-react'
import { CertRow } from '@/components/CertRow'
import { CertTimeline } from '@/components/CertTimeline'
import { CTSection } from '@/components/CTSection'
import { EnvHeader } from '@/components/EnvTabs'
import { EnvBlock, ReportInputs } from '@/components/ui'
import { buildInputs, ctReport, envReport } from '@/lib/reports'
import { environments } from '@/lib/site'
import { NEW_TAB } from '@/lib/links'

/** The newest certificates listed up front; the rest behind a fold (newest first). */
const CERT_LIST_LIMIT = 20

export const metadata: Metadata = { title: 'Certificates · PC Trust' }

// One block per environment; the selected one shows (mainnet unless switched).
export default function CertificatesPage() {
  return (
    <>
      {environments().map((e) => (
        <EnvBlock key={e.name} env={e.name}>
          <EnvCertificates env={e.name} />
        </EnvBlock>
      ))}
    </>
  )
}

function EnvCertificates({ env }: { env: string }) {
  const r = envReport(env)
  const build = buildInputs()
  const count = (s: string) => r.certs.filter((c) => c.status === s).length
  const failed = count('attestation_failed') + count('no_record')
  const incomplete = count('attestation_incomplete')
  return (
    <>
      <EnvHeader env={env} tab="certs" />

      {!r.doc ? (
        <div className="notice info">No results yet: this build of the site carries no reports.</div>
      ) : (
        <>
          <div className="stat-row">
            <Stat n={r.certs.length} label="Archived" />
            <Stat n={count('attested')} label="Verified" tone="ok" />
            <Stat n={incomplete} label="Incomplete" tone={incomplete ? 'warn' : ''} />
            <Stat n={failed} label="Failed" tone={failed ? 'bad' : ''} />
          </div>

          <section>
            <div className="panel">
              <CertTimeline env={env} certs={r.certs} now={r.doc.generated_at} />
            </div>
          </section>

          <section>
            <div className="section-head">
              <h2>Every archived certificate</h2>
              <a {...NEW_TAB} href={`https://crt.sh/?q=${r.domain}`} className="more">
                All certificates in CT <ArrowUpRight size={14} aria-hidden />
              </a>
            </div>
            <div className="cert-list">
              {r.certs.slice(0, CERT_LIST_LIMIT).map((c) => (
                <CertRow key={c.sha} c={c} />
              ))}
            </div>
            {r.certs.length > CERT_LIST_LIMIT ? (
              <details className="fold more-certs">
                <summary>
                  Show {r.certs.length - CERT_LIST_LIMIT} earlier {r.certs.length - CERT_LIST_LIMIT === 1 ? 'certificate' : 'certificates'}
                </summary>
                <div className="cert-list">
                  {r.certs.slice(CERT_LIST_LIMIT).map((c) => (
                    <CertRow key={c.sha} c={c} />
                  ))}
                </div>
              </details>
            ) : null}
          </section>

          <CTSection domain={r.domain} certs={ctReport(env)} build={build} />

          <div className="panel quiet">
            <ReportInputs doc={r.doc} build={build} />
          </div>
        </>
      )}
    </>
  )
}

function Stat({ n, label, tone = '' }: { n: number; label: string; tone?: string }) {
  return (
    <div className={`stat-tile tone-${tone}`}>
      <span className="n">{n}</span>
      <span className="kicker">{label}</span>
    </div>
  )
}
