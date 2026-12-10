import type { Metadata } from 'next'
import { CertTimeline } from '@/components/CertTimeline'
import { CertificateList } from '@/components/CTSection'
import { EnvHeader } from '@/components/EnvTabs'
import { EnvBlock, ReportInputs } from '@/components/ui'
import { tallyCT, type CTCert } from '@/lib/ct'
import { buildInputs, ctReport, envReport, type CertSummary } from '@/lib/reports'
import { environments } from '@/lib/site'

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
  const ct = ctReport(env)
  return (
    <>
      <EnvHeader env={env} tab="certs" />

      {!r.doc ? (
        <div className="notice info">No results yet: this build of the site carries no reports.</div>
      ) : (
        <>
          <Stats certs={r.certs} ct={ct} />

          <section>
            <div className="panel">
              <CertTimeline env={env} certs={r.certs} now={r.doc.generated_at} />
            </div>
          </section>

          <CertificateList domain={r.domain} ct={ct} archived={r.certs} build={build} />

          <div className="panel quiet">
            <ReportInputs doc={r.doc} build={build} />
          </div>
        </>
      )}
    </>
  )
}

/** Counts over every valid certificate, or over the archive when there is no CT check. */
function Stats({ certs, ct }: { certs: CertSummary[]; ct: CTCert[] | null }) {
  if (ct) {
    const t = tallyCT(ct)
    const other = t.by.listed + t.by.wildcard
    return (
      <div className="stat-row">
        <Stat n={t.total} label="Valid" />
        <Stat n={t.by.verified} label="Verified" tone="ok" />
        <Stat n={other} label="Explained otherwise" />
        <Stat n={t.alerts.length} label="Need attention" tone={t.alerts.length ? t.tone : ''} />
      </div>
    )
  }
  const count = (s: string) => certs.filter((c) => c.status === s).length
  const failed = count('attestation_failed') + count('no_record')
  const incomplete = count('attestation_incomplete')
  return (
    <div className="stat-row">
      <Stat n={certs.length} label="Archived" />
      <Stat n={count('attested')} label="Verified" tone="ok" />
      <Stat n={incomplete} label="Incomplete" tone={incomplete ? 'warn' : ''} />
      <Stat n={failed} label="Failed" tone={failed ? 'bad' : ''} />
    </div>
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
