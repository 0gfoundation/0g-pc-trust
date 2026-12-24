import type { Metadata } from 'next'
import { CertTimeline } from '@/components/CertTimeline'
import { CertificateList } from '@/components/CTSection'
import { EnvHeader } from '@/components/EnvTabs'
import { EnvBlock, ReportInputs } from '@/components/ui'
import { certView, type CTCert } from '@/lib/ct'
import { buildInputs, ctReport, envReport, isVerified, type CertSummary } from '@/lib/reports'
import { environments } from '@/lib/site'
import { leaked } from '@/lib/verdict'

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
  // What "still valid" is measured against: when the list was made.
  const now = build?.built_at || r.doc?.generated_at || ''
  return (
    <>
      <EnvHeader env={env} tab="certs" />

      {!r.doc ? (
        <div className="notice info">No results yet: this build of the site carries no reports.</div>
      ) : (
        <>
          <Stats certs={r.certs} ct={ct} now={now} />

          <section>
            <div className="panel">
              <CertTimeline env={env} certs={r.certs} now={r.doc.generated_at} />
            </div>
          </section>

          <CertificateList domain={r.domain} ct={ct} archived={r.certs} build={build} now={now} />

          <div className="panel quiet">
            <ReportInputs doc={r.doc} build={build} />
          </div>
        </>
      )}
    </>
  )
}

/** Counts over every valid certificate, or over the archive when there is no CT check. */
function Stats({ certs, ct, now }: { certs: CertSummary[]; ct: CTCert[] | null; now: string }) {
  if (ct) {
    const v = certView(ct, certs, now)
    const other = v.ct.by.listed + v.ct.by.wildcard
    return (
      <div className="stat-row">
        <Stat n={v.valid} label="Valid" />
        <Stat n={v.verified} label="Verified" tone="ok" />
        {v.revoked ? <Stat n={v.revoked} label="Revoked" /> : null}
        <Stat n={other} label="Explained otherwise" />
        <Stat n={v.attention} label="Need attention" tone={v.attention ? v.tone : ''} />
      </div>
    )
  }
  const count = (s: string) => certs.filter((c) => c.status === s).length
  const failed = count('attestation_failed') + count('no_record')
  const incomplete = count('attestation_incomplete')
  const compromised = certs.filter((c) => (c.status === 'revoked' || c.status === 'attested') && leaked(c)).length
  const revoked = certs.filter((c) => c.status === 'revoked' && !leaked(c)).length
  return (
    <div className="stat-row">
      <Stat n={certs.length} label="Archived" />
      <Stat n={certs.filter(isVerified).length} label="Verified" tone="ok" />
      {revoked ? <Stat n={revoked} label="Revoked" /> : null}
      <Stat n={incomplete} label="Incomplete" tone={incomplete ? 'warn' : ''} />
      <Stat n={failed} label="Failed" tone={failed ? 'bad' : ''} />
      {compromised ? <Stat n={compromised} label="Key compromised" tone="bad" /> : null}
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
