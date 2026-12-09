import type { Metadata } from 'next'
import Link from 'next/link'
import { EnvHeader } from '@/components/EnvTabs'
import { Badge, ReportInputs } from '@/components/ui'
import { buildInputs, envReport } from '@/lib/reports'
import { environment, environments } from '@/lib/site'
import { fmtUTC, short } from '@/lib/verdict'

export const dynamicParams = false

export function generateStaticParams() {
  return environments().map((e) => ({ env: e.name }))
}

export async function generateMetadata({ params }: { params: Promise<{ env: string }> }): Promise<Metadata> {
  const { env } = await params
  return { title: `${env} certificates · 0G Verify` }
}

export default async function EnvPage({ params }: { params: Promise<{ env: string }> }) {
  const { env } = await params
  const e = environment(env)
  const r = envReport(env)
  const build = buildInputs()
  const failing = r.certs.filter((c) => c.status !== 'attested')
  return (
    <>
      <EnvHeader env={env} tab="certs" />
      <p className="lead">
        Every certificate the gateway has used on {r.domain} whose evidence is archived, and what{' '}
        <code>pcverify</code> found.{' '}
        {e.deployments.length === 0
          ? 'This environment has no registry contract yet, so versions are checked under the interim rule: against the published releases of 0g-pc-e2ee.'
          : 'Whether a version was approved is decided by the on-chain registry at the time the certificate was issued.'}
      </p>

      {!r.doc ? (
        <div className="notice info">No results yet: this build of the site carries no reports.</div>
      ) : failing.length > 0 ? (
        <div className="notice warn">
          {failing.length} certificate{failing.length === 1 ? '' : 's'} did not verify. Open one to see which step and why;
          what the results mean is in the <Link href="/verify/#faq">FAQ</Link>.
        </div>
      ) : (
        <div className="notice ok">All {r.certs.length} archived certificates verified.</div>
      )}

      {r.certs.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Result</th>
                <th>Fingerprint (SHA-256)</th>
                <th>Issued</th>
                <th>Expires</th>
                <th>Running</th>
                <th>Machine (app / instance)</th>
              </tr>
            </thead>
            <tbody>
              {r.certs.map((c) => (
                <tr key={c.sha}>
                  <td>
                    <Badge tone={c.tone}>{c.label}</Badge>
                  </td>
                  <td>
                    <Link href={`/${env}/cert/${c.sha}/`} className="mono">
                      {short(c.sha, 16)}…
                    </Link>
                  </td>
                  <td className="nowrap">{fmtUTC(c.issued)}</td>
                  <td className="nowrap">{fmtUTC(c.notAfter)}</td>
                  <td>{c.code || '—'}</td>
                  <td className="mono">{c.appId ? `${short(c.appId)} / ${short(c.instanceId)}` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      <h2>Where these results come from</h2>
      <div className="card">
        <ReportInputs doc={r.doc} build={build} />
        <p className="muted small" style={{ marginTop: 10 }}>
          To reproduce them, see <Link href="/verify/">Verify it yourself</Link>. Every certificate Certificate
          Transparency logs for this domain: <a href={`https://crt.sh/?q=${r.domain}`}>crt.sh</a>.
        </p>
      </div>
    </>
  )
}
