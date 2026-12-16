import type { Metadata } from 'next'
import { Suspense } from 'react'
import { CheckView } from '@/components/CheckView'
import { allReports, buildInputs, historyReport } from '@/lib/reports'
import { isInternal } from '@/lib/visibility'

export const metadata: Metadata = { title: 'Check a connection · PC Trust' }

export default function CheckPage() {
  const reports = allReports()
  const build = buildInputs()
  return (
    <>
      <header className="page-head">
        <span className="kicker">Check a connection</span>
        <h1>Which machine served my request?</h1>
        <p className="lead">Give the time of a request, and the certificate fingerprint if you have it. You get the machine, the version it ran, and whether that version was approved.</p>
      </header>
      <Suspense>
        <CheckView
          envs={reports.map((r) => ({ env: r.env, domain: r.domain, hasReport: !!r.doc, internal: isInternal(r.env) }))}
          certs={reports.flatMap((r) => r.certs)}
          history={Object.fromEntries(reports.map((r) => [r.env, historyReport(r.env)]))}
          generatedAt={build?.built_at ?? reports.find((r) => r.doc)?.doc?.generated_at ?? ''}
        />
      </Suspense>
    </>
  )
}
