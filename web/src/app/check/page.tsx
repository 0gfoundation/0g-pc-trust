import type { Metadata } from 'next'
import { Suspense } from 'react'
import { CheckView } from '@/components/CheckView'
import { allReports, buildInputs } from '@/lib/reports'

export const metadata: Metadata = { title: 'Check a connection · 0G Verify' }

export default function CheckPage() {
  const reports = allReports()
  const build = buildInputs()
  return (
    <>
      <h1>Check a connection</h1>
      <p className="lead">
        Give the time a request was sent, ideally with the fingerprint of the certificate it used. You get that
        certificate, the machine that held it, the version that machine ran, and whether the version was approved at the
        time. The lookup runs in your browser; nothing you type is sent anywhere.
      </p>
      <Suspense>
        <CheckView
          envs={reports.map((r) => ({ env: r.env, domain: r.domain, hasReport: !!r.doc }))}
          certs={reports.flatMap((r) => r.certs)}
          generatedAt={build?.built_at ?? reports.find((r) => r.doc)?.doc?.generated_at ?? ''}
        />
      </Suspense>
    </>
  )
}
