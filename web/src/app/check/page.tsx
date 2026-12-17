import type { Metadata } from 'next'
import { Suspense } from 'react'
import { AssistantSection } from '@/components/AssistantSection'
import { CheckView } from '@/components/CheckView'
import { checkData } from '@/lib/reports'

export const metadata: Metadata = { title: 'Check a connection · PC Trust' }

export default function CheckPage() {
  return (
    <>
      <header className="page-head">
        <span className="kicker">Check a connection</span>
        <h1>Which machine served my request?</h1>
        <p className="lead">Give the time of a request, and the certificate fingerprint if you have it. You get the machine, the version it ran, and whether that version was approved.</p>
      </header>
      <Suspense>
        <CheckView data={checkData()} />
      </Suspense>
      <AssistantSection base={process.env.PAGES_BASE_PATH || ''} />
    </>
  )
}
