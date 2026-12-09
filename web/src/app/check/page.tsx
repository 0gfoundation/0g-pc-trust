import type { Metadata } from 'next'
import { Suspense } from 'react'
import { CheckView } from '@/components/CheckView'
import { allReports, buildInputs } from '@/lib/reports'

export const metadata: Metadata = { title: '核对一次连接 · 0G 公开验证' }

export default function CheckPage() {
  const reports = allReports()
  const build = buildInputs()
  return (
    <>
      <h1>核对一次连接</h1>
      <p className="lead">
        告诉我们你的请求是什么时候发的，最好再附上当时的证书指纹。我们会找出那张证书、拿着它的机器、机器上运行的版本，以及这个版本当时是否经过批准。
        查询只在你的浏览器里进行，不会发出任何内容。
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
