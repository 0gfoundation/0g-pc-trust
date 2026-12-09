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
  return { title: `${env} 的证书 · 0G 公开验证` }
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
        网关在 {r.domain} 上用过、并已存档证明材料的每一张证书，以及 <code>pcverify</code> 对它的核对结论。
        {e.deployments.length === 0
          ? '这个环境还没有部署公示合约，版本按过渡期规则核对：与 0g-pc-e2ee 已发布的版本比对。'
          : '版本是否批准，以链上公示合约在证书签发时的记录为准。'}
      </p>

      {!r.doc ? (
        <div className="notice info">还没有核对结果：本站的这次构建没有带上核对报告。</div>
      ) : failing.length > 0 ? (
        <div className="notice warn">
          有 {failing.length} 张证书没有核对通过。点开看是哪一步、为什么；结论的含义见
          <Link href="/verify/#faq">常见问题</Link>。
        </div>
      ) : (
        <div className="notice ok">存档里的 {r.certs.length} 张证书全部核对通过。</div>
      )}

      {r.certs.length > 0 ? (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>结论</th>
                <th>证书指纹（SHA-256）</th>
                <th>签发</th>
                <th>有效至</th>
                <th>运行版本</th>
                <th>机器（app / instance）</th>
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

      <h2>这些结论从哪来</h2>
      <div className="card">
        <ReportInputs doc={r.doc} build={build} />
        <p className="muted small" style={{ marginTop: 10 }}>
          自己复现：见<Link href="/verify/">自己验证</Link>。证书透明度日志里这个域名的全部证书：
          <a href={`https://crt.sh/?q=${r.domain}`}>crt.sh</a>。
        </p>
      </div>
    </>
  )
}
