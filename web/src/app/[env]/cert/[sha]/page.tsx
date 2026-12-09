import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { LiveApproval } from '@/components/LiveApproval'
import { Badge, ReportInputs, StatusIcon } from '@/components/ui'
import { chainInfo } from '@/lib/chains'
import { buildInputs, EVIDENCE_REPO, envReport, PCVERIFY_REPO } from '@/lib/reports'
import { environments } from '@/lib/site'
import {
  approvalBasis,
  codeLabel,
  fmtUTC,
  headline,
  osLabel,
  short,
  STATUS,
  STEP_OUTCOME,
  STEPS,
  labelOf,
  type Labels,
  type RecordReport,
} from '@/lib/verdict'

export const dynamicParams = false

// One page per certificate in the reports. A dynamic segment with no pages fails a static
// export, so an environment without reports gets one placeholder that says so.
export function generateStaticParams() {
  const out: { env: string; sha: string }[] = []
  for (const e of environments()) {
    const certs = envReport(e.name).certs
    if (certs.length === 0) out.push({ env: e.name, sha: 'none' })
    for (const c of certs) out.push({ env: e.name, sha: c.sha })
  }
  return out
}

export async function generateMetadata({ params }: { params: Promise<{ env: string; sha: string }> }): Promise<Metadata> {
  const { env, sha } = await params
  return { title: `证书 ${sha.slice(0, 12)} · ${env} · 0G 公开验证` }
}

export default async function CertPage({ params }: { params: Promise<{ env: string; sha: string }> }) {
  const { env, sha } = await params
  const r = envReport(env)
  const c = r.doc?.certificates.find((x) => x.cert_sha256 === sha)
  if (!c) {
    if (sha === 'none') return <div className="notice info">还没有 {env} 的核对结果。</div>
    notFound()
  }
  const build = buildInputs()
  const st = STATUS[c.status]
  const [main, ...others] = c.records
  return (
    <>
      <div className="crumbs">
        <Link href="/">首页</Link> / <Link href={`/${env}/`}>{env}</Link> / 证书 {short(sha, 12)}
      </div>
      <h1>证书 {short(sha, 12)}…</h1>

      <div className={`card verdict tone-${st.tone}`}>
        <div className={`status-line tone-${st.tone}`} style={{ margin: 0 }}>
          <StatusIcon tone={st.tone} />
          {st.label}
        </div>
        <p className="say">{headline(c, r.labels)}</p>
      </div>

      <h2>这张证书</h2>
      <div className="card">
        <dl className="kv">
          <dt>域名</dt>
          <dd className="mono">{c.domain}</dd>
          <dt>指纹（SHA-256）</dt>
          <dd className="mono">{c.cert_sha256}</dd>
          {main ? (
            <>
              <dt>有效期</dt>
              <dd>
                {fmtUTC(main.not_before)} — {fmtUTC(main.not_after)}
              </dd>
              <dt>签发时间</dt>
              <dd>
                {fmtUTC(main.issued)} <span className="muted">（证书透明度日志最早收录的时间，判断批准以它为准）</span>
              </dd>
            </>
          ) : null}
          <dt>公开日志</dt>
          <dd>
            <a href={`https://crt.sh/?q=${c.cert_sha256}`}>在证书透明度日志中查看</a>
            {' · '}
            <a href={`${EVIDENCE_REPO}/tree/evidence/evidence/dstack/${c.domain}/${c.cert_sha256}`}>存档的证明材料</a>
          </dd>
        </dl>
      </div>

      {main ? <RecordSection env={env} r={main} labels={r.labels} /> : <div className="notice bad" style={{ marginTop: 16 }}>存档里没有这张证书的证明材料。</div>}

      {others.length > 0 ? (
        <>
          <h2>同一张证书的其他存档（{others.length}）</h2>
          <p className="muted">
            同一张证书可能存了多份硬件证明。只要有一份核对通过，证书就算通过；其余未通过的也照样列出，因为任何人都可以往存档里提交材料。
          </p>
          {others.map((o) => (
            <details key={o.quote_sha256} className="faq">
              <summary>
                存档 <span className="mono">{short(o.quote_sha256, 12)}</span> · {o.outcome === 'pass' ? '通过' : o.outcome === 'fail' ? '未通过' : '未完成'}
              </summary>
              <Steps r={o} />
            </details>
          ))}
        </>
      ) : null}

      <h2>自己复现这个结论</h2>
      <div className="card">
        <pre className="cmd">{`git clone --depth 1 --branch evidence ${EVIDENCE_REPO}
git clone ${PCVERIFY_REPO}
cd 0g-pc-e2ee/client/cmd/pcverify${r.doc?.pcverify.revision ? ` && git checkout ${r.doc.pcverify.revision}` : ''}
go build .
./pcverify cert -domain ${c.domain} -archive ../../../../0g-pc-records ${c.cert_sha256}`}</pre>
        <ReportInputs doc={r.doc} build={build} />
      </div>
    </>
  )
}

function RecordSection({ env, r, labels }: { env: string; r: RecordReport; labels: Labels }) {
  const code = codeLabel(r, labels)
  const os = osLabel(r, labels)
  const live = [
    { what: '代码版本的记录', a: r.compose_approval },
    { what: '系统镜像的记录', a: r.os_image_approval },
  ]
    // Only an approval can be undone since; a record never published has nothing to read.
    .filter((x) => x.a?.contract && x.a.outcome === 'approved')
    .map((x) => ({ what: x.what, contract: x.a!.contract!, recordId: x.a!.record_id, chainId: x.a!.chain_id }))
  return (
    <>
      <h2>拿着它的机器</h2>
      <div className="card">
        <dl className="kv">
          <dt>机器</dt>
          <dd>
            {r.app_id ? (
              <>
                app <span className="mono">{r.app_id}</span>
                <br />
                instance <span className="mono">{r.instance_id}</span>
              </>
            ) : (
              <span className="muted">未能确定（启动日志没有通过核对）</span>
            )}
          </dd>
          <dt>运行的代码</dt>
          <dd>
            {code || '—'}
            {r.compose_hash ? <div className="mono muted small">compose {r.compose_hash}</div> : null}
          </dd>
          <dt>批准依据</dt>
          <dd>{approvalBasis(r.compose_approval, labelOf(r.compose_approval, labels))}</dd>
          <dt>系统镜像</dt>
          <dd>{os || '—'}</dd>
          <dt>批准依据</dt>
          <dd>{approvalBasis(r.os_image_approval, labelOf(r.os_image_approval, labels))}</dd>
          {r.timestamp ? (
            <>
              <dt>硬件证明的时间</dt>
              <dd>
                不晚于 {fmtUTC(r.timestamp)} <span className="muted">（存档时取得的 Sigstore 公共时间戳，证明这份报告在那时已经存在）</span>
              </dd>
            </>
          ) : null}
        </dl>
        <LiveApproval items={live} />
        {live.length > 0 ? (
          <p className="muted small" style={{ marginBottom: 0 }}>
            「此刻」一栏是你的浏览器刚刚从 {chainInfo(live[0]!.chainId).name} 读到的；上面的结论按核对时的区块。两者不一致时，以链上为准，下一次核对会更新结论。
            查看<Link href={`/${env}/versions/`}>全部批准的版本</Link>。
          </p>
        ) : null}
      </div>

      <h2>七步核对</h2>
      <Steps r={r} />
    </>
  )
}

function Steps({ r }: { r: RecordReport }) {
  return (
    <ol className="steps">
      {r.steps.map((s, i) => {
        const o = STEP_OUTCOME[s.outcome]
        const plain = STEPS[i]
        return (
          <li key={s.step}>
            <span className="n">{s.step}</span>
            <div>
              <strong>{plain?.title ?? s.title}</strong>
              <div className="what">{plain?.what}</div>
            </div>
            <Badge tone={o.tone}>{o.label}</Badge>
            <div className="detail">{s.detail}</div>
          </li>
        )
      })}
    </ol>
  )
}
