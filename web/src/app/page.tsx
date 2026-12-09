import Link from 'next/link'
import { StatusIcon } from '@/components/ui'
import { allReports, buildInputs, type EnvReport } from '@/lib/reports'
import { environments } from '@/lib/site'
import { fmtUTC, short, STATUS } from '@/lib/verdict'

export default function Home() {
  const reports = allReports()
  const build = buildInputs()
  const envs = environments()
  return (
    <>
      <section className="hero">
        <h1>0G 的网关在跑什么代码，你可以自己查</h1>
        <p className="lead">
          0G Private Computer 的请求先到达一个网关。网关运行在 Intel TDX 可信执行环境（TEE）里：里面的数据连运营方也看不到，
          里面的代码也没法悄悄替换。这一点不需要你相信我们——我们把网关用过的每一张证书、每一个批准的版本，以及逐张核对的结论都公开在这里，
          任何人都能复现。
        </p>
      </section>

      <h2>现在的状态</h2>
      <div className="cards">
        {reports.map((r) => (
          <EnvStatus key={r.env} r={r} hasRegistry={(envs.find((e) => e.name === r.env)?.deployments.length ?? 0) > 0} />
        ))}
      </div>
      {build ? <p className="muted small">每小时根据最新的证据存档重新核对一次；上次核对：{fmtUTC(build.built_at)}。</p> : null}

      <div className="card cta" style={{ marginTop: 20 }}>
        <div>
          <h3>核对一次连接</h3>
          <div className="muted">
            给出请求的时间（最好再加上证书指纹），就能查到当时服务你的那台网关、它运行的版本，以及这个版本是否经过批准。
          </div>
        </div>
        <Link href="/check/" className="button">
          开始核对
        </Link>
      </div>

      <h2>怎样判断一张证书可信</h2>
      <div className="flow">
        <div className="stage">
          <span className="num">1 · 证书</span>
          <h3>你连接的 HTTPS 证书</h3>
          <p>它的私钥在网关的可信执行环境里生成，从不离开那台机器。</p>
        </div>
        <div className="stage">
          <span className="num">2 · 硬件证明</span>
          <h3>Intel 签名的报告</h3>
          <p>报告绑定了这张证书，并记下了机器启动的代码和系统镜像，事后无法改写。</p>
        </div>
        <div className="stage">
          <span className="num">3 · 公示</span>
          <h3>链上公示的版本</h3>
          <p>只有在链上合约公示、并过了等待期的版本才算批准；撤销也同样公开。</p>
        </div>
      </div>
      <p className="flow-note">
        三步都对得上，就说明：拿着这张证书的，是一台运行着公示代码的可信机器。每一步具体核对什么，见<Link href="/verify/">自己验证</Link>。
      </p>

      <h2>这里公开了什么</h2>
      <div className="cards three">
        <div className="card">
          <h3>每一张证书</h3>
          <p className="muted">
            网关用过的每一张证书，以及它的硬件证明，每 15 分钟存档一次，带有公共时间戳。证书透明度（CT）日志里出现存档解释不了的证书时，监控会告警。
          </p>
        </div>
        <div className="card">
          <h3>每一个批准的版本</h3>
          <p className="muted">
            网关的代码和系统镜像，经过代码审阅后写入链上公示合约；生效前有等待期，退役、撤销同样记录在链上，不能回改。
          </p>
        </div>
        <div className="card">
          <h3>每一次核对的结论</h3>
          <p className="muted">
            开源工具 <code>pcverify</code> 逐张核对证书，结论连同所用的工具版本、证据版本和时间一起公开。
          </p>
        </div>
      </div>
    </>
  )
}

function EnvStatus({ r, hasRegistry }: { r: EnvReport; hasRegistry: boolean }) {
  const failing = r.certs.filter((c) => c.status !== 'attested')
  const latest = r.certs[0]
  const tone = r.status ? STATUS[r.status].tone : ''
  let line = '还没有核对结果'
  if (r.status === 'attested') line = `${r.certs.length} 张证书全部核对通过`
  else if (r.status) line = `${r.certs.length} 张证书中 ${failing.length} 张${STATUS[failing[0]!.status].label}`
  return (
    <div className="card status-card">
      <div className="env">
        <strong>{r.env}</strong>
        <span className="mono muted">{r.domain}</span>
      </div>
      <div className={`status-line tone-${tone}`}>
        <StatusIcon tone={tone} />
        {line}
      </div>
      <dl className="kv small">
        {latest ? (
          <>
            <dt>最新证书</dt>
            <dd>
              <Link href={`/${r.env}/cert/${latest.sha}/`} className="mono">{short(latest.sha, 12)}</Link>
              <span className="muted">，签发于 {fmtUTC(latest.issued)}</span>
            </dd>
            <dt>运行版本</dt>
            <dd>{latest.code || '—'}</dd>
          </>
        ) : null}
        <dt>批准依据</dt>
        <dd>{hasRegistry ? '链上公示合约' : '过渡期规则（公示合约尚未部署，与已发布的版本比对）'}</dd>
      </dl>
      <div className="links">
        <Link href={`/${r.env}/`}>全部证书 →</Link>
        <Link href={`/${r.env}/versions/`}>批准的版本 →</Link>
      </div>
    </div>
  )
}
