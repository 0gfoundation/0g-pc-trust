import type { Metadata } from 'next'
import Link from 'next/link'
import { chainInfo } from '@/lib/chains'
import { domainOf, EVIDENCE_REPO, PCVERIFY_REPO } from '@/lib/reports'
import { environments, REPO } from '@/lib/site'
import { STEPS } from '@/lib/verdict'

export const metadata: Metadata = { title: '自己验证 · 0G 公开验证' }

export default function VerifyPage() {
  const envs = environments()
  return (
    <>
      <h1>自己验证</h1>
      <p className="lead">
        这个网站只是把公开的材料和核对结论整理出来给你看。它本身不需要被信任：下面是全部输入，任何人都能拿同样的输入、用同样的工具，得到同样的结论。
      </p>

      <h2>全部输入</h2>
      <div className="table-scroll">
        <table>
          <tbody>
            <tr>
              <td className="nowrap"><strong>证据存档</strong></td>
              <td>
                每张证书和它的硬件证明、Intel 证书链与吊销信息、Sigstore 公共时间戳。
                <a href={`${EVIDENCE_REPO}/tree/evidence`}>0g-pc-records 的 evidence 分支</a>，每 15 分钟由公开的 GitHub Actions 写入。
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>公示合约</strong></td>
              <td>
                批准的代码版本和系统镜像。
                {envs.map((e) => {
                  const d = e.deployments.at(-1)
                  const c = chainInfo(e.chainId)
                  return (
                    <span key={e.name}>
                      {' '}
                      {e.name}：
                      {d ? <a href={`${c.explorer}/address/${d.address}`} className="mono">{d.address.slice(0, 10)}…</a> : '尚未部署（按过渡期规则，与 0g-pc-e2ee 已发布的版本比对）'}
                      {'；'}
                    </span>
                  )
                })}
                <Link href={`/${envs.find((e) => e.deployments.length)?.name ?? envs[0]?.name}/versions/`}>在本站浏览</Link>
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>公示的原文</strong></td>
              <td>
                每条记录对应的文件（app-compose.json、系统镜像的度量值）和它的代码审阅：<a href={`${REPO}/tree/main/registry`}>0g-pc-trust/registry</a>。链上只存哈希，本站会在你的浏览器里重新计算并比对。
              </td>
            </tr>
            <tr>
              <td className="nowrap"><strong>核对工具</strong></td>
              <td>
                <a href={`${PCVERIFY_REPO}/tree/main/client/cmd/pcverify`}>pcverify</a>，开源。本站每次核对用的版本都写在结果旁边。
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>用 pcverify 复现</h2>
      <div className="card">
        <p className="muted" style={{ marginTop: 0 }}>需要 Go 1.27。离线也能跑（Intel 的部分只用存档里的材料），读链上合约时需要网络。</p>
        <pre className="cmd">{`git clone --depth 1 --branch evidence ${EVIDENCE_REPO}
git clone ${PCVERIFY_REPO}
cd 0g-pc-e2ee/client/cmd/pcverify && go build .

# 某一张证书
./pcverify cert -domain ${domainOf('mainnet')} -archive ../../../../0g-pc-records <证书指纹>
# 存档里的全部证书，输出与本站相同的 JSON
./pcverify cert -domain ${domainOf('mainnet')} -archive ../../../../0g-pc-records -all -json`}</pre>
        <p className="muted small" style={{ marginBottom: 0 }}>
          退出码：0 全部通过；1 有证书未通过或没有证明材料；3 没有发现不符，但有证书未能完成核对。
        </p>
      </div>

      <h2>七步核对，每一步在查什么</h2>
      <ol className="steps">
        {STEPS.map((s) => (
          <li key={s.step}>
            <span className="n">{s.step}</span>
            <div>
              <strong>{s.title}</strong>
              <div className="what">{s.what}</div>
            </div>
          </li>
        ))}
      </ol>
      <p className="muted small">
        规范原文：<a href={`${PCVERIFY_REPO}/blob/main/protocol/GATEWAY-EVIDENCE.md`}>GATEWAY-EVIDENCE.md</a>（第 6–8 节）。一张证书只要有一份存档七步全部通过，就算核对通过。
      </p>

      <h2>能证明什么，不能证明什么</h2>
      <div className="two">
        <div className="card">
          <h3 className="tone-ok">能证明</h3>
          <ul className="plain">
            <li>存档里的证书，私钥是在一台 Intel TDX 机器的可信执行环境里生成的。</li>
            <li>那台机器启动的代码和系统镜像，在证书签发时已经公示并生效；之后是否被撤销，也能查到。</li>
            <li>公示的代码可以对照源码和代码审阅逐行查看。</li>
            <li>证书透明度日志里出现存档解释不了的证书时，监控会告警。</li>
          </ul>
        </div>
        <div className="card">
          <h3 className="tone-bad">不能证明</h3>
          <ul className="plain">
            <li>你的某一次连接用的就是这里的某张证书：这需要你提供那次连接的证书指纹。</li>
            <li>公示的代码没有漏洞：公示让代码可以被审阅，不代表它没有缺陷。</li>
            <li>Intel TDX 硬件本身没有被攻破：这是整个方案仍然需要信任的部分。</li>
            <li>实时性：本站每小时核对一次，最新签发的证书可能还没纳入。</li>
          </ul>
        </div>
      </div>

      <h2 id="faq">常见问题</h2>
      <details className="faq">
        <summary>为什么同一时间有两张有效的证书？</summary>
        <p>
          网关采用蓝绿部署：两套机器各自在可信执行环境里生成自己的证书，升级时流量从一套切到另一套。所以同一时间通常有两张有效证书，按时间查询会都列出来。
        </p>
      </details>
      <details className="faq">
        <summary>看到「未通过」意味着什么？</summary>
        <p>
          意味着这张证书的证明材料里有一步对不上，点开证书可以看到是哪一步。最常见的情况是：机器运行的代码版本在证书签发时还没有被公示批准。
          这类证书不应该被用来服务请求；如果它出现在正式环境，请在 <a href={`${REPO}/issues`}>GitHub</a> 上报告。staging 是测试环境，可能存在用旧版本启动、但不再承接流量的机器。
        </p>
      </details>
      <details className="faq">
        <summary>「未能完成核对」和「未通过」有什么不同？</summary>
        <p>
          「未通过」是发现了不符。「未能完成核对」是没有发现不符，但缺少必要的信息，比如链上合约暂时读不到、或存档缺少时间戳。它不等于可信，也不等于不可信。
        </p>
      </details>
      <details className="faq">
        <summary>退役和撤销有什么区别？</summary>
        <p>
          退役是例行升级：新版本上线后旧版本退役，退役之前签发的证书依然有效。撤销是发现了问题：依据被撤销版本的证书一律不再可信，无论何时签发。
          失陷标记更进一步，可以指明从过去某个区块起就不再可信。这些都写在链上，不能回改。
        </p>
      </details>
      <details className="faq">
        <summary>mainnet 为什么没有公示合约？</summary>
        <p>
          公示合约先在 staging 部署和演练。在 mainnet 部署之前，按过渡期规则核对：代码版本必须与 0g-pc-e2ee 公开发布的某个版本完全一致，系统镜像必须在 pcverify 内置的清单里。部署之后，判断以合约为准。
        </p>
      </details>
      <details className="faq">
        <summary>结论多久更新一次？</summary>
        <p>
          证据每 15 分钟存档一次；本站每小时用最新的存档重新核对一次，每个结论旁都写着核对时间。证书页面还会在你打开时从链上重新读取批准记录的当前状态。
        </p>
      </details>
    </>
  )
}
