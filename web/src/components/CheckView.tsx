'use client'

// The lookup runs over the certificate summaries built into this page: nothing the
// visitor types leaves the browser.
import Link from 'next/link'
import { useRouter, useSearchParams } from 'next/navigation'
import { useMemo, useState } from 'react'
import type { CertSummary } from '@/lib/reports'
import { fmtUTC, normalizeFingerprint, short } from '@/lib/verdict'
import { Badge } from './ui'

interface EnvOption {
  env: string
  domain: string
  hasReport: boolean
}

/** A datetime-local value in the visitor's zone, or in UTC → a Date. */
function parseLocal(v: string, utc: boolean): Date | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(v)) return null
  const d = new Date(utc ? `${v.length === 16 ? `${v}:00` : v}Z` : v)
  return Number.isNaN(d.getTime()) ? null : d
}

function toLocalInput(d: Date, utc: boolean): string {
  if (utc) return d.toISOString().slice(0, 16)
  const off = d.getTimezoneOffset() * 60_000
  return new Date(d.getTime() - off).toISOString().slice(0, 16)
}

export function CheckView({ envs, certs, generatedAt }: { envs: EnvOption[]; certs: CertSummary[]; generatedAt: string }) {
  const router = useRouter()
  const q = useSearchParams()
  const zone = typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : ''

  // The query string holds a submitted lookup, so a result can be linked to.
  const qEnv = q.get('env') ?? envs[0]?.env ?? ''
  const qT = q.get('t') ? new Date(q.get('t')!) : null
  const qFp = q.get('fp') ?? ''

  const [env, setEnv] = useState(qEnv)
  const [utc, setUtc] = useState(false)
  const [time, setTime] = useState(qT && !Number.isNaN(qT.getTime()) ? toLocalInput(qT, false) : '')
  const [fp, setFp] = useState(qFp)
  const [error, setError] = useState('')

  const submitted = useMemo(() => {
    if (!q.get('t') && !q.get('fp')) return null
    const t = qT && !Number.isNaN(qT.getTime()) ? qT : null
    return { env: qEnv, t, fp: qFp ? normalizeFingerprint(qFp) : null, fpRaw: qFp }
  }, [q, qEnv, qT, qFp])

  function submit(e: React.FormEvent) {
    e.preventDefault()
    const t = time ? parseLocal(time, utc) : null
    if (time && !t) return setError('时间的格式不对')
    if (fp && !normalizeFingerprint(fp)) return setError('指纹应是 SHA-256：64 位十六进制，冒号和空格可以保留')
    if (!t && !fp) return setError('至少给出时间或指纹中的一个')
    setError('')
    const p = new URLSearchParams({ env })
    if (t) p.set('t', t.toISOString())
    if (fp) p.set('fp', normalizeFingerprint(fp)!)
    router.replace(`?${p.toString()}`, { scroll: false })
  }

  const domain = envs.find((x) => x.env === env)?.domain
  return (
    <>
      <div className="card">
        <form className="check" onSubmit={submit}>
          <div className="full">
            <label>你连接的服务</label>
            <div className="seg" role="radiogroup">
              {envs.map((o) => (
                <button type="button" key={o.env} className={env === o.env ? 'on' : ''} onClick={() => setEnv(o.env)} role="radio" aria-checked={env === o.env}>
                  {o.domain}
                </button>
              ))}
            </div>
          </div>
          <div>
            <label htmlFor="t">请求的时间</label>
            <input id="t" type="datetime-local" value={time} onChange={(e) => setTime(e.target.value)} />
            <div className="hint">
              按{' '}
              <a href="#" onClick={(e) => { e.preventDefault(); setUtc(!utc) }}>
                {utc ? 'UTC' : `你的时区（${zone || '本地'}）`}
              </a>{' '}
              理解，点击切换
            </div>
          </div>
          <div>
            <label htmlFor="fp">证书指纹（SHA-256，可选）</label>
            <input id="fp" className="mono" value={fp} onChange={(e) => setFp(e.target.value)} placeholder="例如 05:BD:9F:45:…" spellCheck={false} />
            <div className="hint">
              <a href="#fingerprint">怎样拿到指纹</a>
            </div>
          </div>
          <div className="full" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <button className="button" type="submit">
              核对
            </button>
            {error ? <span className="tone-bad">{error}</span> : null}
            <span className="muted small">本页的数据截至 {fmtUTC(generatedAt) || '—'}。</span>
          </div>
        </form>
      </div>

      {submitted ? <Result env={submitted.env} domain={envs.find((x) => x.env === submitted.env)?.domain ?? domain ?? ''} t={submitted.t} fp={submitted.fp} certs={certs} generatedAt={generatedAt} /> : null}

      <h2 id="fingerprint">怎样拿到证书指纹</h2>
      <div className="two">
        <div className="card">
          <h3>浏览器</h3>
          <p className="muted">
            打开 https://{domain}，点地址栏左侧的锁形图标 → 证书 → 找到「SHA-256 指纹」。这得到的是你此刻连接所用的证书。
          </p>
        </div>
        <div className="card">
          <h3>命令行</h3>
          <pre className="cmd">{`openssl s_client -connect ${domain}:443 \\
  -servername ${domain} </dev/null 2>/dev/null \\
  | openssl x509 -noout -fingerprint -sha256`}</pre>
        </div>
      </div>
      <p className="muted small">
        想核对过去的某一次请求，需要那次连接当时的证书指纹：如果你的客户端没有记录，就只能按时间查出当时有效的全部证书。
      </p>
    </>
  )
}

function Result({ env, domain, t, fp, certs, generatedAt }: { env: string; domain: string; t: Date | null; fp: string | null; certs: CertSummary[]; generatedAt: string }) {
  if (fp) {
    const hit = certs.find((c) => c.sha === fp)
    if (!hit) return <NotFound fp={fp} domain={domain} generatedAt={generatedAt} />
    const when = t ? (t < new Date(hit.notBefore) ? 'before' : t > new Date(hit.notAfter) ? 'after' : 'valid') : null
    return (
      <>
        <h2>结果</h2>
        {hit.env !== env ? <div className="notice info">这张证书属于 {hit.domain}（{hit.env}），不是你选的服务。</div> : null}
        {when === 'before' ? <div className="notice warn">你给的时间早于这张证书生效（{fmtUTC(hit.notBefore)}）：那次请求用的不可能是它，请核对时间或指纹。</div> : null}
        {when === 'after' ? <div className="notice warn">你给的时间晚于这张证书过期（{fmtUTC(hit.notAfter)}）：那次请求用的不可能是它，请核对时间或指纹。</div> : null}
        <CertCard c={hit} />
      </>
    )
  }
  if (!t) return null
  const valid = certs.filter((c) => c.env === env && c.notBefore && new Date(c.notBefore) <= t && t <= new Date(c.notAfter))
  const allOk = valid.length > 0 && valid.every((c) => c.status === 'attested')
  return (
    <>
      <h2>结果</h2>
      {valid.length === 0 ? (
        <div className="notice warn">
          存档里没有在 {fmtUTC(t.toISOString())} 有效的 {domain} 证书。如果时间是最近一小时内，可能还没纳入本站的核对（数据截至 {fmtUTC(generatedAt)}）。
        </div>
      ) : (
        <div className={`notice ${allOk ? 'ok' : 'warn'}`}>
          在 {fmtUTC(t.toISOString())}，{domain} 有 {valid.length} 张有效的证书（网关有蓝、绿两套，各用各的证书）。你的连接用的是其中一张，加上指纹可以精确对应。
          {allOk ? '无论是哪一张，都核对通过。' : '其中有没有核对通过的，请用指纹确认你用的是哪一张。'}
        </div>
      )}
      <div style={{ display: 'grid', gap: 12 }}>
        {valid.map((c) => (
          <CertCard key={c.sha} c={c} />
        ))}
      </div>
    </>
  )
}

function CertCard({ c }: { c: CertSummary }) {
  return (
    <div className={`card verdict tone-${c.tone}`}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <Badge tone={c.tone}>{c.label}</Badge>
        <Link href={`/${c.env}/cert/${c.sha}/`} className="mono">
          {short(c.sha, 16)}…
        </Link>
      </div>
      <p className="say">{c.headline}</p>
      <dl className="kv small" style={{ marginTop: 10 }}>
        <dt>有效期</dt>
        <dd>
          {fmtUTC(c.notBefore)} — {fmtUTC(c.notAfter)}
        </dd>
        <dt>机器</dt>
        <dd className="mono">{c.appId ? `app ${short(c.appId, 12)} · instance ${short(c.instanceId, 12)}` : '—'}</dd>
        <dt>运行版本</dt>
        <dd>{c.code || '—'}</dd>
      </dl>
      <div className="links">
        <Link href={`/${c.env}/cert/${c.sha}/`}>完整核对过程 →</Link>
      </div>
    </div>
  )
}

function NotFound({ fp, domain, generatedAt }: { fp: string; domain: string; generatedAt: string }) {
  return (
    <>
      <h2>结果</h2>
      <div className="notice warn">存档里没有指纹为 <span className="mono">{short(fp, 16)}…</span> 的证书。</div>
      <div className="card">
        <h3>可能的原因</h3>
        <ul className="plain">
          <li>指纹抄错了，或者是证书链里另一张证书（中间证书）的指纹。需要的是网站证书本身的 SHA-256 指纹。</li>
          <li>证书是最近签发的，还没纳入本站的核对。证据每 15 分钟存档一次，本站每小时核对一次（数据截至 {fmtUTC(generatedAt)}）。稍后再查。</li>
          <li>你的连接经过了公司网络的代理、抓包或安全软件，它会用自己的证书替换原来的证书。换一个网络再取一次指纹。</li>
        </ul>
        <p>
          如果以上都不是，这正是这个网站要帮你发现的情况：请在<a href={`https://crt.sh/?q=${fp}`}>证书透明度日志</a>里查这张证书是谁签发给谁的，并<a href="https://github.com/0gfoundation/0g-pc-trust/issues">在 GitHub 上报告</a>。
          {domain ? <> 这个域名的全部证书：<a href={`https://crt.sh/?q=${domain}`}>crt.sh</a>。</> : null}
        </p>
      </div>
    </>
  )
}
