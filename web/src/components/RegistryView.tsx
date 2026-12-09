'use client'

import { useEffect, useMemo, useState } from 'react'
import type { Hex } from 'viem'
import { loadSnapshot, type Activity, type ChainRecord, type Snapshot } from '@/lib/chain'
import type { ChainInfo } from '@/lib/chains'
import { checkContent, composeImages, osFields, type ContentCheck } from '@/lib/content'
import { kindName, platformName, stateOf, type StateKey } from '@/lib/records'
import type { Environment, ManifestRecord } from '@/lib/site'

const short = (h: string) => `${h.slice(0, 10)}…`
const ZERO = '0x0000000000000000000000000000000000000000'

const STATE: Record<StateKey, { label: string; tone: string }> = {
  'in-force': { label: '生效中', tone: 'ok' },
  timelock: { label: '等待期', tone: 'warn' },
  retired: { label: '已退役', tone: '' },
  revoked: { label: '已撤销', tone: 'bad' },
  compromised: { label: '已失陷', tone: 'bad' },
}

const EVENT: Record<string, string> = {
  Published: '发布',
  Retired: '退役',
  Revoked: '撤销',
  CompromiseMarked: '标记失陷',
  TimelockChanged: '修改等待期',
  PublisherTransferStarted: '开始移交发布者',
  PublisherChanged: '发布者变更',
  GuardianTransferStarted: '开始移交守护者',
  GuardianChanged: '守护者变更',
}
const KIND_LABEL = ['网关代码', '系统镜像', '提供方代码']
const kindLabel = (k: number) => KIND_LABEL[k] ?? kindName(k)

function Badge({ tone, children }: { tone?: string; children: React.ReactNode }) {
  return <span className={`badge ${tone ?? ''}`}>{children}</span>
}

export function RegistryView({ env, chain }: { env: Environment; chain: ChainInfo }) {
  const deployment = env.deployments.at(-1)
  const [rpc, setRpc] = useState(chain.rpc)
  const [draft, setDraft] = useState(chain.rpc)
  const [snap, setSnap] = useState<Snapshot | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [checks, setChecks] = useState<Record<Hex, ContentCheck | 'checking'>>({})

  // ?rpc= names another endpoint for the same chain: nothing here depends on ours.
  useEffect(() => {
    const q = new URLSearchParams(window.location.search).get('rpc')
    if (q) {
      setRpc(q)
      setDraft(q)
    }
  }, [])

  useEffect(() => {
    if (!deployment || !rpc) return
    let live = true
    setSnap(null)
    setError(null)
    setChecks({})
    loadSnapshot(chain, rpc, deployment.address, deployment.fromBlock, deployment.toBlock)
      .then((s) => {
        if (!live) return
        setSnap(s)
        for (const r of s.records) {
          if (!r.info) continue
          setChecks((c) => ({ ...c, [r.id]: 'checking' }))
          checkContent(r.kind, r.info.contentURI, r.digest).then((res) => live && setChecks((c) => ({ ...c, [r.id]: res })))
        }
      })
      .catch((e: unknown) => live && setError(e instanceof Error ? e.message : String(e)))
    return () => {
      live = false
    }
  }, [chain, rpc, deployment])

  const tx = (h: Hex) => (chain.explorer ? <a href={`${chain.explorer}/tx/${h}`}>{short(h)}</a> : <code>{short(h)}</code>)
  const addr = (a: Hex) =>
    a === ZERO ? <span className="muted">无</span> : chain.explorer ? <a href={`${chain.explorer}/address/${a}`} className="mono">{a}</a> : <code>{a}</code>

  return (
    <>
      <p className="lead">
        只有写进链上公示合约、并过了等待期的代码版本和系统镜像，才算批准。下面的内容由你的浏览器直接从 {chain.name}（chain {chain.id}）读取；
        每条记录的原文从它指向的提交下载，并在这里重新计算哈希、与链上比对。<a href={env.manifestUrl}>records.json</a> 是仓库里列出的清单。
      </p>

      {!deployment ? (
        <div className="card">{env.name} 还没有部署公示合约。在那之前，证书按过渡期规则核对：代码版本必须与 0g-pc-e2ee 公开发布的某个版本一致。</div>
      ) : (
        <>
          <div className="card">
            <dl className="kv">
              <dt>合约</dt>
              <dd>{addr(deployment.address)}</dd>
              <dt>部署于</dt>
              <dd>区块 {deployment.fromBlock}{snap && snap.deployedAt !== BigInt(deployment.fromBlock) ? `（合约自己记录的是 ${snap.deployedAt}）` : ''}</dd>
              <dt>当前区块</dt>
              <dd>{snap ? snap.head.toString() : '…'}</dd>
              <dt>发布者</dt>
              <dd>
                {snap ? addr(snap.publisher) : '…'}
                {snap && snap.pendingPublisher !== ZERO ? <> （正在移交给 {addr(snap.pendingPublisher)}）</> : null}
              </dd>
              <dt>守护者（可撤销）</dt>
              <dd>
                {snap ? addr(snap.guardian) : '…'}
                {snap && snap.pendingGuardian !== ZERO ? <> （正在移交给 {addr(snap.pendingGuardian)}）</> : null}
              </dd>
              <dt>等待期</dt>
              <dd>
                {snap
                  ? snap.timelocks.map((t) => (
                      <div key={t.kind}>
                        {kindLabel(t.kind)}：{t.value.toString()} 个区块
                        {t.pending ? `（自区块 ${t.pending.activateAt} 起改为 ${t.pending.value}）` : ''}
                      </div>
                    ))
                  : '…'}
              </dd>
            </dl>
            <form
              className="rpc"
              onSubmit={(e) => {
                e.preventDefault()
                setRpc(draft.trim())
              }}
            >
              <label htmlFor="rpc" className="muted">RPC</label>
              <input id="rpc" value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} />
              <button type="submit">重新读取</button>
            </form>
            {env.deployments.length > 1 ? (
              <p className="muted" style={{ marginBottom: 0 }}>
                更早的合约：{env.deployments.slice(0, -1).map((d) => `${d.address}（区块 ${d.fromBlock}–${d.toBlock ?? ''}）`).join('，')}
              </p>
            ) : null}
          </div>

          {error ? <div className="notice bad" style={{ marginTop: 16 }}>读不到公示合约：{error}</div> : null}
          {snap ? <Registry env={env} snap={snap} checks={checks} tx={tx} /> : !error ? <p className="muted">正在读取链上数据…</p> : null}
        </>
      )}

      {!deployment && env.manifest ? <Unpublished rows={env.manifest} /> : null}
    </>
  )
}

function Registry({
  env,
  snap,
  checks,
  tx,
}: {
  env: Environment
  snap: Snapshot
  checks: Record<Hex, ContentCheck | 'checking'>
  tx: (h: Hex) => React.ReactNode
}) {
  const manifest = useMemo(() => new Map((env.manifest ?? []).map((m) => [m.id, m])), [env.manifest])
  const onChain = new Set(snap.records.map((r) => r.id))
  const unpublished = (env.manifest ?? []).filter((m) => !onChain.has(m.id))
  const records = [...snap.records].sort((a, b) => (a.eff === b.eff ? 0 : a.eff > b.eff ? -1 : 1))

  const unlisted = records.filter((r) => {
    const k = stateOf(r, snap.head).key
    return (k === 'in-force' || k === 'timelock') && !manifest.has(r.id)
  })
  const mismatched = records.filter((r) => {
    const c = checks[r.id]
    return typeof c === 'object' && c.status === 'mismatch'
  })
  const label = (id?: Hex) => {
    if (!id) return ''
    const r = snap.records.find((x) => x.id === id)
    return r?.info?.version ?? short(id)
  }

  return (
    <>
      {unlisted.length > 0 ? (
        <div className="notice bad" style={{ marginTop: 16 }}>
          链上已批准、但 records.json 没有列出：{unlisted.map((r) => r.info?.version ?? short(r.id)).join('，')}。记录只能通过合并的 PR 发布；
          仓库没有列出的记录要么是通过其他途径发布的，要么即将退役。
        </div>
      ) : null}
      {mismatched.length > 0 ? (
        <div className="notice bad" style={{ marginTop: 16 }}>
          {mismatched.map((r) => r.info?.version ?? short(r.id)).join('，')} 的原文哈希与链上不一致。
        </div>
      ) : null}

      <h2>记录</h2>
      <div className="records">
        {records.map((r) => (
          <RecordCard key={r.id} r={r} head={snap.head} check={checks[r.id]} listed={manifest.get(r.id)} tx={tx} />
        ))}
        {records.length === 0 ? <div className="card muted">链上还没有记录。</div> : null}
      </div>

      {unpublished.length > 0 ? <Unpublished rows={unpublished} /> : null}

      <h2>链上活动</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>区块</th>
              <th>事件</th>
              <th>记录</th>
              <th>详情</th>
              <th>交易</th>
            </tr>
          </thead>
          <tbody>
            {snap.activity.map((a) => (
              <tr key={`${a.tx}-${a.logIndex}`}>
                <td className="mono">{a.block.toString()}</td>
                <td>{EVENT[a.name] ?? a.name}</td>
                <td style={{ whiteSpace: 'nowrap' }}>{label(a.id)}</td>
                <td>{detail(a)}</td>
                <td>{tx(a.tx)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function RecordCard({
  r,
  head,
  check,
  listed,
  tx,
}: {
  r: ChainRecord
  head: bigint
  check: ContentCheck | 'checking' | undefined
  listed: ManifestRecord | undefined
  tx: (h: Hex) => React.ReactNode
}) {
  const st = stateOf(r, head)
  const s = STATE[st.key]
  const live = st.key === 'in-force' || st.key === 'timelock'
  const when = st.key === 'timelock' ? `自区块 ${st.block} 起生效` : st.key === 'in-force' ? `自区块 ${st.block} 起` : `于区块 ${st.block}`
  return (
    <div className="card record">
      <div className="record-head">
        <span className="kind">{kindLabel(r.kind)}</span>
        <strong className="version">{r.info?.version ?? short(r.id)}</strong>
        {r.info?.reviewURI ? <a href={r.info.reviewURI}>{reviewLabel(r.info.reviewURI)}</a> : null}
      </div>
      <div className="record-badges">
        <span title={when}>
          <Badge tone={s.tone}>{s.label}</Badge>
        </span>
        <span className="muted">{when}</span>
        <CheckBadge check={check} hasInfo={!!r.info} />
        {listed ? <Badge tone="ok">在 records.json 中</Badge> : live ? <Badge tone="bad">不在 records.json 中</Badge> : <Badge>已不再列出</Badge>}
      </div>
      <details className="record">
        <summary className="muted">详情</summary>
        <dl className="kv">
          <dt>id</dt>
          <dd className="mono">{r.id}</dd>
          <dt>digest</dt>
          <dd className="mono">{r.digest}</dd>
          <dt>平台</dt>
          <dd>{platformName(r.platform)}</dd>
          {r.scope && r.scope !== '0x' ? (
            <>
              <dt>scope</dt>
              <dd className="mono">{r.scope}</dd>
            </>
          ) : null}
          <dt>生效</dt>
          <dd>区块 {r.eff.toString()}</dd>
          {r.info ? (
            <>
              <dt>原文</dt>
              <dd>
                <a href={r.info.contentURI}>{r.info.contentURI}</a>
              </dd>
            </>
          ) : null}
          {r.publishedTx ? (
            <>
              <dt>发布交易</dt>
              <dd>{tx(r.publishedTx)}</dd>
            </>
          ) : null}
          {listed ? (
            <>
              <dt>仓库文件</dt>
              <dd>
                <a href={listed.url}>{listed.file}</a>
              </dd>
            </>
          ) : null}
        </dl>
        {typeof check === 'object' && (check.status === 'match' || check.status === 'mismatch') ? <FileView kind={r.kind} text={check.text} /> : null}
      </details>
    </div>
  )
}

function CheckBadge({ check, hasInfo }: { check: ContentCheck | 'checking' | undefined; hasInfo: boolean }) {
  if (!hasInfo) return <Badge tone="warn">没有发布事件</Badge>
  if (!check || check === 'checking') return <Badge>校验中…</Badge>
  switch (check.status) {
    case 'match':
      return <Badge tone="ok">原文哈希一致</Badge>
    case 'mismatch':
      return (
        <span title={`computed ${check.computed}`}>
          <Badge tone="bad">原文哈希不一致</Badge>
        </span>
      )
    case 'unpinned':
      return <Badge tone="warn">原文未固定到提交</Badge>
    case 'error':
      return (
        <span title={check.message}>
          <Badge tone="warn">原文下载失败</Badge>
        </span>
      )
  }
}

function FileView({ kind, text }: { kind: number; text: string }) {
  let summary: React.ReactNode = null
  try {
    if (kind === 0 || kind === 2) {
      const imgs = composeImages(text)
      summary = (
        <dl className="kv">
          {imgs.map((i) => (
            <div key={i.service} style={{ display: 'contents' }}>
              <dt>{i.service}</dt>
              <dd className="mono">{i.image}</dd>
            </div>
          ))}
        </dl>
      )
    } else if (kind === 1) {
      summary = (
        <dl className="kv">
          {osFields(text).map(([k, v]) => (
            <div key={k} style={{ display: 'contents' }}>
              <dt>{k}</dt>
              <dd className="mono">{v}</dd>
            </div>
          ))}
        </dl>
      )
    }
  } catch {
    summary = <p className="muted">原文无法解析。</p>
  }
  return (
    <div style={{ marginTop: 10 }}>
      <div className="muted" style={{ fontSize: 13, margin: '4px 0' }}>{kind === 1 ? '度量值' : '容器镜像'}</div>
      {summary}
      <details style={{ marginTop: 8 }}>
        <summary className="muted">原文（即参与哈希的内容）</summary>
        <pre className="file">{text}</pre>
      </details>
    </div>
  )
}

function Unpublished({ rows }: { rows: ManifestRecord[] }) {
  return (
    <>
      <h2>已列出、尚未上链</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>类型</th>
              <th>版本</th>
              <th>摘要</th>
              <th>文件</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((m) => (
              <tr key={m.id}>
                <td>{kindLabel(m.kind)}</td>
                <td>{m.version}</td>
                <td className="mono">{short(m.digest)}</td>
                <td>
                  <a href={m.url}>{m.file}</a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function reviewLabel(uri: string) {
  const m = /\/pull\/(\d+)$/.exec(uri)
  return m ? `代码审阅 PR #${m[1]}` : '代码审阅'
}

function detail(a: Activity): React.ReactNode {
  const g = a.args
  const s = (v: unknown) => String(v)
  const who = (v: unknown) => (v === ZERO ? '无' : s(v))
  switch (a.name) {
    case 'Published':
      return `自区块 ${s(g.eff)} 起生效`
    case 'Retired':
      return `于区块 ${s(g.ret)}`
    case 'Revoked':
      return `于区块 ${s(g.rev)}：${s(g.reason)}`
    case 'CompromiseMarked':
      return `自区块 ${s(g.compromisedFrom)} 起：${s(g.reason)}`
    case 'TimelockChanged':
      return `${kindLabel(Number(g.kind))}：${s(g.oldValue)} → ${s(g.newValue)} 个区块，自区块 ${s(g.activateAt)} 起`
    case 'PublisherTransferStarted':
    case 'GuardianTransferStarted':
      return <span className="mono">{who(g.current)} → {who(g.proposed)}</span>
    case 'PublisherChanged':
    case 'GuardianChanged':
      return <span className="mono">{who(g.previous)} → {who(g.current)}</span>
    default:
      return ''
  }
}
