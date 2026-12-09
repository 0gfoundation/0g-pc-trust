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
  'in-force': { label: 'in force', tone: 'ok' },
  timelock: { label: 'in timelock', tone: 'warn' },
  retired: { label: 'retired', tone: '' },
  revoked: { label: 'revoked', tone: 'bad' },
  compromised: { label: 'compromised', tone: 'bad' },
}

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
    a === ZERO ? <span className="muted">none</span> : chain.explorer ? <a href={`${chain.explorer}/address/${a}`} className="mono">{a}</a> : <code>{a}</code>

  return (
    <>
      <p className="lead">
        A code version or OS image is approved only once it is published to the registry contract and its timelock has
        passed. Everything below is read from {chain.name} (chain {chain.id}) by your browser. Each record&apos;s original
        is fetched from the commit its contentURI names and hashed here, then compared with the digest on chain;{' '}
        <a href={env.manifestUrl}>records.json</a> is what the repository lists at the commit this site was built from.
      </p>

      {!deployment ? (
        <div className="card">
          No registry contract is deployed for {env.name} yet. Until one is, certificates are checked under the interim
          rule: the code version must match a published release of 0g-pc-e2ee.
        </div>
      ) : (
        <>
          <div className="card">
            <dl className="kv">
              <dt>Contract</dt>
              <dd>{addr(deployment.address)}</dd>
              <dt>Deployed at</dt>
              <dd>block {deployment.fromBlock}{snap && snap.deployedAt !== BigInt(deployment.fromBlock) ? ` (the contract says ${snap.deployedAt})` : ''}</dd>
              <dt>Current block</dt>
              <dd>{snap ? snap.head.toString() : '…'}</dd>
              <dt>Publisher</dt>
              <dd>
                {snap ? addr(snap.publisher) : '…'}
                {snap && snap.pendingPublisher !== ZERO ? <> (transfer to {addr(snap.pendingPublisher)} pending)</> : null}
              </dd>
              <dt>Guardian</dt>
              <dd>
                {snap ? addr(snap.guardian) : '…'}
                {snap && snap.pendingGuardian !== ZERO ? <> (transfer to {addr(snap.pendingGuardian)} pending)</> : null}
              </dd>
              <dt>Timelock</dt>
              <dd>
                {snap
                  ? snap.timelocks.map((t) => (
                      <div key={t.kind}>
                        {kindName(t.kind)}: {t.value.toString()} blocks
                        {t.pending ? ` (${t.pending.value} from block ${t.pending.activateAt})` : ''}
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
              <button type="submit">Read again</button>
            </form>
            {env.deployments.length > 1 ? (
              <p className="muted" style={{ marginBottom: 0 }}>
                Earlier contracts: {env.deployments.slice(0, -1).map((d) => `${d.address} (blocks ${d.fromBlock}–${d.toBlock ?? ''})`).join(', ')}
              </p>
            ) : null}
          </div>

          {error ? <div className="notice bad" style={{ marginTop: 16 }}>Could not read the registry: {error}</div> : null}
          {snap ? <Registry env={env} snap={snap} checks={checks} tx={tx} /> : !error ? <p className="muted">Reading the chain…</p> : null}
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
          Approved on chain but not listed in records.json: {unlisted.map((r) => r.info?.version ?? short(r.id)).join(', ')}. A record is
          published only from a merged pull request; one the repository does not list was published some other way, or is
          about to be retired.
        </div>
      ) : null}
      {mismatched.length > 0 ? (
        <div className="notice bad" style={{ marginTop: 16 }}>
          The original of {mismatched.map((r) => r.info?.version ?? short(r.id)).join(', ')} does not hash to the digest on chain.
        </div>
      ) : null}

      <h2>Records</h2>
      <div className="records">
        {records.map((r) => (
          <RecordCard key={r.id} r={r} head={snap.head} check={checks[r.id]} listed={manifest.get(r.id)} tx={tx} />
        ))}
        {records.length === 0 ? <div className="card muted">No records on chain.</div> : null}
      </div>

      {unpublished.length > 0 ? <Unpublished rows={unpublished} /> : null}

      <h2>Activity</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Block</th>
              <th>Event</th>
              <th>Record</th>
              <th>Detail</th>
              <th>Transaction</th>
            </tr>
          </thead>
          <tbody>
            {snap.activity.map((a) => (
              <tr key={`${a.tx}-${a.logIndex}`}>
                <td className="mono">{a.block.toString()}</td>
                <td>{a.name}</td>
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
  const when = st.key === 'timelock' ? `from block ${st.block}` : st.key === 'in-force' ? `since block ${st.block}` : `at block ${st.block}`
  return (
    <div className="card record">
      <div className="record-head">
        <span className="kind">{kindName(r.kind)}</span>
        <strong className="version">{r.info?.version ?? short(r.id)}</strong>
        {r.info?.reviewURI ? <a href={r.info.reviewURI}>{reviewLabel(r.info.reviewURI)}</a> : null}
      </div>
      <div className="record-badges">
        <span title={when}>
          <Badge tone={s.tone}>{s.label}</Badge>
        </span>
        <span className="muted">{when}</span>
        <CheckBadge check={check} hasInfo={!!r.info} />
        {listed ? <Badge tone="ok">listed in records.json</Badge> : live ? <Badge tone="bad">not in records.json</Badge> : <Badge>no longer listed</Badge>}
      </div>
      <details className="record">
        <summary className="muted">details</summary>
        <dl className="kv">
          <dt>id</dt>
          <dd className="mono">{r.id}</dd>
          <dt>digest</dt>
          <dd className="mono">{r.digest}</dd>
          <dt>platform</dt>
          <dd>{platformName(r.platform)}</dd>
          {r.scope && r.scope !== '0x' ? (
            <>
              <dt>scope</dt>
              <dd className="mono">{r.scope}</dd>
            </>
          ) : null}
          <dt>effective</dt>
          <dd>block {r.eff.toString()}</dd>
          {r.info ? (
            <>
              <dt>original</dt>
              <dd>
                <a href={r.info.contentURI}>{r.info.contentURI}</a>
              </dd>
            </>
          ) : null}
          {r.publishedTx ? (
            <>
              <dt>published in</dt>
              <dd>{tx(r.publishedTx)}</dd>
            </>
          ) : null}
          {listed ? (
            <>
              <dt>listed as</dt>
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
  if (!hasInfo) return <Badge tone="warn">no Published event</Badge>
  if (!check || check === 'checking') return <Badge>checking…</Badge>
  switch (check.status) {
    case 'match':
      return <Badge tone="ok">original hash matches</Badge>
    case 'mismatch':
      return (
        <span title={`computed ${check.computed}`}>
          <Badge tone="bad">original hash differs</Badge>
        </span>
      )
    case 'unpinned':
      return <Badge tone="warn">not at a commit</Badge>
    case 'error':
      return (
        <span title={check.message}>
          <Badge tone="warn">could not fetch</Badge>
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
    summary = <p className="muted">The original does not parse.</p>
  }
  return (
    <div style={{ marginTop: 10 }}>
      <div className="muted" style={{ fontSize: 13, margin: '4px 0' }}>{kind === 1 ? 'Measurements' : 'Images'}</div>
      {summary}
      <details style={{ marginTop: 8 }}>
        <summary className="muted">original, as hashed</summary>
        <pre className="file">{text}</pre>
      </details>
    </div>
  )
}

function Unpublished({ rows }: { rows: ManifestRecord[] }) {
  return (
    <>
      <h2>Listed, not on chain yet</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th>Version</th>
              <th>Digest</th>
              <th>File</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((m) => (
              <tr key={m.id}>
                <td>{kindName(m.kind)}</td>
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
  return m ? `PR #${m[1]}` : 'review'
}

function detail(a: Activity): React.ReactNode {
  const g = a.args
  const s = (v: unknown) => String(v)
  const who = (v: unknown) => (v === ZERO ? 'none' : s(v))
  switch (a.name) {
    case 'Published':
      return `in force from block ${s(g.eff)}`
    case 'Retired':
      return `at block ${s(g.ret)}`
    case 'Revoked':
      return `at block ${s(g.rev)}: ${s(g.reason)}`
    case 'CompromiseMarked':
      return `from block ${s(g.compromisedFrom)}: ${s(g.reason)}`
    case 'TimelockChanged':
      return `${kindName(Number(g.kind))}: ${s(g.oldValue)} → ${s(g.newValue)} blocks, from block ${s(g.activateAt)}`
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
