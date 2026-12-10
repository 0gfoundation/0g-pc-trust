'use client'

import { CircleAlert, CircleCheck, CircleDashed, CircleX, Landmark, Radio } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { Hex } from 'viem'
import { loadSnapshot, type Activity, type ChainRecord, type Snapshot } from '@/lib/chain'
import { readError, type ChainInfo } from '@/lib/chains'
import { checkContent, composeImages, osFields, type ContentCheck } from '@/lib/content'
import { ACTIVITY_LIMIT, foldRecords, kindName, platformName, stateOf, type StateKey } from '@/lib/records'
import type { Environment, ManifestRecord } from '@/lib/site'
import { NEW_TAB } from '@/lib/links'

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
  const [error, setError] = useState<{ short: string; full: string } | null>(null)
  const [checks, setChecks] = useState<Record<Hex, ContentCheck | 'checking'>>({})
  // Ids whose original this read has asked for, so none is fetched twice.
  const requested = useRef(new Set<Hex>())
  // Bumped by "Read again": re-reading the same RPC changes no other state.
  const [round, setRound] = useState(0)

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
    requested.current = new Set()
    loadSnapshot(chain, rpc, deployment.address, deployment.fromBlock, deployment.toBlock)
      .then((s) => {
        if (!live) return
        setSnap(s)
        // Only the records in front are hashed now; folded ones when they are shown.
        hash(foldRecords(s.records, s.head).shown, () => live)
      })
      .catch((e: unknown) => live && setError(readError(e)))
    return () => {
      live = false
    }
  }, [chain, rpc, deployment, round])

  // Fetches and hashes each record's original once, unless the read it belongs to is over.
  function hash(records: ChainRecord[], current: () => boolean) {
    for (const r of records) {
      if (!r.info || requested.current.has(r.id)) continue
      requested.current.add(r.id)
      setChecks((c) => ({ ...c, [r.id]: 'checking' }))
      checkContent(r.kind, r.info.contentURI, r.digest).then((res) => current() && setChecks((c) => ({ ...c, [r.id]: res })))
    }
  }

  const tx = (h: Hex) => (chain.explorer ? <a {...NEW_TAB} href={`${chain.explorer}/tx/${h}`}>{short(h)}</a> : <code>{short(h)}</code>)
  const addr = (a: Hex) =>
    a === ZERO ? <span className="muted">none</span> : chain.explorer ? <a {...NEW_TAB} href={`${chain.explorer}/address/${a}`} className="mono">{a}</a> : <code>{a}</code>

  return (
    <>
      <p className="lead">
        A code version or OS image is approved once it is published to the registry contract.
      </p>
      {!deployment ? (
        <div className="panel empty">
          <Landmark size={28} strokeWidth={1.5} aria-hidden />
          <div>
            <strong>No registry contract on {env.name} yet</strong>
            <p className="muted">
              Until one is deployed, a code version is approved when it exactly matches a published release of 0g-pc-e2ee.
            </p>
          </div>
        </div>
      ) : (
        <>
          <div className="live-note">
            <Radio size={14} aria-hidden /> Read from {chain.name} by your browser just now. Each original is fetched and rehashed
            here; <a {...NEW_TAB} href={env.manifestUrl}>records.json</a> is what the repository lists.
          </div>
          <div className="tiles four">
            <Tile k="Contract">{addr(deployment.address)}</Tile>
            <Tile k="Current block">
              {snap ? snap.head.toString() : <Skel w={110} />}
              <span className="sub">deployed at {deployment.fromBlock}{snap && snap.deployedAt !== BigInt(deployment.fromBlock) ? ` (the contract says ${snap.deployedAt})` : ''}</span>
            </Tile>
            <Tile k="Publisher">
              {snap ? addr(snap.publisher) : <Skel w={260} />}
              {snap && snap.pendingPublisher !== ZERO ? <span className="sub">transfer to {addr(snap.pendingPublisher)} pending</span> : null}
            </Tile>
            <Tile k="Guardian">
              {snap ? addr(snap.guardian) : <Skel w={260} />}
              {snap && snap.pendingGuardian !== ZERO ? <span className="sub">transfer to {addr(snap.pendingGuardian)} pending</span> : null}
            </Tile>
          </div>
          <div className="timelocks">
            {/* Every timelock is 0 today, so none is shown; one that is set, or a change on its way, appears here. */}
            {snap && snap.timelocks.some((t) => t.value > 0n || t.pending) ? (
              <>
                <span className="kicker">Timelocks</span>
                {snap.timelocks.map((t) => (
                  <span key={t.kind} className="chip">
                    {kindName(t.kind)}: {t.value.toString()} blocks
                    {t.pending ? ` (${t.pending.value} from block ${t.pending.activateAt})` : ''}
                  </span>
                ))}
              </>
            ) : null}
            <form
              className="rpc"
              onSubmit={(e) => {
                e.preventDefault()
                setRpc(draft.trim())
                setRound((n) => n + 1)
              }}
            >
              <label htmlFor="rpc" className="kicker">RPC</label>
              <input id="rpc" value={draft} onChange={(e) => setDraft(e.target.value)} spellCheck={false} />
              <button type="submit">Read again</button>
            </form>
          </div>
          {env.deployments.length > 1 ? (
            <p className="muted small">
              Earlier contracts: {env.deployments.slice(0, -1).map((d) => `${d.address} (blocks ${d.fromBlock}–${d.toBlock ?? ''})`).join(', ')}
            </p>
          ) : null}

          {error ? (
            <div className="notice bad" style={{ marginTop: 16 }}>
              Could not read the registry through {rpc}: <span title={error.full}>{error.short}</span>{' '}
              <button type="button" className="inline-btn" onClick={() => setRound((n) => n + 1)}>
                Read again
              </button>
            </div>
          ) : null}
          {snap ? <Registry env={env} snap={snap} checks={checks} tx={tx} onShowFolded={(rs) => hash(rs, () => true)} /> : !error ? <RegistrySkeleton /> : null}
        </>
      )}

      {!deployment && env.manifest ? <Unpublished rows={env.manifest} /> : null}
    </>
  )
}

/** A grey bar where a value will be; `chip` matches the timelock chips. */
function Skel({ w, chip }: { w: number; chip?: boolean }) {
  return <span className={chip ? 'skel chip-skel' : 'skel'} style={{ width: w }} aria-hidden />
}

/** The records' shape while the chain is read, so the page does not jump when they land. */
export function RegistrySkeleton() {
  return (
    <div role="status" aria-label="Reading the chain">
      <h2>Records</h2>
      <div className="record-grid">
        {[0, 1, 2].map((i) => (
          <div key={i} className="record-card">
            <Skel w={90} />
            <Skel w={200} />
            <Skel w={260} />
            <Skel w={170} />
          </div>
        ))}
      </div>
    </div>
  )
}

function Tile({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="tile">
      <span className="kicker">{k}</span>
      <span className="v mono">{children}</span>
    </div>
  )
}

function Registry({
  env,
  snap,
  checks,
  tx,
  onShowFolded,
}: {
  env: Environment
  snap: Snapshot
  checks: Record<Hex, ContentCheck | 'checking'>
  tx: (h: Hex) => React.ReactNode
  onShowFolded: (records: ChainRecord[]) => void
}) {
  const manifest = useMemo(() => new Map((env.manifest ?? []).map((m) => [m.id, m])), [env.manifest])
  const onChain = new Set(snap.records.map((r) => r.id))
  const unpublished = (env.manifest ?? []).filter((m) => !onChain.has(m.id))
  const records = [...snap.records].sort((a, b) => (a.eff === b.eff ? 0 : a.eff > b.eff ? -1 : 1))
  const { shown, folded } = foldRecords(records, snap.head)
  const [showFolded, setShowFolded] = useState(false)
  const [allActivity, setAllActivity] = useState(false)
  const activity = allActivity ? snap.activity : snap.activity.slice(0, ACTIVITY_LIMIT)
  const card = (r: ChainRecord) => <RecordCard key={r.id} r={r} head={snap.head} check={checks[r.id]} listed={manifest.get(r.id)} tx={tx} />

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
      <div className="record-grid">
        {shown.map(card)}
        {showFolded ? folded.map(card) : null}
        {records.length === 0 ? <div className="panel muted">No records on chain.</div> : null}
        {records.length > 0 && shown.length === 0 && !showFolded ? <div className="panel muted">No record is in force.</div> : null}
      </div>
      {folded.length > 0 ? (
        <button
          type="button"
          className="show-more"
          onClick={() => {
            if (!showFolded) onShowFolded(folded)
            setShowFolded((v) => !v)
          }}
          aria-expanded={showFolded}
        >
          {showFolded ? `Hide ${folded.length} retired or revoked` : `Show ${folded.length} retired or revoked`}
        </button>
      ) : null}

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
            {activity.map((a) => (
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
      {snap.activity.length > ACTIVITY_LIMIT ? (
        <button type="button" className="show-more" onClick={() => setAllActivity((v) => !v)} aria-expanded={allActivity}>
          {allActivity ? `Show the latest ${ACTIVITY_LIMIT}` : `Show all ${snap.activity.length} events`}
        </button>
      ) : null}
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
    <div className={`record-card state-${s.tone}`}>
      <div className="record-top">
        <span className="kicker">{kindName(r.kind)}</span>
        <Badge tone={s.tone}>{s.label}</Badge>
      </div>
      <strong className="version mono">{r.info?.version ?? short(r.id)}</strong>
      <span className="muted small">{when}</span>
      <ul className="record-checks">
        <li>
          <CheckBadge check={check} hasInfo={!!r.info} />
        </li>
        <li>{listed ? <Mark tone="ok">Listed in records.json</Mark> : live ? <Mark tone="bad">Not in records.json</Mark> : <Mark tone="">No longer listed</Mark>}</li>
        {r.info?.reviewURI ? (
          <li>
            <Mark tone="ok">
              Reviewed in <a {...NEW_TAB} href={r.info.reviewURI}>{reviewLabel(r.info.reviewURI)}</a>
            </Mark>
          </li>
        ) : null}
      </ul>
      <details className="record">
        <summary className="muted small">Details</summary>
        <dl className="kv small">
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
                <a {...NEW_TAB} href={r.info.contentURI}>{r.info.contentURI}</a>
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
                <a {...NEW_TAB} href={listed.url}>{listed.file}</a>
              </dd>
            </>
          ) : null}
        </dl>
        {typeof check === 'object' && (check.status === 'match' || check.status === 'mismatch') ? <FileView kind={r.kind} text={check.text} /> : null}
      </details>
    </div>
  )
}

function Mark({ tone, children }: { tone: string; children: React.ReactNode }) {
  const I = tone === 'ok' ? CircleCheck : tone === 'bad' ? CircleX : tone === 'warn' ? CircleAlert : CircleDashed
  return (
    <span className="mark">
      <I size={15} className={`tone-${tone}`} aria-hidden /> {children}
    </span>
  )
}

function CheckBadge({ check, hasInfo }: { check: ContentCheck | 'checking' | undefined; hasInfo: boolean }) {
  if (!hasInfo) return <Mark tone="warn">No Published event</Mark>
  if (!check || check === 'checking') return <Mark tone="">Hashing the original…</Mark>
  switch (check.status) {
    case 'match':
      return <Mark tone="ok">Original hashes to the digest on chain</Mark>
    case 'mismatch':
      return (
        <span title={`computed ${check.computed}`}>
          <Mark tone="bad">Original hash differs from the chain</Mark>
        </span>
      )
    case 'unpinned':
      return <Mark tone="warn">Original not at a commit</Mark>
    case 'error':
      return (
        <span title={check.message}>
          <Mark tone="warn">Could not fetch the original</Mark>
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
                  <a {...NEW_TAB} href={m.url}>{m.file}</a>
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
