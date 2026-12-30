'use client'

import { CircleAlert, CircleCheck, CircleDashed, CircleX, Landmark, Radio } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { Hex } from 'viem'
import { blocksOf, blockTime, loadBlockTimes, loadSnapshot, type Activity, type BlockTimes, type ChainRecord, type Snapshot } from '@/lib/chain'
import { readError, type ChainInfo } from '@/lib/chains'
import { checkContent, composeImages, osFields, type ContentCheck } from '@/lib/content'
import {
  ACTIVITY_LIMIT,
  CODE_LIMIT,
  countStates,
  foldRecords,
  groupByCode,
  groupRecords,
  isCodeKind,
  isOSKind,
  kindInSection,
  kindLabel,
  platformName,
  providerOf,
  shortAddress,
  splitProviders,
  stateOf,
  type CodeGroup,
  type StateKey,
} from '@/lib/records'
import type { Environment, ManifestRecord } from '@/lib/site'
import { NEW_TAB, TRUST_MODEL } from '@/lib/links'
import { fmtUTC } from '@/lib/verdict'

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
  // When each block the page names was produced; block numbers show until it lands.
  const [times, setTimes] = useState<BlockTimes | null>(null)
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
    setTimes(null)
    requested.current = new Set()
    loadSnapshot(chain, rpc, deployment.address, deployment.fromBlock, deployment.toBlock)
      .then((s) => {
        if (!live) return
        setSnap(s)
        // Only the records in front are hashed now; folded ones when they are shown.
        hash(foldRecords(s.records, s.head).shown, () => live)
        loadBlockTimes(chain, rpc, blocksOf(s), s.head, s.deployedAt).then((t) => live && setTimes(t), () => undefined)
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

  const at = (b: bigint) => <BlockTime b={b} t={times} />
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
            <Tile k="Read at">
              {snap ? at(snap.head) : <Skel w={110} />}
              <span className="sub">
                deployed {snap ? at(snap.deployedAt) : `at block ${deployment.fromBlock}`}
                {snap && snap.deployedAt !== BigInt(deployment.fromBlock) ? ` (records.json says block ${deployment.fromBlock})` : ''}
              </span>
            </Tile>
            <Tile k="Publisher">
              {snap ? addr(snap.publisher) : <Skel w={260} />}
              <span className="sub">
                Approves versions, and can revoke them.{' '}
                {snap ? <KeyKind contract={snap.publisherIsContract} approves /> : null}
              </span>
              {snap && snap.pendingPublisher !== ZERO ? <span className="sub">transfer to {addr(snap.pendingPublisher)} pending</span> : null}
            </Tile>
            <Tile k="Guardian">
              {snap ? addr(snap.guardian) : <Skel w={260} />}
              <span className="sub">
                Can revoke a version or mark it compromised, but approve none.{' '}
                {snap ? <KeyKind contract={snap.guardianIsContract} /> : null}
              </span>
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
                    {kindLabel(t.kind)}: {t.value.toString()} blocks
                    {t.pending ? <> ({t.pending.value.toString()} from {at(t.pending.activateAt)})</> : null}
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
          {snap ? <Registry env={env} snap={snap} checks={checks} tx={tx} at={at} addr={addr} onShowFolded={(rs) => hash(rs, () => true)} /> : !error ? <RegistrySkeleton /> : null}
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
  at,
  addr,
  onShowFolded,
}: {
  env: Environment
  snap: Snapshot
  checks: Record<Hex, ContentCheck | 'checking'>
  tx: (h: Hex) => React.ReactNode
  at: (b: bigint) => React.ReactNode
  addr: (a: Hex) => React.ReactNode
  onShowFolded: (records: ChainRecord[]) => void
}) {
  const manifest = useMemo(() => new Map((env.manifest ?? []).map((m) => [m.id, m])), [env.manifest])
  const onChain = new Set(snap.records.map((r) => r.id))
  const unpublished = (env.manifest ?? []).filter((m) => !onChain.has(m.id))
  const records = snap.records
  const sections = groupRecords(records, snap.head)
  const [allActivity, setAllActivity] = useState(false)
  const activity = allActivity ? snap.activity : snap.activity.slice(0, ACTIVITY_LIMIT)
  const card = (r: ChainRecord) => <RecordCard key={r.id} r={r} head={snap.head} check={checks[r.id]} listed={manifest.get(r.id)} tx={tx} at={at} />

  const unlisted = records.filter((r) => isUnlisted(r, snap.head, manifest))
  const mismatched = records.filter((r) => {
    const c = checks[r.id]
    return typeof c === 'object' && c.status === 'mismatch'
  })
  const label = (id?: Hex) => {
    if (!id) return ''
    const r = snap.records.find((x) => x.id === id)
    return r ? recordName(r) : short(id)
  }

  return (
    <>
      {unlisted.length > 0 ? (
        <div className="notice bad" style={{ marginTop: 16 }}>
          Approved on chain but not listed in records.json: {unlisted.map(recordName).join(', ')}. A record is
          published only from a merged pull request; one the repository does not list was published some other way, or is
          about to be retired.
        </div>
      ) : null}
      {mismatched.length > 0 ? (
        <div className="notice bad" style={{ marginTop: 16 }}>
          The published file of {mismatched.map(recordName).join(', ')} differs from what was approved
          on chain: what it shows is not what is trusted.
        </div>
      ) : null}

      <h2>Records</h2>
      {records.length === 0 ? <div className="panel muted">No records on chain.</div> : null}
      {sections.map((s) => (
        <section key={s.title} className="record-section">
          <h3>{s.title}</h3>
          {s.groups.map((g) =>
            g.kind === 2 ? (
              <ProviderCode
                key={g.key}
                records={[...g.shown, ...g.folded]}
                head={snap.head}
                checks={checks}
                manifest={manifest}
                tx={tx}
                at={at}
                addr={addr}
                onShowMore={onShowFolded}
              />
            ) : (
              <Group key={g.key} kind={g.kind} shown={g.shown.map(card)} folded={g.folded.map(card)} onShowFolded={() => onShowFolded(g.folded)} />
            ),
          )}
        </section>
      ))}

      {unpublished.length > 0 ? <Unpublished rows={unpublished} /> : null}

      <h2>Activity</h2>
      <p className="muted small">
        {snap.events.kind === 'listed'
          ? `Read from the ${snap.events.blocks} block${snap.events.blocks === 1 ? '' : 's'} the contract lists as holding its events (changeBlocks), one block per request.`
          : `This contract predates its list of where its events are (changeBlocks), so they were found by scanning blocks ${snap.events.from}–${snap.events.to}.`}
      </p>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Event</th>
              <th>Record</th>
              <th>Detail</th>
              <th>Transaction</th>
            </tr>
          </thead>
          <tbody>
            {activity.map((a) => (
              <tr key={`${a.tx}-${a.logIndex}`}>
                <td style={{ whiteSpace: 'nowrap' }}>{at(a.block)}</td>
                <td>{a.name}</td>
                <td style={{ whiteSpace: 'nowrap' }}>{label(a.id)}</td>
                <td>{detail(a, at)}</td>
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

/** What each kind of record approves, under its heading. */
const KIND_TEXT: Record<number, string> = {
  0: 'The gateway machine’s deployment (its app-compose.json): every certificate’s machine must run an approved one.',
  1: 'The OS 0G Private Computer’s own machines boot (the gateway’s), by its measurements.',
  2: 'The deployments providers run (each an app-compose.json), and the providers each is approved for, one record per provider. The gateway checks it before it sends the provider any request.',
  3: 'The OS a provider’s machine may boot, by its measurements, which the gateway checks before it sends the provider any request.',
  4: '0G’s own forwarders (each an app-compose.json), which pass requests on to an outside vendor over HTTPS. The forwarder runs in a TEE; the vendor does not, and reads what it is sent. 0G decides which vendors may be used, in a contract the forwarder’s review links.',
  5: 'The machines that run tools such as web search (each an app-compose.json). The machine opens the sealed request and redacts the query in a TEE, then sends the redacted query to Exa, an outside search service that is not in a TEE. Redaction can miss something sensitive. A record approves the code; it does not say who runs a machine.',
}

/** What a record is called in a list: its version, and for provider code the provider, since many share a version. */
function recordName(r: ChainRecord) {
  const provider = r.kind === 2 ? providerOf(r.scope) : undefined
  return `${r.info?.version ?? short(r.id)}${provider ? ` (${shortAddress(provider)})` : ''}`
}

/** One kind of record: the cards of what is in force, and of earlier versions, folded. */
function Group({
  kind,
  summary,
  shown,
  folded,
  onShowFolded,
}: {
  kind: number
  summary?: React.ReactNode
  shown: React.ReactNode[]
  folded: React.ReactNode[]
  onShowFolded: () => void
}) {
  const [open, setOpen] = useState(false)
  return (
    <div className="record-group">
      <h4>{kindInSection(kind)}</h4>
      <p className="muted small">{KIND_TEXT[kind] ?? ''}</p>
      {summary ? <p className="small">{summary}</p> : null}
      <div className={kind === 2 ? 'record-grid wide' : 'record-grid'}>
        {shown}
        {open ? folded : null}
        {shown.length === 0 && !open ? <div className="panel muted">No version in force.</div> : null}
      </div>
      {folded.length > 0 ? (
        <button
          type="button"
          className="show-more"
          onClick={() => {
            if (!open) onShowFolded()
            setOpen((v) => !v)
          }}
          aria-expanded={open}
        >
          {open ? `Hide ${folded.length} earlier` : `Show ${folded.length} earlier (retired or revoked)`}
        </button>
      ) : null}
    </div>
  )
}

/** Since when a record is in the state it is in. */
const WHEN: Record<StateKey, string> = {
  'in-force': 'In force since',
  timelock: 'In force from',
  retired: 'Retired',
  revoked: 'Revoked',
  compromised: 'Compromised from',
}

function RecordCard({
  r,
  head,
  check,
  listed,
  tx,
  at,
}: {
  r: ChainRecord
  head: bigint
  check: ContentCheck | 'checking' | undefined
  listed: ManifestRecord | undefined
  tx: (h: Hex) => React.ReactNode
  at: (b: bigint) => React.ReactNode
}) {
  const st = stateOf(r, head)
  const s = STATE[st.key]
  const live = st.key === 'in-force' || st.key === 'timelock'
  return (
    <div className={`record-card state-${s.tone}`}>
      <div className="record-top">
        <strong className="version mono">{r.info?.version ?? short(r.id)}</strong>
        <Badge tone={s.tone}>{s.label}</Badge>
      </div>
      <span className="muted small">
        {WHEN[st.key]} {at(st.block)}
      </span>
      <ul className="record-checks">
        {/* Only what is wrong, or could not be checked: both checks pass for every record
            published the normal way, and a mark that is always green says nothing. */}
        <CheckBadge check={check} hasInfo={!!r.info} />
        {!listed && live ? <NotListed /> : null}
        {r.info?.reviewURI ? <Reviewed uri={r.info.reviewURI} /> : null}
      </ul>
      <details className="record">
        <summary className="muted small">Details</summary>
        <RecordFacts r={r} listed={listed} tx={tx} at={at} />
        {typeof check === 'object' && (check.status === 'match' || check.status === 'mismatch') ? <FileView kind={r.kind} check={check} /> : null}
      </details>
    </div>
  )
}

/** What the cards of provider code need besides their records. */
interface CodeProps {
  records: ChainRecord[]
  head: bigint
  checks: Record<Hex, ContentCheck | 'checking'>
  manifest: ReadonlyMap<Hex, ManifestRecord>
  tx: (h: Hex) => React.ReactNode
  at: (b: bigint) => React.ReactNode
  addr: (a: Hex) => React.ReactNode
  onShowMore: (records: ChainRecord[]) => void
}

/** Whether a record is approved on chain, now or once its timelock ends, but not in records.json. */
const isUnlisted = (r: ChainRecord, head: bigint, manifest: ReadonlyMap<Hex, ManifestRecord>) => {
  const k = stateOf(r, head).key
  return (k === 'in-force' || k === 'timelock') && !manifest.has(r.id)
}

/**
 * All provider code: a line that sums it up, the newest deployment, and the others behind
 * "Show more". One with a provider that is compromised, not in records.json, or whose
 * file differs from what was approved is never behind it.
 */
export function ProviderCode({ records, ...rest }: CodeProps) {
  const { head, checks, manifest, onShowMore } = rest
  const { shown, folded } = groupByCode(records, head)
  const wrong = (r: ChainRecord) => {
    const c = checks[r.id]
    return stateOf(r, head).key === 'compromised' || isUnlisted(r, head, manifest) || (typeof c === 'object' && c.status === 'mismatch')
  }
  const inView = (g: CodeGroup<ChainRecord>, i: number) => i < CODE_LIMIT || g.records.some(wrong)
  const more = shown.filter((g, i) => !inView(g, i))
  const card = (g: CodeGroup<ChainRecord>) => <CodeCard key={g.key} records={g.records} {...rest} />
  // A hidden card's own warning cannot be seen, so the toggle says there is one.
  const unchecked = more.filter((g) =>
    foldRecords(g.records, head).shown.some((r) => {
      const c = checks[r.id]
      return !r.info || (typeof c === 'object' && (c.status === 'error' || c.status === 'unpinned'))
    }),
  ).length

  const all = shown.flatMap((g) => g.records)
  const states = countStates(all, head)
  const providers = new Set(all.map((r) => r.scopeHash)).size
  const count = (n: number, what: string) => `${n} ${what}${n === 1 ? '' : 's'}`
  const summary =
    all.length === 0
      ? null
      : `${count(shown.length, 'deployment')} · ${count(providers, 'provider')}` +
        (states.length === 1
          ? `, ${all.length > 1 ? 'all ' : ''}${STATE[states[0]!.key].label}`
          : ` · approvals: ${states.map((s) => `${s.n} ${STATE[s.key].label}`).join(', ')}`)

  return (
    <Group
      kind={2}
      summary={summary}
      shown={[
        ...shown.filter(inView).map(card),
        ...(more.length > 0
          ? [
              <details key="rest" className="rest">
                <summary className="show-more">
                  <span className="closed">
                    {`Show ${count(more.length, 'more deployment')}${unchecked > 0 ? ` (${unchecked} with a file not checked)` : ''}`}
                  </span>
                  <span className="opened">Show fewer deployments</span>
                </summary>
                <div className="record-grid wide">{more.map(card)}</div>
              </details>,
            ]
          : []),
      ]}
      folded={folded.map(card)}
      onShowFolded={() => onShowMore(folded.flatMap((g) => g.records))}
    />
  )
}

/**
 * One deployment of provider code and the providers it is approved for. The code, its
 * file and its review are said once; each provider is a record of its own, which can be
 * retired or revoked alone, so each has a row with its own state.
 */
export function CodeCard({
  records,
  head,
  checks,
  manifest,
  tx,
  at,
  addr,
  onShowMore,
}: CodeProps) {
  const states = countStates(records, head)
  const has = (k: StateKey) => states.some((s) => s.key === k)
  const live = has('in-force') || has('timelock')
  const tone = has('compromised') ? 'bad' : live ? 'ok' : has('revoked') ? 'bad' : ''

  // Each record names its own copy of the file. When every check ended the same way the
  // card says so once; when they differ, each row that did not match says it.
  const outcome = (r: ChainRecord) => {
    const c = checks[r.id]
    return !r.info ? 'no-file' : typeof c === 'object' ? c.status : undefined
  }
  const differ = new Set(records.map(outcome).filter((o) => o !== undefined)).size > 1
  const sample = (['match', 'mismatch', 'error', 'unpinned', 'no-file'] as const).map((o) => records.find((r) => outcome(r) === o)).find((r) => r) ?? records[0]!
  const check = checks[sample.id]
  const badFile = (r: ChainRecord) => differ && outcome(r) !== undefined && outcome(r) !== 'match'
  const notListed = (r: ChainRecord) => isUnlisted(r, head, manifest)

  const version = records[0]!.info?.version
  // Said on the card only when it is every record's; else each row says its own, so no
  // provider is credited with a review its record does not name.
  const review = records[0]!.info?.reviewURI
  const oneReview = records.every((r) => r.info?.reviewURI === review)
  // A file that could not be checked says little about a retired or revoked record: only
  // one that differs brings it out from behind the toggle.
  const retired = new Set(foldRecords(records, head).folded)
  const { front, more } = splitProviders(records, head, (r) => (badFile(r) && (!retired.has(r) || outcome(r) === 'mismatch')) || notListed(r))
  const past = foldRecords(more, head).folded.length
  const row = (r: ChainRecord) => {
    const st = stateOf(r, head)
    const provider = providerOf(r.scope)
    const own = checks[r.id]
    const ownReview = oneReview ? undefined : r.info?.reviewURI
    return (
      <li key={r.id}>
        <details className="record">
          <summary>
            <span className="who">{provider ? addr(provider) : <span className="muted">unknown provider (scope hash {short(r.scopeHash)})</span>}</span>
            <span className="muted small">
              {st.key === 'in-force' ? null : <Badge tone={STATE[st.key].tone}>{STATE[st.key].label}</Badge>} {WHEN[st.key]} {at(st.block)}
            </span>
          </summary>
          <RecordFacts r={r} listed={manifest.get(r.id)} tx={tx} at={at} />
          {badFile(r) && typeof own === 'object' && own.status === 'mismatch' ? <FileView kind={r.kind} check={own} /> : null}
        </details>
        {badFile(r) || notListed(r) || ownReview || r.info?.version !== version ? (
          <ul className="row-checks">
            {badFile(r) ? <CheckBadge check={own} hasInfo={!!r.info} /> : null}
            {notListed(r) ? <NotListed /> : null}
            {ownReview ? <Reviewed uri={ownReview} /> : null}
            {r.info && r.info.version !== version ? <li className="muted">Published as {r.info.version}</li> : null}
          </ul>
        ) : null}
      </li>
    )
  }

  return (
    <div className={`record-card state-${tone}`}>
      <div className="record-top">
        <strong className="version mono">{version ?? short(sample.digest)}</strong>
        <span className="badges">
          {states.map((s) => (
            <Badge key={s.key} tone={STATE[s.key].tone}>
              {states.length > 1 ? `${s.n} ` : ''}
              {STATE[s.key].label}
            </Badge>
          ))}
        </span>
      </div>
      <ul className="record-checks">
        {differ ? null : <CheckBadge check={check} hasInfo={!!sample.info} />}
        {oneReview && review ? <Reviewed uri={review} /> : null}
      </ul>
      <div className="kicker">
        {records.length} provider{records.length === 1 ? '' : 's'}
      </div>
      <ul className="providers">{front.map(row)}</ul>
      {more.length > 0 ? (
        // <details> rather than a state: the browser's find-in-page looks inside a closed
        // one and opens it, so a provider's address is found either way.
        <details className="rest" onToggle={(e) => e.currentTarget.open && onShowMore(more)}>
          <summary className="show-more">
            <span className="closed">
              Show {more.length} {past === more.length ? 'retired or revoked' : `more${past > 0 ? ` (${past} retired or revoked)` : ''}`}
            </span>
            <span className="opened">Show fewer</span>
          </summary>
          <ul className="providers">{more.map(row)}</ul>
        </details>
      ) : null}
      {typeof check === 'object' && (check.status === 'match' || check.status === 'mismatch') ? (
        <details className="record">
          <summary className="muted small">The deployment’s file</summary>
          <FileView kind={sample.kind} check={check} />
        </details>
      ) : null}
    </div>
  )
}

/** What the chain and the repository say of one record. */
function RecordFacts({
  r,
  listed,
  tx,
  at,
}: {
  r: ChainRecord
  listed: ManifestRecord | undefined
  tx: (h: Hex) => React.ReactNode
  at: (b: bigint) => React.ReactNode
}) {
  return (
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
      <dd>{at(r.eff)}</dd>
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
  )
}

function Reviewed({ uri }: { uri: string }) {
  return (
    <li>
      <Mark tone="ok">
        Reviewed in <a {...NEW_TAB} href={uri}>{reviewLabel(uri)}</a>
      </Mark>
    </li>
  )
}

function NotListed() {
  return (
    <li title="Records are published only from a merged pull request, which lists them in records.json.">
      <Mark tone="bad">Not in records.json</Mark>
    </li>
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

/** The card's line about its published file, only when there is something to say. */
function CheckBadge({ check, hasInfo }: { check: ContentCheck | 'checking' | undefined; hasInfo: boolean }) {
  if (!hasInfo)
    return (
      <li>
        <Mark tone="warn">No published file</Mark>
      </li>
    )
  if (!check || check === 'checking' || check.status === 'match') return null
  switch (check.status) {
    case 'mismatch':
      return (
        <li title={`Its SHA-256 here is ${check.computed}.`}>
          <Mark tone="bad">File differs from what was approved</Mark>
        </li>
      )
    case 'unpinned':
      return (
        <li title="Its link does not name a commit, so the file could change; it is not checked.">
          <Mark tone="warn">File not checked: not at a commit</Mark>
        </li>
      )
    case 'error':
      return (
        <li title={check.message}>
          <Mark tone="warn">File not checked: could not fetch it</Mark>
        </li>
      )
  }
}

function FileView({ kind, check }: { kind: number; check: Extract<ContentCheck, { status: 'match' | 'mismatch' }> }) {
  const text = check.text
  let summary: React.ReactNode = null
  try {
    if (isCodeKind(kind)) {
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
    } else if (isOSKind(kind)) {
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
      {check.status === 'match' ? (
        <p className="small file-check" title="The chain stores only a hash of this file. Your browser fetched the file from the commit it names and hashed it: the same hash means this is the file that was approved.">
          <Mark tone="ok">This file matches what was approved on chain, checked by your browser.</Mark>
        </p>
      ) : (
        <p className="small file-check">
          <Mark tone="bad">This file does not match what was approved on chain: its hash here is {check.computed}.</Mark>
        </p>
      )}
      <div className="muted" style={{ fontSize: 13, margin: '4px 0' }}>{isOSKind(kind) ? 'Measurements' : 'Images'}</div>
      {summary}
      <details style={{ marginTop: 8 }}>
        <summary className="muted">original, as hashed</summary>
        <pre className="file">{text}</pre>
      </details>
    </div>
  )
}

function Unpublished({ rows }: { rows: ManifestRecord[] }) {
  const providers = rows.some((m) => m.provider)
  return (
    <>
      <h2>Listed, not on chain yet</h2>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th>Version</th>
              {providers ? <th>Provider</th> : null}
              <th>Digest</th>
              <th>File</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((m) => (
              <tr key={m.id}>
                <td>{kindLabel(m.kind)}</td>
                <td>{m.version}</td>
                {providers ? <td className="mono" title={m.provider ?? undefined}>{m.provider ? shortAddress(m.provider) : ''}</td> : null}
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

function detail(a: Activity, at: (b: bigint) => React.ReactNode): React.ReactNode {
  const g = a.args
  const s = (v: unknown) => String(v)
  const who = (v: unknown) => (v === ZERO ? 'none' : s(v))
  switch (a.name) {
    case 'Published':
      return <>in force from {at(g.eff as bigint)}</>
    case 'Retired':
      return <>at {at(g.ret as bigint)}</>
    case 'Revoked':
      return <>at {at(g.rev as bigint)}: {s(g.reason)}</>
    case 'CompromiseMarked':
      return <>from {at(g.compromisedFrom as bigint)}: {s(g.reason)}</>
    case 'TimelockChanged':
      return <>{kindLabel(Number(g.kind))}: {s(g.oldValue)} → {s(g.newValue)} blocks, from {at(g.activateAt as bigint)}</>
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

/**
 * A block shown as the time it was produced, its number on hover; a block still to come
 * as an estimate. The number alone until the times are read, or if one cannot be.
 */
function BlockTime({ b, t }: { b: bigint; t: BlockTimes | null }) {
  const n = `block ${b.toString()}`
  const bt = t ? blockTime(t, b) : null
  if (!bt) return <span className="mono">{n}</span>
  const iso = new Date(bt.at * 1000).toISOString()
  return (
    <time className="blk" dateTime={iso} title={bt.estimated ? `${n}, not produced yet: estimated from the average block time` : n}>
      {bt.estimated ? '≈ ' : ''}
      {fmtUTC(iso)}
    </time>
  )
}

/** What kind of holder a role has: a contract (a multisig, say) or one key. */
function KeyKind({ contract, approves }: { contract: boolean; approves?: boolean }) {
  return contract ? (
    <>A contract, such as a multisig: who signs for it decides.</>
  ) : (
    <>
      A single key{approves ? ', so one secret is enough to approve anything' : ''} (
      <a {...NEW_TAB} href={TRUST_MODEL}>
        trust model
      </a>
      ).
    </>
  )
}
