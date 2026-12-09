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
  return { title: `Certificate ${sha.slice(0, 12)} · ${env} · 0G Verify` }
}

export default async function CertPage({ params }: { params: Promise<{ env: string; sha: string }> }) {
  const { env, sha } = await params
  const r = envReport(env)
  const c = r.doc?.certificates.find((x) => x.cert_sha256 === sha)
  if (!c) {
    if (sha === 'none') return <div className="notice info">No results for {env} yet.</div>
    notFound()
  }
  const build = buildInputs()
  const st = STATUS[c.status]
  const [main, ...others] = c.records
  return (
    <>
      <div className="crumbs">
        <Link href="/">Home</Link> / <Link href={`/${env}/`}>{env}</Link> / certificate {short(sha, 12)}
      </div>
      <h1>Certificate {short(sha, 12)}…</h1>

      <div className={`card verdict tone-${st.tone}`}>
        <div className={`status-line tone-${st.tone}`} style={{ margin: 0 }}>
          <StatusIcon tone={st.tone} />
          {st.label}
        </div>
        <p className="say">{headline(c, r.labels)}</p>
      </div>

      <h2>The certificate</h2>
      <div className="card">
        <dl className="kv">
          <dt>Domain</dt>
          <dd className="mono">{c.domain}</dd>
          <dt>Fingerprint (SHA-256)</dt>
          <dd className="mono">{c.cert_sha256}</dd>
          {main ? (
            <>
              <dt>Valid</dt>
              <dd>
                {fmtUTC(main.not_before)} — {fmtUTC(main.not_after)}
              </dd>
              <dt>Issued</dt>
              <dd>
                {fmtUTC(main.issued)} <span className="muted">(its earliest Certificate Transparency timestamp; approval is judged at this time)</span>
              </dd>
            </>
          ) : null}
          <dt>Public records</dt>
          <dd>
            <a href={`https://crt.sh/?q=${c.cert_sha256}`}>Certificate Transparency</a>
            {' · '}
            <a href={`${EVIDENCE_REPO}/tree/evidence/evidence/dstack/${c.domain}/${c.cert_sha256}`}>archived evidence</a>
          </dd>
        </dl>
      </div>

      {main ? <RecordSection env={env} r={main} labels={r.labels} /> : <div className="notice bad" style={{ marginTop: 16 }}>The archive holds no evidence for this certificate.</div>}

      {others.length > 0 ? (
        <>
          <h2>Other evidence filed for this certificate ({others.length})</h2>
          <p className="muted">
            A certificate can have more than one hardware report on file. It is verified when one of them passes; the
            others are listed all the same, since anyone can file evidence.
          </p>
          {others.map((o) => (
            <details key={o.quote_sha256} className="faq">
              <summary>
                report <span className="mono">{short(o.quote_sha256, 12)}</span> · {o.outcome}
              </summary>
              <Steps r={o} />
            </details>
          ))}
        </>
      ) : null}

      <h2>Reproduce this result</h2>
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
    { what: 'Code version record', a: r.compose_approval },
    { what: 'OS image record', a: r.os_image_approval },
  ]
    // Only an approval can be undone since; a record never published has nothing to read.
    .filter((x) => x.a?.contract && x.a.outcome === 'approved')
    .map((x) => ({ what: x.what, contract: x.a!.contract!, recordId: x.a!.record_id, chainId: x.a!.chain_id }))
  return (
    <>
      <h2>The machine that holds it</h2>
      <div className="card">
        <dl className="kv">
          <dt>Machine</dt>
          <dd>
            {r.app_id ? (
              <>
                app <span className="mono">{r.app_id}</span>
                <br />
                instance <span className="mono">{r.instance_id}</span>
              </>
            ) : (
              <span className="muted">unknown (the boot log did not verify)</span>
            )}
          </dd>
          <dt>Code version</dt>
          <dd>
            {code || '—'}
            {r.compose_hash ? <div className="mono muted small">compose {r.compose_hash}</div> : null}
          </dd>
          <dt>Approved by</dt>
          <dd>{approvalBasis(r.compose_approval, labelOf(r.compose_approval, labels))}</dd>
          <dt>OS image</dt>
          <dd>{os || '—'}</dd>
          <dt>Approved by</dt>
          <dd>{approvalBasis(r.os_image_approval, labelOf(r.os_image_approval, labels))}</dd>
          {r.timestamp ? (
            <>
              <dt>Report existed by</dt>
              <dd>
                {fmtUTC(r.timestamp)} <span className="muted">(a public Sigstore timestamp taken when it was archived)</span>
              </dd>
            </>
          ) : null}
        </dl>
        <LiveApproval items={live} />
        {live.length > 0 ? (
          <p className="muted small" style={{ marginBottom: 0 }}>
            The “now” rows were just read from {chainInfo(live[0]!.chainId).name} by your browser; the result above was
            reached at the block of the check. Where they differ, the chain wins, and the next check updates the result.
            See <Link href={`/${env}/versions/`}>all approved versions</Link>.
          </p>
        ) : null}
      </div>

      <h2>The seven steps</h2>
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
