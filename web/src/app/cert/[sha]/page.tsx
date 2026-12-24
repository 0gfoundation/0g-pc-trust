import type { Metadata } from 'next'
import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { EnvPin } from '@/components/EnvPin'
import { LiveApproval } from '@/components/LiveApproval'
import { OpenOnHash } from '@/components/OpenOnHash'
import { Terminal } from '@/components/Terminal'
import { chainValues, TrustChain } from '@/components/TrustChain'
import { Badge, Kicker, ReportInputs, StatusIcon } from '@/components/ui'
import { chainInfo } from '@/lib/chains'
import { NEW_TAB } from '@/lib/links'
import { buildInputs, EVIDENCE_REPO, envReport, PCVERIFY_REPO } from '@/lib/reports'
import { environments } from '@/lib/site'
import { isInternal } from '@/lib/visibility'
import {
  CHAIN,
  codeLabel,
  fmtUTC,
  headline,
  osLabel,
  resultOf,
  short,
  STEP_OUTCOME,
  STEPS,
  type Approval,
  type RecordReport,
  type RevocationReport,
  type Tone,
} from '@/lib/verdict'

export const dynamicParams = false

// One page per certificate in the reports, across environments: a certificate belongs to
// one domain, so its fingerprint alone names the environment. A dynamic segment with no
// pages fails a static export, so a build without reports gets one placeholder.
export function generateStaticParams() {
  const out = environments().flatMap((e) => envReport(e.name).certs.map((c) => ({ sha: c.sha })))
  return out.length ? out : [{ sha: 'none' }]
}

/** The environment whose report holds this certificate. */
function envOf(sha: string): string | undefined {
  return environments().find((e) => envReport(e.name).certs.some((c) => c.sha === sha))?.name
}

export async function generateMetadata({ params }: { params: Promise<{ sha: string }> }): Promise<Metadata> {
  const { sha } = await params
  const env = envOf(sha)
  return {
    title: `Certificate ${sha.slice(0, 12)}${env ? ` · ${env}` : ''} · PC Trust`,
    ...(env && isInternal(env) ? { robots: { index: false, follow: false } } : {}),
  }
}

export default async function CertPage({ params }: { params: Promise<{ sha: string }> }) {
  const { sha } = await params
  const env = envOf(sha)
  if (!env) {
    if (sha === 'none') return <div className="notice info">No results yet: this build of the site carries no reports.</div>
    notFound()
  }
  const r = envReport(env)
  const c = r.doc!.certificates.find((x) => x.cert_sha256 === sha)!
  const build = buildInputs()
  const st = resultOf(c.status, c.revocation?.state === 'revoked', c.revocation?.reason, c.leaked_with)
  const [main, ...others] = c.records
  const code = codeLabel(main ?? null, r.labels)
  const os = osLabel(main ?? null, r.labels)
  return (
    <>
      <EnvPin env={env} />
      <div className="crumbs">
        <Link href="/">Home</Link> / <Link href="/certificates/">Certificates</Link> / certificate
      </div>

      <section className={`verdict-hero tone-${st.tone}`}>
        <StatusIcon tone={st.tone} size={56} />
        <div>
          <Kicker>
            {env} · {c.domain}
          </Kicker>
          <h1>{st.label}</h1>
          <p className="lead">{headline(c, r.labels)}</p>
          <span className="mono muted small fp">{c.cert_sha256}</span>
        </div>
      </section>

      {main ? (
        <>
          <div className="panel">
            <TrustChain record={main} values={chainValues(main, sha, code, os)} certPath="" />
          </div>
          <Facts env={env} r={main} code={code} os={os} sha={sha} domain={c.domain} revocation={c.revocation} />
          <h2>The six steps</h2>
          <Steps r={main} />
          <OpenOnHash />
        </>
      ) : (
        <div className="notice bad">The archive holds no evidence for this certificate.</div>
      )}

      {others.length > 0 ? (
        <>
          <h2>Other evidence filed ({others.length})</h2>
          <p className="muted small">A certificate is verified when one of its reports passes; anyone can file more, so all are listed.</p>
          {others.map((o) => (
            <details key={o.quote_sha256} className="fold">
              <summary>
                report <span className="mono">{short(o.quote_sha256, 12)}</span> · {o.outcome}
              </summary>
              <Steps r={o} />
            </details>
          ))}
        </>
      ) : null}

      <section className="panel split">
        <div>
          <h2>Reproduce this result</h2>
          <p className="muted">Same evidence, same verifier, same answer.</p>
          <ReportInputs doc={r.doc} build={build} />
        </div>
        <Terminal
          lines={[
            `git clone --depth 1 --branch evidence ${EVIDENCE_REPO}`,
            `git clone ${PCVERIFY_REPO} && cd 0g-pc-e2ee/client/cmd/pcverify${r.doc?.pcverify.revision ? ` && git checkout ${short(r.doc.pcverify.revision, 12)}` : ''}`,
            'go build -o pcverify .',
            `./pcverify cert -domain ${c.domain} -archive ../../../../0g-pc-records ${c.cert_sha256}`,
          ]}
        />
      </section>
    </>
  )
}

function Facts({
  env,
  r,
  code,
  os,
  sha,
  domain,
  revocation,
}: {
  env: string
  r: RecordReport
  code: string
  os: string
  sha: string
  domain: string
  revocation?: RevocationReport
}) {
  const rv = revocationShort(revocation)
  const live = [
    { what: 'Code version', a: r.compose_approval },
    { what: 'OS image', a: r.os_image_approval },
  ]
    // Only an approval can be undone since; a record never published has nothing to read.
    .filter((x) => x.a?.contract && x.a.outcome === 'approved')
    .map((x) => ({ what: x.what, contract: x.a!.contract!, recordId: x.a!.record_id, chainId: x.a!.chain_id }))
  return (
    <>
      <div className="tiles">
        <Tile k="Issued" v={fmtUTC(r.issued)} sub="first seen in CT; approval is judged here" />
        <Tile k="Expires" v={fmtUTC(r.not_after)} sub={rv?.text} tone={rv?.tone} />
        <Tile k="Machine" v={r.app_id ? `app ${short(r.app_id, 12)}…` : 'unknown'} sub={r.instance_id ? `instance ${short(r.instance_id, 12)}…` : undefined} mono />
        <Tile k="Code version" v={code || '—'} sub={approvalShort(r.compose_approval)} mono tone={tileTone(r.compose_approval)} />
        <Tile k="OS image" v={os || '—'} sub={approvalShort(r.os_image_approval)} mono tone={tileTone(r.os_image_approval)} />
        <Tile k="Hardware report existed by" v={fmtUTC(r.timestamp) || '—'} sub="public Sigstore timestamp" />
      </div>
      {live.length > 0 ? (
        <div className="panel live">
          <Kicker>Still approved now? Read from {chainInfo(live[0]!.chainId).name} by your browser</Kicker>
          <LiveApproval items={live} />
        </div>
      ) : null}
      <div className="records-links">
        <a {...NEW_TAB} href={`https://crt.sh/?q=${sha}`}>
          Certificate Transparency <ArrowUpRight size={13} aria-hidden />
        </a>
        <a {...NEW_TAB} href={`${EVIDENCE_REPO}/tree/evidence/evidence/dstack/${domain}/${sha}`}>
          Archived evidence <ArrowUpRight size={13} aria-hidden />
        </a>
        <Link href="/versions/">Approved versions</Link>
      </div>
    </>
  )
}

/** What the CA's revocation list says of the certificate, for a tile. */
function revocationShort(rv: RevocationReport | undefined): { text: string; tone: Tone } | null {
  switch (rv?.state) {
    case 'revoked':
      return { text: `Revoked by its CA ${fmtUTC(rv.revoked_at)}${rv.reason ? ` (${rv.reason})` : ''}${rv.reported_by ? `, as ${rv.reported_by} reports` : rv.recorded ? ', as this site has published before' : ''}`, tone: 'bad' }
    case 'not_revoked':
      return { text: `Not revoked: its CA's list of ${fmtUTC(rv.this_update)}${rv.recorded ? `, read ${fmtUTC(rv.read_at)}; it could not be read since` : ''}`, tone: 'ok' }
    case 'expired':
      return { text: 'CAs drop expired certificates from their revocation lists', tone: '' }
    case 'unknown':
    case 'not_checked':
      return { text: `Whether its CA has revoked it was not determined: ${rv.detail}`, tone: 'warn' }
  }
  return null
}

function approvalShort(a: Approval | undefined): string {
  if (!a) return 'Interim rule: matches a published release'
  const where = `${a.env} registry ${short(a.contract ?? '', 6)}…`
  const back = a.backfilled ? ' (backfilled record)' : ''
  if (a.outcome === 'unknown') return `Could not read the ${where}`
  return `${a.outcome === 'approved' ? 'Approved' : 'Not approved'} in the ${where}${back}`
}

const tileTone = (a: Approval | undefined) => (a ? STEP_OUTCOME[a.outcome === 'approved' ? 'pass' : a.outcome === 'rejected' ? 'fail' : 'incomplete'].tone : '')

function Tile({ k, v, sub, mono, tone }: { k: string; v: string; sub?: string; mono?: boolean; tone?: string }) {
  return (
    <div className={`tile${tone ? ` tone-${tone}` : ''}`}>
      <span className="kicker">{k}</span>
      <span className={`v${mono ? ' mono' : ''}`}>{v}</span>
      {sub ? <span className="sub">{sub}</span> : null}
    </div>
  )
}

/** The record's steps, grouped under the links of the trust chain above them, in its order. */
function Steps({ r }: { r: RecordReport }) {
  const groups = CHAIN.map((l) => ({ key: l.key, title: l.title, steps: r.steps.filter((s) => l.steps.includes(s.step)) }))
  // A step this site does not place in a link (a newer pcverify than it knows) is still shown.
  const placed = new Set(CHAIN.flatMap((l) => l.steps))
  const rest = r.steps.filter((s) => !placed.has(s.step))
  if (rest.length > 0) groups.push({ key: 'other', title: 'Other steps', steps: rest })
  return (
    <div className="step-groups">
      {groups
        .filter((g) => g.steps.length > 0)
        .map((g) => (
          <section key={g.key} aria-label={g.title}>
            <Kicker>{g.title}</Kicker>
            <ol className="steps">
              {g.steps.map((s) => {
                const o = STEP_OUTCOME[s.outcome]
                const plain = STEPS.find((p) => p.step === s.step)
                return (
                  <li key={s.step} className={`tone-${o.tone}`}>
                    <details data-link={g.key}>
                      <summary>
                        <StatusIcon tone={o.tone} />
                        <span className="n mono">{s.step}</span>
                        <strong>{plain?.title ?? s.title}</strong>
                        <Badge tone={o.tone}>{o.label}</Badge>
                      </summary>
                      {plain ? <p>{plain.what}</p> : null}
                      <code className="detail">{s.detail}</code>
                    </details>
                  </li>
                )
              })}
            </ol>
          </section>
        ))}
    </div>
  )
}
