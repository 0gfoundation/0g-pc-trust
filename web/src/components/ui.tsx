import { EVIDENCE_REPO, PCVERIFY_REPO } from '@/lib/links'
import type { BuildInputs } from '@/lib/reports'
import { fmtUTC, short, type ReportDocument, type Tone } from '@/lib/verdict'

export function Badge({ tone, children }: { tone?: Tone | string; children: React.ReactNode }) {
  return <span className={`badge ${tone ?? ''}`}>{children}</span>
}

const ICON: Record<string, string> = { ok: '✓', warn: '!', bad: '✕', '': '·' }

export function StatusIcon({ tone }: { tone: Tone }) {
  return (
    <span className={`icon tone-${tone}`} aria-hidden>
      {ICON[tone]}
    </span>
  )
}

/** Which pcverify reached the reports, from which evidence, and when. */
export function ReportInputs({ doc, build }: { doc: ReportDocument | null; build: BuildInputs | null }) {
  if (!doc) return null
  const rev = doc.pcverify.revision || build?.pcverify_commit
  return (
    <dl className="kv small">
      <dt>核对时间</dt>
      <dd>{fmtUTC(doc.generated_at)}</dd>
      <dt>核对工具</dt>
      <dd>
        pcverify{' '}
        {rev ? <a href={`${PCVERIFY_REPO}/tree/${rev}/client/cmd/pcverify`} className="mono">{short(rev, 10)}</a> : doc.pcverify.version}
        {doc.pcverify.modified ? '（本地改动过的构建）' : ''}，{doc.pcverify.go}
      </dd>
      {build ? (
        <>
          <dt>证据存档</dt>
          <dd>
            <a href={`${EVIDENCE_REPO}/tree/${build.evidence_commit}/evidence/dstack/${doc.domain}`} className="mono">
              0g-pc-records@{short(build.evidence_commit, 10)}
            </a>
            {build.evidence_committed_at ? <span className="muted">（{fmtUTC(build.evidence_committed_at)}）</span> : null}
          </dd>
          {build.run_url ? (
            <>
              <dt>运行记录</dt>
              <dd>
                <a href={build.run_url}>GitHub Actions</a>
              </dd>
            </>
          ) : null}
        </>
      ) : null}
    </dl>
  )
}
