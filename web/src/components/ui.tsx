import { Ban, CircleAlert, CircleCheck, CircleDashed, CircleX } from 'lucide-react'
import { EVIDENCE_REPO, NEW_TAB, PCVERIFY_REPO } from '@/lib/links'
import type { BuildInputs } from '@/lib/reports'
import { fmtUTC, short, type ReportDocument, type Tone } from '@/lib/verdict'

export function Badge({ tone, children }: { tone?: Tone | string; children: React.ReactNode }) {
  return <span className={`badge ${tone ?? ''}`}>{children}</span>
}

const ICON = { ok: CircleCheck, warn: CircleAlert, bad: CircleX, off: Ban, '': CircleDashed }

/** A result as an icon: check, alert, cross, struck out for revoked, or dashed for nothing yet. */
export function StatusIcon({ tone, size = 18 }: { tone: Tone; size?: number }) {
  const I = ICON[tone]
  return <I className={`status-icon tone-${tone}`} size={size} strokeWidth={2} aria-hidden />
}

/** The small all-caps label above a value, as PC uses it. */
export function Kicker({ children }: { children: React.ReactNode }) {
  return <span className="kicker">{children}</span>
}

/** Which pcverify reached the reports, from which evidence, and when. */
export function ReportInputs({ doc, build }: { doc: ReportDocument | null; build: BuildInputs | null }) {
  if (!doc) return null
  const rev = doc.pcverify.revision || build?.pcverify_commit
  return (
    <div className="inputs">
      <span>
        <Kicker>Checked</Kicker> {fmtUTC(doc.generated_at)}
      </span>
      <span>
        <Kicker>Verifier</Kicker>{' '}
        {rev ? <a {...NEW_TAB} href={`${PCVERIFY_REPO}/tree/${rev}/client/cmd/pcverify`} className="mono">pcverify@{short(rev, 10)}</a> : doc.pcverify.version}
        {doc.pcverify.modified ? ' (modified tree)' : ''}
      </span>
      {build ? (
        <span>
          <Kicker>Evidence</Kicker>{' '}
          <a {...NEW_TAB} href={`${EVIDENCE_REPO}/tree/${build.evidence_commit}/evidence/dstack/${doc.domain}`} className="mono">
            0g-pc-records@{short(build.evidence_commit, 10)}
          </a>
        </span>
      ) : null}
      {build?.run_url ? (
        <span>
          <Kicker>Run</Kicker> <a {...NEW_TAB} href={build.run_url}>GitHub Actions</a>
        </span>
      ) : null}
    </div>
  )
}

/**
 * Content for one environment, shown only while that environment is selected (html
 * data-env, set before paint; see lib/visibility.ts). Pages without an environment in
 * their URL render one block per environment.
 */
export function EnvBlock({ env, children }: { env: string; children: React.ReactNode }) {
  return <div data-env-block={env}>{children}</div>
}
