import type { Metadata } from 'next'
import { Suspense } from 'react'
import { CheckView } from '@/components/CheckView'
import { Terminal } from '@/components/Terminal'
import { NEW_TAB } from '@/lib/links'
import { checkData } from '@/lib/reports'
import { REPO } from '@/lib/site'

export const metadata: Metadata = { title: 'Check a connection · PC Trust' }

// Files the build writes beside this page (app/skills/…/route.ts, app/check/data.json/route.ts).
// A plain <a> gets no basePath from Next, so it is added here, as next.config does.
const BASE = process.env.PAGES_BASE_PATH || ''
const SKILL_ZIP = `${BASE}/skills/pc-trust-check.zip`
const DATA_JSON = `${BASE}/check/data.json`
/** Anthropic's help on adding a skill to Claude's apps; where the button is moves, so link rather than describe it. */
const CLAUDE_SKILLS_HELP = 'https://support.claude.com/en/articles/12512180-using-skills-in-claude'

export default function CheckPage() {
  return (
    <>
      <header className="page-head">
        <span className="kicker">Check a connection</span>
        <h1>Which machine served my request?</h1>
        <p className="lead">Give the time of a request, and the certificate fingerprint if you have it. You get the machine, the version it ran, and whether that version was approved.</p>
      </header>
      <Suspense>
        <CheckView data={checkData()} />
      </Suspense>
      <section id="assistant">
        <h2>Asking an AI assistant</h2>
        <p>
          The pc-trust-check skill gives this page&apos;s answers in a conversation. Tell the assistant when the request was
          sent, and the fingerprint if you have it: it runs this page&apos;s own lookup over the same data, and links back here.
        </p>
        <div className="split-2">
          <div className="panel">
            <span className="kicker">In Claude&apos;s apps</span>
            <ol className="howto">
              <li>
                Download <a href={SKILL_ZIP} download>pc-trust-check.zip</a>
              </li>
              <li>
                Upload it as a skill, with code execution on (
                <a {...NEW_TAB} href={CLAUDE_SKILLS_HELP}>
                  how
                </a>
                )
              </li>
              <li>Ask, for example: “Did my request to router-api.0g.ai at 08:30 Beijing time yesterday reach the TEE gateway?”</li>
            </ol>
          </div>
          <div className="panel">
            <span className="kicker">In Claude Code</span>
            <p className="muted small">
              Download <a href={SKILL_ZIP} download>pc-trust-check.zip</a>, then:
            </p>
            <Terminal lines={['unzip pc-trust-check.zip -d ~/.claude/skills/']} />
          </div>
        </div>
        <p className="muted small">
          The skill needs Node.js 18 or later. Where the assistant cannot reach this site, attach this build&apos;s{' '}
          <a href={DATA_JSON}>data.json</a> to the conversation. Its source, and how it stays this page&apos;s answer:{' '}
          <a {...NEW_TAB} href={`${REPO}/tree/main/skills`}>
            skills/
          </a>
          .
        </p>
      </section>
    </>
  )
}
