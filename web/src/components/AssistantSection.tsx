import { Terminal } from './Terminal'
import { NEW_TAB } from '@/lib/links'
import { REPO } from '@/lib/site'

/** Anthropic's help on adding a skill to Claude's apps; where the button is moves, so link rather than describe it. */
const CLAUDE_SKILLS_HELP = 'https://support.claude.com/en/articles/12512180-use-skills-in-claude'

/**
 * /check/'s "Asking an AI assistant": how to get the pc-trust-check skill. `base` is the
 * site's basePath: the files linked are ones the build writes beside the pages
 * (app/skills/…/route.ts, app/check/data.json/route.ts), and a plain <a> gets no
 * basePath from Next.
 */
export function AssistantSection({ base }: { base: string }) {
  const zip = `${base}/skills/pc-trust-check.zip`
  return (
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
              Download <a href={zip} download>pc-trust-check.zip</a>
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
            Download <a href={zip} download>pc-trust-check.zip</a>, then:
          </p>
          <Terminal lines={['unzip pc-trust-check.zip -d ~/.claude/skills/']} />
        </div>
      </div>
      <p className="muted small">
        The skill needs Node.js 18 or later. Where the assistant cannot reach this site, attach this build&apos;s{' '}
        <a href={`${base}/check/data.json`} download>
          data.json
        </a>{' '}
        to the conversation. Its source, and how it stays this page&apos;s answer:{' '}
        <a {...NEW_TAB} href={`${REPO}/tree/main/skills`}>
          skills/
        </a>
        .
      </p>
    </section>
  )
}
