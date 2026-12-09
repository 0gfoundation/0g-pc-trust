import { InternalToggle } from './Internal'
import { EnvBlock } from './ui'

/** The test-environment note. With `selected`, it shows only while env is the one selected. */
export function InternalBanner({ env, selected }: { env: string; selected?: boolean }) {
  const note = (
    <div className="internal-banner" role="note">
      <span className="tag">internal</span>
      <span>
        <strong>Test environment ({env}).</strong> Not linked from the public site. Its results say nothing about the service
        users reach.
      </span>
      <InternalToggle />
    </div>
  )
  return selected ? <EnvBlock env={env}>{note}</EnvBlock> : note
}
