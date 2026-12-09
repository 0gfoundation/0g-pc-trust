import type { Metadata } from 'next'
import { InternalToggle } from '@/components/Internal'
import { isInternal } from '@/lib/visibility'

export async function generateMetadata({ params }: { params: Promise<{ env: string }> }): Promise<Metadata> {
  const { env } = await params
  return isInternal(env) ? { robots: { index: false, follow: false } } : {}
}

export default async function EnvLayout({ children, params }: { children: React.ReactNode; params: Promise<{ env: string }> }) {
  const { env } = await params
  return (
    <>
      {isInternal(env) ? (
        <div className="internal-banner" role="note">
          <span className="tag">internal</span>
          <span>
            <strong>Test environment.</strong> Not linked from the public site. Its results say nothing about the service
            users reach.
          </span>
          <InternalToggle />
        </div>
      ) : null}
      {children}
    </>
  )
}
