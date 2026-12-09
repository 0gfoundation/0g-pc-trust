import type { Metadata } from 'next'
import { InternalBanner } from '@/components/InternalBanner'
import { isInternal } from '@/lib/visibility'

export async function generateMetadata({ params }: { params: Promise<{ env: string }> }): Promise<Metadata> {
  const { env } = await params
  return isInternal(env) ? { robots: { index: false, follow: false } } : {}
}

export default async function EnvLayout({ children, params }: { children: React.ReactNode; params: Promise<{ env: string }> }) {
  const { env } = await params
  return (
    <>
      {isInternal(env) ? <InternalBanner env={env} /> : null}
      {children}
    </>
  )
}
