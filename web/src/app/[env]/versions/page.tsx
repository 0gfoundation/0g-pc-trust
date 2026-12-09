import type { Metadata } from 'next'
import { EnvHeader } from '@/components/EnvTabs'
import { RegistryView } from '@/components/RegistryView'
import { chainInfo } from '@/lib/chains'
import { environment, environments } from '@/lib/site'

export const dynamicParams = false

export function generateStaticParams() {
  return environments().map((e) => ({ env: e.name }))
}

export async function generateMetadata({ params }: { params: Promise<{ env: string }> }): Promise<Metadata> {
  const { env } = await params
  return { title: `${env} approved versions · 0G Verify` }
}

export default async function VersionsPage({ params }: { params: Promise<{ env: string }> }) {
  const { env } = await params
  const e = environment(env)
  return (
    <>
      <EnvHeader env={env} tab="versions" />
      <RegistryView env={e} chain={chainInfo(e.chainId)} />
    </>
  )
}
