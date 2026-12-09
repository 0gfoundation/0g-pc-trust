import type { Metadata } from 'next'
import { EnvHeader } from '@/components/EnvTabs'
import { RegistrySkeleton, RegistryView } from '@/components/RegistryView'
import { WhenSelected } from '@/components/Internal'
import { EnvBlock } from '@/components/ui'
import { chainInfo } from '@/lib/chains'
import { environments } from '@/lib/site'
import { isInternal } from '@/lib/visibility'

export const metadata: Metadata = { title: 'Approved versions · PC Trust' }

// One block per environment. Each reads its chain in the browser, so only the selected
// one is mounted: hiding the others with CSS alone would still send their RPC calls.
export default function VersionsPage() {
  const envs = environments()
  const fallback = envs.find((e) => !isInternal(e.name))?.name ?? envs[0]?.name ?? ''
  return (
    <>
      {envs.map((e) => (
        <EnvBlock key={e.name} env={e.name}>
          <EnvHeader env={e.name} tab="versions" />
          <WhenSelected env={e.name} fallback={fallback} placeholder={<RegistrySkeleton />}>
            <RegistryView env={e} chain={chainInfo(e.chainId)} />
          </WhenSelected>
        </EnvBlock>
      ))}
    </>
  )
}
