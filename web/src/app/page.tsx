import Link from 'next/link'
import { chainInfo } from '@/lib/chains'
import { environments } from '@/lib/site'

export default function Home() {
  const envs = environments()
  return (
    <>
      <h1>PC Trust Registry</h1>
      <p className="lead">
        The registry contract lists what a 0G Private Computer gateway may run: the guest OS images and the gateway
        composes that were reviewed and approved. Each environment has its own contract. Its records are read here from
        the chain, and each record&apos;s published file is hashed in your browser and compared with the digest on chain.
      </p>
      <div className="cards">
        {envs.map((e) => {
          const chain = chainInfo(e.chainId)
          const current = e.deployments.at(-1)
          return (
            <div className="card" key={e.name}>
              <h2 style={{ marginTop: 0 }}>
                <Link href={`/${e.name}/`}>{e.name}</Link>
              </h2>
              <dl className="kv">
                <dt>Chain</dt>
                <dd>{chain.name} ({e.chainId})</dd>
                <dt>Contract</dt>
                <dd>{current ? <code>{current.address}</code> : <span className="muted">not deployed yet</span>}</dd>
                <dt>Listed</dt>
                <dd>{e.manifest ? `${e.manifest.length} records in records.json` : <span className="muted">no records.json</span>}</dd>
              </dl>
            </div>
          )
        })}
      </div>
    </>
  )
}
