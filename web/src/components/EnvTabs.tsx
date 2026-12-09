import Link from 'next/link'
import { domainOf } from '@/lib/reports'
import { environment } from '@/lib/site'

/** An environment's title, what decides its approvals, and its two tabs. */
export function EnvHeader({ env, tab }: { env: string; tab: 'certs' | 'versions' }) {
  const registry = environment(env).deployments.length > 0
  return (
    <header className="page-head">
      <div className="crumbs">
        <Link href="/">Home</Link> / {env}
      </div>
      <div className="env-title">
        <div>
          <span className="kicker">Environment</span>
          <h1>
            {env[0]!.toUpperCase() + env.slice(1)} <span className="mono domain">{domainOf(env)}</span>
          </h1>
        </div>
        <span className="chip">{registry ? 'Approved by the on-chain registry' : 'Interim rule: published releases'}</span>
      </div>
      <nav className="seg-tabs">
        <Link href={`/${env}/`} className={tab === 'certs' ? 'on' : ''}>
          Certificates
        </Link>
        <Link href={`/${env}/versions/`} className={tab === 'versions' ? 'on' : ''}>
          Approved versions
        </Link>
      </nav>
    </header>
  )
}
