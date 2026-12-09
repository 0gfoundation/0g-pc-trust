import Link from 'next/link'
import { domainOf } from '@/lib/reports'

export function EnvHeader({ env, tab }: { env: string; tab: 'certs' | 'versions' }) {
  return (
    <>
      <div className="crumbs">
        <Link href="/">Home</Link> / {env}
      </div>
      <h1>
        {env} <span className="mono muted" style={{ fontSize: 16, fontWeight: 400 }}>{domainOf(env)}</span>
      </h1>
      <nav className="tabs">
        <Link href={`/${env}/`} className={tab === 'certs' ? 'on' : ''}>
          Certificates
        </Link>
        <Link href={`/${env}/versions/`} className={tab === 'versions' ? 'on' : ''}>
          Approved versions
        </Link>
      </nav>
    </>
  )
}
