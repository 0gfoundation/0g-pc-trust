import type { Metadata } from 'next'
import Link from 'next/link'
import { environments, REPO } from '@/lib/site'
import './globals.css'

export const metadata: Metadata = {
  title: '0G Verify',
  description: "The 0G Private Computer gateway's certificates, approved versions and verification results: all public, all reproducible.",
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const envs = environments()
  return (
    <html lang="en">
      <body>
        <header className="site">
          <div className="wrap">
            <Link href="/" className="brand">
              <span className="mark" aria-hidden>◆</span> 0G Verify
            </Link>
            <nav>
              <Link href="/check/">Check a connection</Link>
              {envs.map((e) => (
                <Link key={e.name} href={`/${e.name}/`}>{e.name}</Link>
              ))}
              <Link href="/verify/">Verify it yourself</Link>
            </nav>
          </div>
        </header>
        <main className="wrap">{children}</main>
        <footer className="site">
          <div className="wrap">
            <p>
              This site is not a source of trust. Every result it shows comes from the public evidence archive, the
              on-chain registry and the open-source <code>pcverify</code>; anyone can run the same inputs and get the same
              result. <Link href="/verify/">How to verify it yourself</Link>
            </p>
            <p>
              Source: <a href={REPO}>0gfoundation/0g-pc-trust</a>
            </p>
          </div>
        </footer>
      </body>
    </html>
  )
}
