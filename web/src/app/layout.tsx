import type { Metadata } from 'next'
import { GeistMono } from 'geist/font/mono'
import { GeistPixelCircle } from 'geist/font/pixel/circle'
import { GeistSans } from 'geist/font/sans'
import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { PC } from '@/lib/links'
import { environments, REPO } from '@/lib/site'
import './globals.css'

export const metadata: Metadata = {
  title: 'PC Trust',
  description: "The 0G Private Computer gateway's certificates, approved versions and verification results: all public, all reproducible.",
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const envs = environments()
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable} ${GeistPixelCircle.variable}`}>
      <body>
        <header className="site">
          <div className="wrap">
            <Link href="/" className="brand">
              <span className="logo" aria-hidden>
                0G
              </span>
              PC Trust
            </Link>
            <nav>
              {envs.map((e) => (
                <Link key={e.name} href={`/${e.name}/`}>
                  {e.name[0]!.toUpperCase() + e.name.slice(1)}
                </Link>
              ))}
              <Link href="/check/">Check a connection</Link>
              <Link href="/verify/">Verify</Link>
            </nav>
            <a className="button small" href={PC}>
              Private Computer <ArrowUpRight size={14} aria-hidden />
            </a>
          </div>
        </header>
        <main className="wrap">{children}</main>
        <footer className="site">
          <div className="wrap">
            <div className="brand">
              <span className="logo" aria-hidden>
                0G
              </span>
              PC Trust
            </div>
            <p>
              Not a source of trust: every result here comes from the public evidence archive, the on-chain registry and the
              open-source <code>pcverify</code>, and anyone can rerun it.
            </p>
            <nav>
              <a href={`${PC}/trusted-privacy`}>Why this is private</a>
              <Link href="/verify/">Verify it yourself</Link>
              <a href={REPO}>Source</a>
            </nav>
          </div>
        </footer>
      </body>
    </html>
  )
}
