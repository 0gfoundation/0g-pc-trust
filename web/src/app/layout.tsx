import type { Metadata } from 'next'
import { GeistMono } from 'geist/font/mono'
import { GeistPixelCircle } from 'geist/font/pixel/circle'
import { GeistSans } from 'geist/font/sans'
import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { InternalFlag, InternalNavLinks } from '@/components/Internal'
import { PC } from '@/lib/links'
import { environments, REPO } from '@/lib/site'
import { isInternal } from '@/lib/visibility'
import './globals.css'

export const metadata: Metadata = {
  title: 'PC Trust',
  description: "The 0G Private Computer gateway's certificates, approved versions and verification results: all public, all reproducible.",
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const names = environments().map((e) => e.name)
  const shown = names.filter((n) => !isInternal(n))
  const internal = names.filter(isInternal)
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable} ${GeistPixelCircle.variable}`}>
      <body>
        <InternalFlag />
        <header className="site">
          <div className="wrap">
            <Link href="/" className="brand">
              <span className="logo" aria-hidden>
                0G
              </span>
              PC Trust
            </Link>
            <nav>
              {shown.map((n) => (
                <Link key={n} href={`/${n}/`}>
                  {n[0]!.toUpperCase() + n.slice(1)}
                </Link>
              ))}
              <InternalNavLinks envs={internal} />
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
