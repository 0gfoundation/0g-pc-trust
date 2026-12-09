import type { Metadata } from 'next'
import { GeistMono } from 'geist/font/mono'
import { GeistPixelCircle } from 'geist/font/pixel/circle'
import { GeistSans } from 'geist/font/sans'
import { ArrowUpRight } from 'lucide-react'
import Link from 'next/link'
import { Suspense } from 'react'
import { EnvSwitch, EnvSync, InternalFlag } from '@/components/Internal'
import { InternalBanner } from '@/components/InternalBanner'
import { NEW_TAB, PC } from '@/lib/links'
import { environments, REPO } from '@/lib/site'
import { envBootScript, envCSS, isInternal } from '@/lib/visibility'
import './globals.css'

export const metadata: Metadata = {
  title: 'PC Trust',
  description: "The 0G Private Computer gateway's certificates, approved versions and verification results: all public, all reproducible.",
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const names = environments().map((e) => e.name)
  // What a browser that has not switched sees: the first public environment (mainnet).
  const fallback = names.find((n) => !isInternal(n)) ?? names[0] ?? ''
  return (
    <html
      lang="en"
      className={`${GeistSans.variable} ${GeistMono.variable} ${GeistPixelCircle.variable}`}
      data-env={fallback}
      suppressHydrationWarning
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: envBootScript(names, fallback) }} />
        <style dangerouslySetInnerHTML={{ __html: envCSS(names) }} />
      </head>
      <body>
        <InternalFlag />
        <Suspense fallback={null}>
          <EnvSync envs={names} fallback={fallback} />
        </Suspense>
        <header className="site">
          <div className="wrap">
            <Link href="/" className="brand">
              <span className="logo" aria-hidden>
                0G
              </span>
              PC Trust
            </Link>
            <nav>
              <Link href="/certificates/">Certificates</Link>
              <Link href="/versions/">Approved versions</Link>
              <Link href="/check/">Check a connection</Link>
              <Link href="/verify/">Verify</Link>
            </nav>
            <EnvSwitch envs={names} />
            <a {...NEW_TAB} className="button small" href={PC}>
              Private Computer <ArrowUpRight size={14} aria-hidden />
            </a>
          </div>
        </header>
        <main className="wrap">
          {names.filter(isInternal).map((n) => (
            <InternalBanner key={n} env={n} selected />
          ))}
          {children}
        </main>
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
              <a {...NEW_TAB} href={`${PC}/trusted-privacy`}>Why this is private</a>
              <Link href="/verify/">Verify it yourself</Link>
              <a {...NEW_TAB} href={REPO}>Source</a>
            </nav>
          </div>
        </footer>
      </body>
    </html>
  )
}
