import type { Metadata } from 'next'
import Link from 'next/link'
import { environments, REPO } from '@/lib/site'
import './globals.css'

export const metadata: Metadata = {
  title: 'PC Trust Registry',
  description: "What the 0G Private Computer's registry contract approves, checked in your browser against the chain and the published originals.",
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const envs = environments()
  return (
    <html lang="en">
      <body>
        <header className="site">
          <div className="wrap">
            <Link href="/" className="title">PC Trust Registry</Link>
            <nav>
              {envs.map((e) => (
                <Link key={e.name} href={`/${e.name}/`}>{e.name}</Link>
              ))}
            </nav>
          </div>
        </header>
        <main className="wrap">{children}</main>
        <footer className="site">
          <div className="wrap">
            Not a root of trust: everything here is read from the chain and the published originals, in your browser, and can be
            checked again with <code>pcverify</code>. Source: <a href={REPO}>0gfoundation/0g-pc-trust</a>.
          </div>
        </footer>
      </body>
    </html>
  )
}
