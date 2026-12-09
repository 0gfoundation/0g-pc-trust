import type { Metadata } from 'next'
import Link from 'next/link'
import { environments, REPO } from '@/lib/site'
import './globals.css'

export const metadata: Metadata = {
  title: '0G 公开验证',
  description: '0G Private Computer 网关的证书、批准的版本和核对结论，全部公开，可以自己复现。',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const envs = environments()
  return (
    <html lang="zh-CN">
      <body>
        <header className="site">
          <div className="wrap">
            <Link href="/" className="brand">
              <span className="mark" aria-hidden>◆</span> 0G 公开验证
            </Link>
            <nav>
              <Link href="/check/">核对连接</Link>
              {envs.map((e) => (
                <Link key={e.name} href={`/${e.name}/`}>{e.name}</Link>
              ))}
              <Link href="/verify/">自己验证</Link>
            </nav>
          </div>
        </header>
        <main className="wrap">{children}</main>
        <footer className="site">
          <div className="wrap">
            <p>
              本站不是信任的来源：它展示的每个结论都来自公开的证据存档、链上合约和开源的 <code>pcverify</code>，任何人都能用同样的输入得到同样的结论。
              <Link href="/verify/">怎样自己验证</Link>
            </p>
            <p>
              源代码：<a href={REPO}>0gfoundation/0g-pc-trust</a>
            </p>
          </div>
        </footer>
      </body>
    </html>
  )
}
