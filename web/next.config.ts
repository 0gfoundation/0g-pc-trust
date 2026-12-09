import type { NextConfig } from 'next'

// A static site (GitHub Pages): `next build` writes out/, and nothing runs on a
// server. Every check happens in the visitor's browser, against the chain and the
// published originals (README, "Not a root of trust").
const config: NextConfig = {
  output: 'export',
  // Pages serves a project site under /<repository>/; the workflow sets this.
  basePath: process.env.PAGES_BASE_PATH || undefined,
  // Pages serves out/staging/index.html for /staging/, not out/staging.html.
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
}

export default config
