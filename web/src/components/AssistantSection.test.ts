// /check/'s "Asking an AI assistant", rendered as the build renders it.
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { AssistantSection } from './AssistantSection'

const BASE = '/0g-pc-trust'
const html = renderToStaticMarkup(createElement(AssistantSection, { base: BASE }))
const links = [...html.matchAll(/<a\b[^>]*>/g)].map((m) => ({ tag: m[0], href: /href="([^"]*)"/.exec(m[0])?.[1] ?? '' }))

describe('AssistantSection', () => {
  // The section tells the reader to upload the zip and to attach data.json: a link
  // that opens the file in the browser instead leaves them looking for "Save as".
  it('saves the files it asks the reader to upload or attach', () => {
    const files = links.filter((l) => /\.(zip|json)$/.test(l.href))
    expect(files.map((l) => l.href).sort()).toEqual([`${BASE}/check/data.json`, `${BASE}/skills/pc-trust-check.zip`, `${BASE}/skills/pc-trust-check.zip`])
    for (const l of files) expect(l.tag, l.href).toMatch(/\bdownload=""/)
  })

  it('sends every link off this site to a new tab', () => {
    for (const l of links.filter((x) => /^https?:/.test(x.href))) expect(l.tag, l.href).toMatch(/target="_blank"/)
  })

  // A class with no rule falls back to the browser's default look.
  it('uses only classes globals.css styles', () => {
    const css = readFileSync(path.join(__dirname, '..', 'app', 'globals.css'), 'utf8')
    const classes = new Set([...html.matchAll(/class="([^"]*)"/g)].flatMap((m) => m[1]!.split(/\s+/)).filter((c) => c && !c.startsWith('lucide')))
    const unstyled = [...classes].filter((c) => !new RegExp(`\\.${c.replace(/[^\w-]/g, '\\$&')}(?![\\w-])`).test(css))
    expect(unstyled).toEqual([])
  })
})
