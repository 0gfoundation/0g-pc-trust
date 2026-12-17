#!/usr/bin/env node
// Which gateway machines could have served a request to the 0G Private Computer
// router at a time, and the versions they ran; or what a certificate fingerprint
// is. The lookup is /check/'s own (lib/, generated from web/src/lib by
// web/scripts/build-skill.mjs), run over the data the page is built from
// (/check/data.json), so the answer is the page's. Prints one JSON document.
//
//   node check.mjs --time 2026-12-12T08:30:00+08:00 [--env mainnet] [--fp <sha256>] [--data <url|file>]
//
// Exit 0 with an answer, 1 when the data cannot be read, 2 on a bad argument.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { CHECK_DATA_FORMAT, lookup } from './lib/check.mjs'
import { fmtUTC, normalizeFingerprint } from './lib/verdict.mjs'

const SITE = 'https://0gfoundation.github.io/0g-pc-trust/'
const USAGE = `usage: check.mjs --time <time> [--env <env|domain>] [--fp <sha256>] [--data <url|file>]
       check.mjs --fp <sha256> [--env <env|domain>] [--data <url|file>]

  --time  when the request was sent, with its zone: 2026-12-12T08:30:00+08:00,
          2026-12-12T00:30:00Z, or "now"
  --env   mainnet (router-api.0g.ai), the default; or an internal one, by name or domain
  --fp    the SHA-256 fingerprint of the certificate the connection used
  --data  /check/'s data, a URL or a file (default ${SITE}check/data.json)`

function fail(code, msg) {
  process.stderr.write(`${msg}\n`)
  process.exit(code)
}

let args
try {
  args = parseArgs({
    options: {
      time: { type: 'string' },
      env: { type: 'string', default: 'mainnet' },
      fp: { type: 'string' },
      data: { type: 'string', default: `${SITE}check/data.json` },
      help: { type: 'boolean', short: 'h' },
    },
  }).values
} catch (e) {
  fail(2, `${e.message}\n\n${USAGE}`)
}
if (args.help) {
  console.log(USAGE)
  process.exit(0)
}

// A time without a zone means a different instant in every zone: never guess one.
const ZONED = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)(Z|[+-]\d{2}:?\d{2})$/i

function parseTime(s) {
  if (s.trim().toLowerCase() === 'now') return new Date()
  const m = ZONED.exec(s.trim())
  if (!m) fail(2, `--time ${JSON.stringify(s)}: give a date, a time and a zone, as 2026-12-12T08:30:00+08:00 or 2026-12-12T00:30:00Z`)
  const zone = m[3].toUpperCase() === 'Z' ? 'Z' : m[3].replace(/^([+-]\d{2})(\d{2})$/, '$1:$2')
  const t = new Date(`${m[1]}T${m[2]}${zone}`)
  // Date rolls a day or an hour past the end over (31 February is 3 March): read the
  // instant back in the zone given, and refuse it unless it is what was written.
  const offset = zone === 'Z' ? 0 : (zone[0] === '-' ? -1 : 1) * (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4, 6)))
  const back = Number.isNaN(t.getTime()) ? '' : new Date(t.getTime() + offset * 60_000).toISOString()
  if (back.slice(0, 10) !== m[1] || back.slice(11, 11 + Math.min(m[2].length, 8)) !== m[2].slice(0, 8))
    fail(2, `--time ${JSON.stringify(s)} is not a valid time`)
  return t
}

async function load(src) {
  if (!/^https?:\/\//i.test(src)) {
    try {
      return JSON.parse(readFileSync(src, 'utf8'))
    } catch (e) {
      fail(1, `could not read ${src}: ${e.message}`)
    }
  }
  try {
    const r = await fetch(src, { signal: AbortSignal.timeout(30_000) })
    if (!r.ok) throw new Error(`HTTP ${r.status}`)
    return await r.json()
  } catch (e) {
    // Node's fetch does not go through HTTPS_PROXY; curl does.
    try {
      return JSON.parse(execFileSync('curl', ['-fsSL', '--max-time', '30', src], { encoding: 'utf8', maxBuffer: 64 << 20, stdio: ['ignore', 'pipe', 'pipe'] }))
    } catch (e2) {
      fail(1, `could not read ${src}: ${e.message}; with curl: ${String(e2.message).split('\n')[0]}\nDownload it some other way and pass the file: --data data.json`)
    }
  }
}

const t = args.time === undefined ? null : parseTime(args.time)
const fp = args.fp === undefined ? null : normalizeFingerprint(args.fp)
if (args.fp !== undefined && !fp) fail(2, `--fp ${JSON.stringify(args.fp)}: a fingerprint is a SHA-256, 64 hex digits (colons and spaces are fine)`)
if (!t && !fp) fail(2, `give --time, --fp or both\n\n${USAGE}`)

const data = await load(args.data)
if (data?.format !== CHECK_DATA_FORMAT || !Array.isArray(data.envs))
  fail(1, `${args.data} is in format ${JSON.stringify(data?.format)}; this skill reads format ${CHECK_DATA_FORMAT}. Update the skill (skills/pc-trust-check in github.com/0gfoundation/0g-pc-trust).`)

const want = args.env.trim().toLowerCase().replace(/\.$/, '')
const env = data.envs.find((e) => e.env === want || e.domain === want)
if (!env) fail(2, `--env ${JSON.stringify(args.env)}: not one of ${data.envs.map((e) => `${e.env} (${e.domain})`).join(', ')}`)

const answer = lookup(data, { env: env.env, t, fp })

// The same lookup on the page, to link to: the query string /check/ itself writes.
const page = new URL(/^https?:\/\/.*\/check\/data\.json$/i.test(args.data) ? args.data.replace(/data\.json$/i, '') : `${SITE}check/`)
page.search = new URLSearchParams({ env: env.env, ...(t ? { t: t.toISOString() } : {}), ...(fp ? { fp } : {}) }).toString()

// What the page shows above the answer (another service's certificate, a time
// outside its validity), then what only a reader of this output needs.
const notes = (answer.notices ?? []).map((n) => n.text)
if (t && data.generated_at && t > new Date(data.generated_at))
  notes.push(
    `The request time is after these results were built (${fmtUTC(data.generated_at)}): a certificate issued since is not in them. They are rebuilt every hour.`,
  )

console.log(
  JSON.stringify(
    {
      query: { env: env.env, domain: env.domain, time: t ? t.toISOString() : null, fingerprint: fp },
      data: { source: args.data, generated_at: data.generated_at, inputs: data.inputs },
      page: page.toString(),
      notes,
      answer,
    },
    null,
    2,
  ),
)
