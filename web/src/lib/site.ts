// Build time only (Node): what the repository says, read from the checkout this
// site is built from. The browser checks it against the chain.
import { readFileSync, existsSync } from 'node:fs'
import path from 'node:path'
import type { Hex } from 'viem'
import { DSTACK, digestOf, kindOf, recordId, scopeOf } from './records'

const ROOT = path.resolve(process.cwd(), '..')
export const REPO = 'https://github.com/0gfoundation/0g-pc-trust'
/** The commit built (set by Actions), so links name the files this site was built from. */
const REV = process.env.GITHUB_SHA || 'main'

export interface Deployment {
  address: Hex
  fromBlock: number
  toBlock: number | null
}

/** A line of registry/<env>/records.json, worked out as contracts/ops/sync.sh does. */
export interface ManifestRecord {
  kind: number
  version: string
  file: string
  provider: string | null
  digest: Hex
  id: Hex
  url: string
}

export interface Environment {
  name: string
  chainId: number
  deployments: Deployment[]
  /** null when the environment has no registry/<env>/records.json. */
  manifest: ManifestRecord[] | null
  manifestUrl: string
  rev: string
}

function readJSON<T>(rel: string): T {
  return JSON.parse(readFileSync(path.join(ROOT, rel), 'utf8')) as T
}

export function environments(): Environment[] {
  const deps = readJSON<Record<string, { chainId: number; deployments: Deployment[] }>>('contracts/deployments.json')
  return Object.entries(deps).map(([name, e]) => {
    const rel = `registry/${name}/records.json`
    let manifest: ManifestRecord[] | null = null
    if (existsSync(path.join(ROOT, rel))) {
      const m = readJSON<{ records: { kind: string; version: string; file: string; provider?: string }[] }>(rel)
      manifest = m.records.map((r) => {
        const kind = kindOf(r.kind)
        const digest = digestOf(kind, new Uint8Array(readFileSync(path.join(ROOT, 'registry', name, r.file))))
        return {
          kind,
          version: r.version,
          file: r.file,
          provider: r.provider ?? null,
          digest,
          id: recordId(kind, DSTACK, digest, scopeOf(r.provider)),
          url: `${REPO}/blob/${REV}/registry/${name}/${r.file}`,
        }
      })
    }
    return { name, chainId: e.chainId, deployments: e.deployments, manifest, manifestUrl: `${REPO}/blob/${REV}/${rel}`, rev: REV }
  })
}

export function environment(name: string): Environment {
  const e = environments().find((x) => x.name === name)
  if (!e) throw new Error(`no environment ${name} in contracts/deployments.json`)
  return e
}
