// Browser: a record's published original, fetched from its contentURI and hashed
// here, so the digest on chain is checked against the bytes, not taken on trust.
import { parse } from 'yaml'
import type { Hex } from 'viem'
import { digestOf, rawContentURL } from './records'

export type ContentCheck =
  | { status: 'match'; text: string }
  | { status: 'mismatch'; computed: Hex; text: string }
  | { status: 'unpinned' }
  | { status: 'error'; message: string }

export async function checkContent(kind: number, contentURI: string, digest: Hex): Promise<ContentCheck> {
  const url = rawContentURL(contentURI)
  if (!url) return { status: 'unpinned' }
  try {
    // Bounded: a host that never answers (GitHub is slow or blocked for some visitors)
    // must end in an error the page can show, not a check that runs forever.
    const res = await fetch(url, { cache: 'force-cache', signal: AbortSignal.timeout(15_000) })
    if (!res.ok) return { status: 'error', message: `${url}: HTTP ${res.status}` }
    const bytes = new Uint8Array(await res.arrayBuffer())
    const text = new TextDecoder().decode(bytes)
    const computed = digestOf(kind, bytes)
    return computed === digest ? { status: 'match', text } : { status: 'mismatch', computed, text }
  } catch (e) {
    if (e instanceof DOMException && e.name === 'TimeoutError') return { status: 'error', message: `${url}: no answer within 15 s` }
    return { status: 'error', message: e instanceof Error ? e.message : String(e) }
  }
}

/** The image each service of an app-compose.json's docker_compose_file runs. */
export function composeImages(appCompose: string): { service: string; image: string }[] {
  const doc = JSON.parse(appCompose) as { docker_compose_file?: unknown }
  if (typeof doc.docker_compose_file !== 'string') return []
  const compose = parse(doc.docker_compose_file, { merge: true }) as { services?: Record<string, { image?: unknown }> } | null
  return Object.entries(compose?.services ?? {}).map(([service, s]) => ({
    service,
    image: typeof s?.image === 'string' ? s.image : '(no image)',
  }))
}

/** An OS image file's (OS_IMAGE, PROVIDER_OS_IMAGE) measurements and the fields beside them. */
export function osFields(text: string): [string, string][] {
  const j = JSON.parse(text) as Record<string, unknown>
  return Object.entries(j).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)])
}
