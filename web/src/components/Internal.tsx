'use client'

// "Show staging on this browser": a display preference set by visiting any page with
// ?internal (or ?internal=1) and cleared by ?internal=0. It is not access control:
// staging's pages are built into the site and readable by anyone who has the URL.
import { usePathname, useRouter } from 'next/navigation'
import { useEffect, useState } from 'react'
import { ENV_KEY, INTERNAL_KEY, routeEnv } from '@/lib/visibility'

const EVENT = 'pctrust-internal'

function read(): boolean {
  try {
    return window.localStorage.getItem(INTERNAL_KEY) === '1'
  } catch {
    return false
  }
}

export function setInternal(on: boolean) {
  try {
    if (on) window.localStorage.setItem(INTERNAL_KEY, '1')
    else window.localStorage.removeItem(INTERNAL_KEY)
  } catch {
    // Storage blocked: the preference lasts until the page is left.
  }
  document.documentElement.toggleAttribute('data-internal', on)
  window.dispatchEvent(new CustomEvent(EVENT, { detail: on }))
}

const ENV_EVENT = 'pctrust-env'

function storedEnv(): string | null {
  try {
    return window.localStorage.getItem(ENV_KEY)
  } catch {
    return null
  }
}

/** Marks <html> with env (what env-agnostic pages show) and tells listeners. */
function applyEnv(env: string, remember: boolean) {
  if (remember) {
    try {
      window.localStorage.setItem(ENV_KEY, env)
    } catch {
      // Storage blocked: the switch lasts until the page is left.
    }
  }
  if (document.documentElement.dataset.env === env) return
  document.documentElement.dataset.env = env
  window.dispatchEvent(new CustomEvent(ENV_EVENT, { detail: env }))
}

/** The environment this browser has selected; `fallback` until mounted. */
export function useEnv(fallback: string): string {
  const [env, setEnv] = useState(fallback)
  useEffect(() => {
    setEnv(document.documentElement.dataset.env || fallback)
    const on = (e: Event) => setEnv((e as CustomEvent<string>).detail)
    window.addEventListener(ENV_EVENT, on)
    return () => window.removeEventListener(ENV_EVENT, on)
  }, [fallback])
  return env
}

/**
 * Keeps <html data-env> right across client-side navigation (the <head> script only runs
 * on a full load): a URL that names an environment sets it; elsewhere an internal browser
 * keeps the one it switched to and any other browser sees `fallback`.
 */
export function EnvSync({ envs, fallback }: { envs: string[]; fallback: string }) {
  const path = usePathname()
  const internal = useInternal()
  useEffect(() => {
    const fromRoute = routeEnv(path, envs)
    const on = read()
    const kept = on ? storedEnv() : null
    const env = fromRoute ?? (kept && envs.includes(kept) ? kept : fallback)
    applyEnv(env, on && !!fromRoute)
  }, [path, envs, fallback, internal])
  return null
}

/**
 * The Mainnet / Staging switch, shown (by CSS, on html[data-internal]) only on browsers
 * that asked for internal environments. It switches everything: pages without an
 * environment in their URL redraw for the new one; on /<env>/… it goes to the same page
 * of the other environment (a certificate page goes to that environment's overview,
 * since certificates are not shared).
 */
export function EnvSwitch({ envs }: { envs: string[] }) {
  const path = usePathname()
  const router = useRouter()
  return (
    <div className="env-switch" role="group" aria-label="Environment">
      {envs.map((e) => (
        <button
          key={e}
          type="button"
          data-opt={e}
          onClick={() => {
            applyEnv(e, true)
            const from = routeEnv(path, envs)
            if (from && from !== e) router.push(`/${e}/${/^\/[^/]+\/versions\//.test(path) ? 'versions/' : ''}`)
          }}
        >
          {title(e)}
        </button>
      ))}
    </div>
  )
}

/** Whether this browser shows internal environments. False until mounted. */
export function useInternal(): boolean {
  const [on, setOn] = useState(false)
  useEffect(() => {
    setOn(read())
    const onEvent = (e: Event) => setOn((e as CustomEvent<boolean>).detail)
    const onStorage = (e: StorageEvent) => e.key === INTERNAL_KEY && setOn(read())
    window.addEventListener(EVENT, onEvent)
    window.addEventListener('storage', onStorage)
    return () => {
      window.removeEventListener(EVENT, onEvent)
      window.removeEventListener('storage', onStorage)
    }
  }, [])
  return on
}

/** Reads ?internal from the address once per page load. */
export function InternalFlag() {
  useEffect(() => {
    const v = new URLSearchParams(window.location.search).get('internal')
    if (v !== null) setInternal(v !== '0')
  }, [])
  return null
}

const title = (s: string) => s[0]!.toUpperCase() + s.slice(1)

export function InternalToggle() {
  const on = useInternal()
  return (
    <button type="button" className="linkish" onClick={() => setInternal(!on)}>
      {on ? 'Hide the environment switch on this browser' : 'Show the environment switch on this browser'}
    </button>
  )
}
