'use client'

// "Show staging on this browser": a display preference set by visiting any page with
// ?internal (or ?internal=1) and cleared by ?internal=0. It is not access control:
// staging's results are built into every page and readable by anyone (?env=staging).
import { usePathname, useRouter, useSearchParams } from 'next/navigation'
import { useEffect, useState } from 'react'
import { ENV_KEY, INTERNAL_KEY } from '@/lib/visibility'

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

/** Where a selection lasts: the browser on an internal one, this tab on any other. */
function selectionStore(): Storage | null {
  try {
    return read() ? window.localStorage : window.sessionStorage
  } catch {
    return null
  }
}

function remember(env: string) {
  try {
    selectionStore()?.setItem(ENV_KEY, env)
  } catch {
    // Storage blocked: the selection lasts until the page is left.
  }
}

function storedEnv(): string | null {
  try {
    return selectionStore()?.getItem(ENV_KEY) ?? null
  } catch {
    return null
  }
}

/** The environment the current page belongs to (EnvPin), if any. */
function pinnedEnv(): string | null {
  return document.querySelector<HTMLElement>('[data-env-pin]')?.dataset.envPin ?? null
}

/** Marks <html> with env (what pages show) and tells listeners. */
function applyEnv(env: string) {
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
 * Applies envBootScript's rule on client-side navigation, which does not rerun it: the
 * environment the URL names (?env= or the page's EnvPin) wins and is remembered; else the
 * remembered one; else `fallback`. Needs a Suspense boundary (useSearchParams).
 */
export function EnvSync({ envs, fallback }: { envs: string[]; fallback: string }) {
  const path = usePathname()
  const q = useSearchParams()
  const internal = useInternal()
  useEffect(() => {
    const named = [pinnedEnv(), q.get('env')].find((x): x is string => !!x && envs.includes(x))
    if (named) remember(named)
    const kept = storedEnv()
    applyEnv(named ?? (kept && envs.includes(kept) ? kept : fallback))
  }, [path, q, envs, fallback, internal])
  return null
}

/**
 * The Mainnet / Staging switch. CSS shows it to browsers that asked for internal
 * environments, and to anyone looking at one. It switches everything; a URL that named
 * the old environment no longer fits, so on a certificate page it goes to the new
 * environment's certificates, and elsewhere it drops ?env= (and, on /check, the lookup
 * that came with it).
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
            remember(e)
            applyEnv(e)
            const pin = pinnedEnv()
            const named = new URLSearchParams(window.location.search).get('env')
            if (pin && pin !== e) router.push('/certificates/')
            else if (named && named !== e) router.replace(path, { scroll: false })
          }}
        >
          {title(e)}
        </button>
      ))}
    </div>
  )
}

/**
 * Renders children only while env is the selected environment, and `placeholder` until
 * mounted. For blocks that do work in the browser (chain reads), which CSS hiding alone
 * would still run.
 */
export function WhenSelected({ env, fallback, placeholder, children }: { env: string; fallback: string; placeholder: React.ReactNode; children: React.ReactNode }) {
  const selected = useEnv(fallback)
  const [mounted, setMounted] = useState(false)
  useEffect(() => setMounted(true), [])
  if (!mounted) return <>{placeholder}</>
  return selected === env ? <>{children}</> : null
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
