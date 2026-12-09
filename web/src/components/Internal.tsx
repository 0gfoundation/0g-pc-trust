'use client'

// "Show staging on this browser": a display preference set by visiting any page with
// ?internal (or ?internal=1) and cleared by ?internal=0. It is not access control:
// staging's pages are built into the site and readable by anyone who has the URL.
import Link from 'next/link'
import { useEffect, useState } from 'react'
import { INTERNAL_KEY } from '@/lib/visibility'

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
  window.dispatchEvent(new CustomEvent(EVENT, { detail: on }))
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

/** Nav links to internal environments, on browsers that asked for them. */
export function InternalNavLinks({ envs }: { envs: string[] }) {
  const on = useInternal()
  if (!on) return null
  return (
    <>
      {envs.map((e) => (
        <Link key={e} href={`/${e}/`} className="internal-link">
          {title(e)} <span className="tag">internal</span>
        </Link>
      ))}
    </>
  )
}

export function InternalToggle() {
  const on = useInternal()
  return (
    <button type="button" className="linkish" onClick={() => setInternal(!on)}>
      {on ? 'Hide it from the menu on this browser' : 'Show it in the menu on this browser'}
    </button>
  )
}
