'use client'

import { useEffect } from 'react'

/**
 * Opens the steps a trust-chain card points at. A card links to `#link-<key>`; every
 * step of that link is a <details data-link="<key>">, opened here and scrolled to, on
 * load and whenever the hash changes (a card on the same page only changes the hash).
 */
export function OpenOnHash() {
  useEffect(() => {
    const open = () => {
      const m = /^#link-([a-z]+)$/.exec(window.location.hash)
      if (!m) return
      const all = document.querySelectorAll<HTMLDetailsElement>(`details[data-link="${m[1]}"]`)
      all.forEach((d) => (d.open = true))
      all[0]?.closest('li')?.scrollIntoView({ block: 'center' })
    }
    open()
    window.addEventListener('hashchange', open)
    return () => window.removeEventListener('hashchange', open)
  }, [])
  return null
}
