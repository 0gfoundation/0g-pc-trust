'use client'

import { useEffect, useState } from 'react'

/**
 * Says so when the results on the page are older than the hourly check allows. A
 * build that cannot check everything does not deploy, so the last good page stays
 * up; its time alone would read as current.
 */
export function Stale({ at, hours = 3 }: { at: string; hours?: number }) {
  const [age, setAge] = useState<number | null>(null)
  useEffect(() => {
    const t = Date.parse(at)
    if (!Number.isNaN(t)) setAge((Date.now() - t) / 3.6e6)
  }, [at])
  if (age === null || age < hours) return null
  const h = Math.floor(age)
  const ago = h >= 48 ? `${Math.floor(h / 24)} days` : `${h} hours`
  return (
    <div className="notice warn stale">
      Last checked {ago} ago: the hourly check has not published since, so what this page shows may be out of date.
    </div>
  )
}
