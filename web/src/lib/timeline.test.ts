import { describe, expect, it } from 'vitest'
import { clip, DAY, pageOf, windowAt, WINDOW_DAYS } from './timeline'

const now = Date.UTC(2026, 11, 9, 12)

describe('windowAt', () => {
  it('fits a short history in one window of at least 14 days', () => {
    const w = windowAt(now - 5 * DAY, now, 0)
    expect(w.pages).toBe(1)
    expect(w.end - w.start).toBeGreaterThanOrEqual(14 * DAY)
    expect(w.start).toBeLessThanOrEqual(now - 5 * DAY)
  })
  it('pages a long history back from now, WINDOW_DAYS at a time', () => {
    const first = now - 100 * DAY
    const w0 = windowAt(first, now, 0)
    const w1 = windowAt(first, now, 1)
    expect(w0.pages).toBe(4)
    expect(w0.end).toBe(now + DAY)
    expect(w0.end - w0.start).toBeGreaterThanOrEqual(WINDOW_DAYS * DAY)
    expect(w1.end).toBe(w0.end - WINDOW_DAYS * DAY)
    expect(windowAt(first, now, 3).start).toBeLessThanOrEqual(first)
  })
  it('clamps the page to the history', () => {
    const first = now - 100 * DAY
    expect(windowAt(first, now, 99)).toEqual(windowAt(first, now, 3))
    expect(windowAt(first, now, -1)).toEqual(windowAt(first, now, 0))
  })
})

describe('pageOf', () => {
  const first = now - 100 * DAY
  it('puts a time in the window that holds it', () => {
    for (const ago of [0, 1, 29, 31, 59, 61, 99]) {
      const t = now - ago * DAY
      const w = windowAt(first, now, pageOf(t, first, now))
      expect(t >= w.start && t < w.end).toBe(true)
    }
  })
})

describe('clip', () => {
  const w = { start: 100, end: 200, pages: 2 }
  it('keeps the part inside', () => expect(clip(50, 150, w)).toEqual([100, 150]))
  it('drops what is outside', () => {
    expect(clip(10, 100, w)).toBeNull()
    expect(clip(200, 300, w)).toBeNull()
  })
})
