// Where the certificate timeline looks: a window of WINDOW_DAYS days, paged back from now.
// Pure, so the windows can be tested and are the same at build time and in the browser.

export const DAY = 86_400_000
export const WINDOW_DAYS = 30

export interface TimeWindow {
  start: number
  end: number
  /** How many windows the history takes; page 0 is the one ending at now. */
  pages: number
}

/**
 * The window of page `page`, for a history that starts at `first` and a clock at `now`.
 * A history shorter than a window gets one window that fits it (at least 14 days), as
 * before; a longer one gets WINDOW_DAYS-day pages, the newest ending a day after now.
 */
export function windowAt(first: number, now: number, page: number): TimeWindow {
  const W = WINDOW_DAYS * DAY
  const end0 = now + DAY
  const span = Math.max(14 * DAY, now - first + 2 * DAY)
  if (span <= W) return { start: Math.floor((end0 - span) / DAY) * DAY, end: end0, pages: 1 }
  const pages = Math.ceil((end0 - first + DAY) / W)
  const p = Math.min(Math.max(page, 0), pages - 1)
  const end = end0 - p * W
  return { start: Math.floor((end - W) / DAY) * DAY, end, pages }
}

/** The page whose window holds t (clamped to the history). */
export function pageOf(t: number, first: number, now: number): number {
  const { pages } = windowAt(first, now, 0)
  if (pages === 1 || t >= now) return 0
  // A t on a boundary belongs to the newer window: a window's end is exclusive.
  return Math.min(pages - 1, Math.max(0, Math.ceil((now + DAY - t) / (WINDOW_DAYS * DAY)) - 1))
}

/** The part of [from, to] inside the window, or null when none of it is. */
export function clip(from: number, to: number, w: TimeWindow): [number, number] | null {
  if (to <= w.start || from >= w.end) return null
  return [Math.max(from, w.start), Math.min(to, w.end)]
}
