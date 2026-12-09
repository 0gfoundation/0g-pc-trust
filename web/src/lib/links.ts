// The public repositories the site links to. Pure, so client components can import it.
export const EVIDENCE_REPO = 'https://github.com/0gfoundation/0g-pc-records'
export const PCVERIFY_REPO = 'https://github.com/0gfoundation/0g-pc-e2ee'
export const PC = 'https://pc.0g.ai'

/** Spread on a link to 0G Private Computer's site: it opens in a new tab, so this one stays open. */
export const NEW_TAB = { target: '_blank', rel: 'noopener noreferrer' } as const
