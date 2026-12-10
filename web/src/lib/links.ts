// The public repositories the site links to. Pure, so client components can import it.
export const EVIDENCE_REPO = 'https://github.com/0gfoundation/0g-pc-records'
export const PCVERIFY_REPO = 'https://github.com/0gfoundation/0g-pc-e2ee'
export const PC = 'https://pc.0g.ai'
/** What a reader of this site still has to trust, and why: the publisher's key among it. */
export const TRUST_MODEL = 'https://github.com/0gfoundation/0g-pc-trust/blob/main/docs/trust-model.md#what-you-still-trust'

/** Spread on every link that leaves this site: it opens in a new tab, so the evidence being read stays open. */
export const NEW_TAB = { target: '_blank', rel: 'noopener noreferrer' } as const

/** A domain's list of certificates that legitimately did not come from a gateway machine, at a commit if known. */
export const REPO_RECORDS_CT = (domain: string, commit?: string) => `${EVIDENCE_REPO}/blob/${commit || 'main'}/ct/${domain}.json`
