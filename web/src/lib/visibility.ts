// Which environments the site leads visitors to. An internal one (staging) is still
// built and reachable by its URL, just not linked; its data is public all the same,
// so this decides what is shown, never who may see it.
export const INTERNAL_ENVS: ReadonlySet<string> = new Set(['staging'])

export const isInternal = (env: string) => INTERNAL_ENVS.has(env)

/** localStorage key for "show internal environments on this browser". */
export const INTERNAL_KEY = 'pctrust.internal'
