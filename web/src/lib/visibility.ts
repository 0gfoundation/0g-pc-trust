// Which environments the site leads visitors to. An internal one (staging) is still
// built and reachable by its URL, just not linked; its data is public all the same,
// so this decides what is shown, never who may see it.
export const INTERNAL_ENVS: ReadonlySet<string> = new Set(['staging'])

export const isInternal = (env: string) => INTERNAL_ENVS.has(env)

/** localStorage key for "show internal environments on this browser". */
export const INTERNAL_KEY = 'pctrust.internal'

/** localStorage key for the environment an internal browser switched to. */
export const ENV_KEY = 'pctrust.env'

/**
 * The script that runs in <head> before the page paints: it marks <html> with
 * data-internal (the switch is shown) and data-env (the environment pages without one in
 * their URL show), so a browser switched to staging never flashes mainnet first. The
 * environment in a URL (/staging/…) always wins. EnvSync keeps both up to date on
 * client-side navigation, which does not rerun this.
 */
export function envBootScript(envs: string[], fallback: string, basePath: string): string {
  return `(function(){try{var d=document.documentElement,E=${JSON.stringify(envs)},F=${JSON.stringify(fallback)},B=${JSON.stringify(basePath)},s=null;try{s=window.localStorage}catch(_){}var on=!!s&&s.getItem(${JSON.stringify(INTERNAL_KEY)})==='1';var q=new URLSearchParams(location.search).get('internal');if(q!==null)on=q!=='0';if(on)d.setAttribute('data-internal','');var p=location.pathname;if(B&&p.indexOf(B)===0)p=p.slice(B.length);var m=/^\\/([^/]+)\\//.exec(p);var e=m&&E.indexOf(m[1])>=0?m[1]:(on&&s&&s.getItem(${JSON.stringify(ENV_KEY)}))||F;if(E.indexOf(e)<0)e=F;d.setAttribute('data-env',e)}catch(_){}})()`
}

/** The CSS that shows each environment's blocks only while it is the one selected. */
export function envCSS(envs: string[]): string {
  return envs
    .map((n) => `html[data-env="${n}"] [data-env-block="${n}"]{display:contents}html[data-env="${n}"] .env-switch [data-opt="${n}"]{background:var(--surface);color:var(--text)}`)
    .join('')
}

/** The environment a path names (/staging/versions/ → staging), or null. */
export function routeEnv(pathname: string, envs: readonly string[]): string | null {
  const m = /^\/([^/]+)(\/|$)/.exec(pathname)
  return m && envs.includes(m[1]!) ? m[1]! : null
}
