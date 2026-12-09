// Which environments the site leads visitors to. An internal one (staging) is still
// built and reachable by its URL, just not linked; its data is public all the same,
// so this decides what is shown, never who may see it.
export const INTERNAL_ENVS: ReadonlySet<string> = new Set(['staging'])

export const isInternal = (env: string) => INTERNAL_ENVS.has(env)

/** localStorage key for "show internal environments on this browser". */
export const INTERNAL_KEY = 'pctrust.internal'

/** Storage key for the environment this browser (or tab) selected. */
export const ENV_KEY = 'pctrust.env'

/**
 * Which environment a page shows, in order: the one its URL names (?env=staging, or the
 * certificate page's own environment, see EnvPin), else the one this browser selected,
 * else `fallback` (mainnet). A selection lasts in localStorage on an internal browser
 * and in sessionStorage (this tab only) on any other, so a public visitor who followed a
 * staging link is not left on staging next time. URLs carry no environment otherwise.
 *
 * This runs in <head> before the page paints, so a browser on staging never flashes
 * mainnet; EnvSync applies the same rule on client-side navigation.
 */
export function envBootScript(envs: string[], fallback: string): string {
  return `(function(){try{var d=document.documentElement,E=${JSON.stringify(envs)},F=${JSON.stringify(fallback)},L=null,S=null;try{L=window.localStorage;S=window.sessionStorage}catch(_){}var on=!!L&&L.getItem(${JSON.stringify(INTERNAL_KEY)})==='1';var u=new URLSearchParams(location.search);var q=u.get('internal');if(q!==null)on=q!=='0';if(on)d.setAttribute('data-internal','');var st=on?L:S;var v=u.get('env');if(E.indexOf(v)>=0){if(st)st.setItem(${JSON.stringify(ENV_KEY)},v)}else{v=st&&st.getItem(${JSON.stringify(ENV_KEY)})}d.setAttribute('data-env',E.indexOf(v)>=0?v:F)}catch(_){}})()`
}

/**
 * The CSS that shows each environment's blocks only while it is selected, marks the
 * switch's current option, and shows the switch to anyone looking at an internal
 * environment (so a visitor who arrived on staging can go back).
 */
export function envCSS(envs: string[]): string {
  return envs
    .map(
      (n) =>
        `html[data-env="${n}"] [data-env-block="${n}"]{display:contents}html[data-env="${n}"] .env-switch [data-opt="${n}"]{background:var(--surface);color:var(--text)}` +
        (isInternal(n) ? `html[data-env="${n}"] .env-switch{display:inline-flex}` : ''),
    )
    .join('')
}

/**
 * The inline script a page that belongs to one environment puts first in its body: it
 * selects that environment, and remembers it as envBootScript does a URL's ?env=.
 */
export function envPinScript(env: string): string {
  return `(function(){var d=document.documentElement,e=${JSON.stringify(env)};d.setAttribute('data-env',e);try{(d.hasAttribute('data-internal')?window.localStorage:window.sessionStorage).setItem(${JSON.stringify(ENV_KEY)},e)}catch(_){}})()`
}
