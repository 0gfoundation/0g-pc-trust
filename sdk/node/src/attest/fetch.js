// The fetch the verifier reads the chain, Intel PCS, GitHub and CRLs with. Not
// globalThis.fetch: a framework may have replaced that with one that caches. Next.js 14
// keeps every response on disk in a server component, POST included, and a page's
// fetchCache = 'force-cache' overrides cache: 'no-store'. A verdict would then be made
// from the chain and the CRL as they were at build time, and miss every revocation since.

import { fetch as undiciFetch } from 'undici';

const LEGACY_DISPATCHER = Symbol.for('undici.globalDispatcher.1');

/** undici's fetch, through its global dispatcher (setGlobalDispatcher). */
export function directFetch(url, init) {
  // undici 6 and 7 have a global dispatcher of their own, the one Node's fetch uses, and
  // undici 8 puts a wrapper of its own there. Another one is an application's: a proxy it
  // set with its undici 7, say, which only Node's fetch can use.
  const legacy = globalThis[LEGACY_DISPATCHER];
  if (legacy && typeof legacy.constructor?.wrapHandler !== 'function') return globalThis.fetch(url, { ...init, cache: 'no-store' });
  return undiciFetch(url, init);
}
