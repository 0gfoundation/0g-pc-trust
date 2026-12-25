// The fetch the verifier reads the chain, Intel PCS, GitHub and CRLs with. Never
// globalThis.fetch: a framework may have replaced that with one that caches. Next.js 14
// keeps every response on disk in a server component, POST included, and a page's
// fetchCache = 'force-cache' overrides cache: 'no-store'. A verdict would then be made
// from the chain and the CRL as they were at build time, and miss every revocation since.

import { fetch as undiciFetch, Headers } from 'undici';

const LEGACY_DISPATCHER = Symbol.for('undici.globalDispatcher.1');

// What a verdict is made from has to be current, and an application's dispatcher or a proxy
// may keep responses: a CRL read before a revocation would hide it until that copy expires.
// no-cache has them ask the server. no-store, for those that then still answer from their
// copy when the server fails (stale-if-error, which Let's Encrypt's CRLs allow).
export const UNCACHED = { 'cache-control': 'no-cache, no-store', pragma: 'no-cache' };

/** undici's fetch, past any cache, through the global dispatcher (setGlobalDispatcher) of whichever undici set one last. */
export function directFetch(url, init) {
  const headers = new Headers(init?.headers);
  for (const [k, v] of Object.entries(UNCACHED)) headers.set(k, v);
  init = { ...init, headers };
  // undici 6 and 7 keep their global dispatcher in a place of its own, where undici 8 puts
  // a wrapper of its own. Anything else there is an application's: a proxy, say.
  const legacy = globalThis[LEGACY_DISPATCHER];
  if (!legacy || typeof legacy.constructor?.wrapHandler === 'function') return undiciFetch(url, init);
  return undiciFetch(url, { ...init, dispatcher: { dispatch: (opts, handler) => legacy.dispatch(opts, new LegacyHandler(handler)) } });
}

// An undici 8 handler as undici 6 and 7 call one.
class LegacyHandler {
  #handler;
  #resume = () => {};
  #controller;

  constructor(handler) {
    this.#handler = handler;
  }

  onConnect(abort, context) {
    this.#resume = () => {};
    this.#controller = {
      aborted: false,
      reason: null,
      paused: false,
      rawHeaders: null,
      rawTrailers: null,
      abort(reason) {
        this.aborted = true;
        this.reason = reason;
        abort(reason);
      },
      pause() {
        this.paused = true;
      },
      resume: () => {
        if (!this.#controller.paused) return;
        this.#controller.paused = false;
        this.#resume();
      },
    };
    this.#handler.onRequestStart?.(this.#controller, context);
  }

  onResponseStarted() {
    this.#handler.onResponseStarted?.();
  }

  onHeaders(statusCode, rawHeaders, resume, statusMessage) {
    this.#resume = resume;
    this.#controller.rawHeaders = rawHeaders;
    this.#handler.onResponseStart?.(this.#controller, statusCode, {}, statusMessage);
    return !this.#controller.paused;
  }

  onData(chunk) {
    this.#handler.onResponseData?.(this.#controller, chunk);
    return !this.#controller.paused;
  }

  onComplete(rawTrailers) {
    this.#controller.rawTrailers = rawTrailers;
    this.#handler.onResponseEnd?.(this.#controller, {});
  }

  onError(e) {
    this.#handler.onResponseError?.(this.#controller, e);
  }

  onBodySent(chunk) {
    this.#handler.onBodySent?.(chunk);
  }

  onRequestSent() {
    this.#handler.onRequestSent?.();
  }
}
