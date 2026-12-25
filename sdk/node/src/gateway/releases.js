// The §8 stand-in's list of approved compose files: every published release of
// 0gfoundation/0g-pc-e2ee that carries docker-compose.release.yml (client/release).
// Only consulted where the registry does not decide (mainnet, until it has a registry).

import { directFetch } from '../attest/fetch.js';

export const DEFAULT_REPO = '0gfoundation/0g-pc-e2ee';
export const DEFAULT_ASSET = 'docker-compose.release.yml';
const MAX_ASSET_BYTES = 1 << 20;
const PAGE = 100; // the GitHub API's largest page
const MAX_PAGES = 100; // as client/release: a longer list is an error, never cut short

// GitHub allows 60 unauthenticated API calls an hour per IP; behind a shared egress
// that runs out. token (default: $GITHUB_TOKEN) raises it; any read-only token will do.
//
// timeoutMs bounds each request, not the whole read: the list grows by one file a
// release, so a budget for all of it fails a verifier nobody changed. It did, at 28
// releases read one after another. The files are read `concurrency` at a time.
export async function fetchReleases({ repo = DEFAULT_REPO, asset = DEFAULT_ASSET, fetchImpl = directFetch, timeoutMs = 30000, token = process.env.GITHUB_TOKEN, concurrency = 8 } = {}) {
  // An error names what was being read: "aborted due to timeout" alone does not say.
  const named = (what) => (e) => {
    throw new Error(`${what}: ${e?.name === 'TimeoutError' ? `no answer in ${timeoutMs} ms` : (e?.message ?? String(e))}`, { cause: e });
  };
  const stop = new AbortController(); // the first failure ends the read: the rest are cancelled
  const get = (what, url, headers) =>
    fetchImpl(url, { ...(headers ? { headers } : {}), signal: AbortSignal.any([AbortSignal.timeout(timeoutMs), stop.signal]) }).catch(named(what));
  const wanted = [];
  for (let page = 1; ; page++) {
    if (page > MAX_PAGES) throw new Error(`GitHub releases of ${repo}: more than ${MAX_PAGES} pages`);
    const res = await get(`GitHub releases of ${repo}`, `https://api.github.com/repos/${repo}/releases?per_page=${PAGE}&page=${page}`, {
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    });
    if (!res.ok) throw new Error(`GitHub releases of ${repo}: HTTP ${res.status}`);
    const list = await res.json().catch(named(`GitHub releases of ${repo}`));
    if (!Array.isArray(list)) throw new Error(`GitHub releases of ${repo}: the answer is not a list`);
    for (const rel of list) {
      if (rel.draft || rel.prerelease) continue;
      const a = (rel.assets || []).find((x) => x.name === asset);
      if (a) wanted.push({ label: rel.tag_name, url: a.browser_download_url });
    }
    if (list.length < PAGE) break;
  }
  if (wanted.length === 0) throw new Error(`no release of ${repo} carries ${asset}`);

  const out = new Array(wanted.length); // newest first, as listed
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < wanted.length) {
      const i = next++;
      const { label, url } = wanted[i];
      try {
        const r = await get(`${label}/${asset}`, url);
        if (!r.ok) throw new Error(`${label}/${asset}: HTTP ${r.status}`);
        const body = Buffer.from(await r.arrayBuffer().catch(named(`${label}/${asset}`)));
        if (body.length > MAX_ASSET_BYTES) throw new Error(`${label}/${asset} is larger than ${MAX_ASSET_BYTES} bytes`);
        out[i] = { label, content: body };
      } catch (e) {
        failed = true; // the others stop taking files
        stop.abort();
        throw e;
      }
    }
  };
  const lanes = Number.isInteger(concurrency) && concurrency > 0 ? concurrency : 8;
  await Promise.all(Array.from({ length: Math.min(lanes, wanted.length) }, worker));
  return out;
}

/**
 * The release list a long-running verifier keeps. It is read when first needed. A
 * compose that matches none of it may be newer than the list, so a check asks for a
 * list read since it began (refresh) before it calls the compose unreleased.
 *
 * GitHub is read once at a time, at most once per refreshMs after a read that worked,
 * and after one that failed retryMs later, doubling up to refreshMs: a gateway that
 * runs no release, or GitHub being down, cannot make every connection read it again,
 * and one failed read does not refuse every connection for refreshMs. Times are
 * this.now() (monotonic).
 */
export class ReleaseList {
  #list = null; // the last list read
  #listAt = -Infinity; // when the read that gave it began
  #reading = null; // the read in progress
  #at = -Infinity; // when the last read began
  #error = null; // why the last read failed, once it has
  #failures = 0; // failed reads since the last that worked

  constructor({ fetch = fetchReleases, refreshMs = 60_000, retryMs = 5_000, timeoutMs, now = () => performance.now() } = {}) {
    Object.assign(this, { fetch, refreshMs, retryMs, timeoutMs, now });
  }

  /** The list kept, read by the first call. Rejects, without reading, until a failed read may be retried. */
  async get() {
    if (this.#list) return this.#list;
    return this.#reading ?? this.#read();
  }

  /**
   * A list whose read began at or after `since`: the one kept if it qualifies, else one
   * read now. Rejects, without reading, when no read is allowed yet; the message says
   * the list may be older than the release being looked for.
   */
  async refresh(since = this.now()) {
    if (this.#list && this.#listAt >= since) return this.#list;
    if (this.#reading && this.#at >= since) return this.#reading;
    return this.#read();
  }

  #read() {
    const age = this.now() - this.#at;
    const wait = this.#failures ? Math.min(this.refreshMs, this.retryMs * 2 ** (this.#failures - 1)) : this.refreshMs;
    if (this.#reading || age < wait) {
      const ago = `${Math.round(age / 1000)} s ago`;
      const next = `it is read again in ${Math.ceil((wait - age) / 1000)} s`;
      throw new Error(
        this.#reading
          ? `a read of the list began ${ago}, before this check, and has not finished`
          : this.#error
            ? `reading the list failed ${ago} (${this.#error?.message ?? String(this.#error)}); ${next}`
            : `the list was read ${ago}, and may not have it yet; ${next}`,
      );
    }
    const at = (this.#at = this.now());
    this.#error = null;
    const read = (async () => this.fetch({ timeoutMs: this.timeoutMs }))();
    this.#reading = read;
    read
      .then(
        (list) => {
          this.#list = list;
          this.#listAt = at;
          this.#failures = 0;
        },
        (e) => {
          this.#error = e ?? new Error(String(e));
          this.#failures++;
        },
      )
      .finally(() => {
        this.#reading = null;
      });
    return read;
  }
}
