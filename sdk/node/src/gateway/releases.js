// The §8 stand-in's list of approved compose files: every published release of
// 0gfoundation/0g-pc-e2ee that carries docker-compose.release.yml (client/release).
// Only consulted where the registry does not decide (mainnet, until it has a registry).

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
export async function fetchReleases({ repo = DEFAULT_REPO, asset = DEFAULT_ASSET, fetchImpl = globalThis.fetch, timeoutMs = 30000, token = process.env.GITHUB_TOKEN, concurrency = 8 } = {}) {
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
 * The release list a long-running verifier keeps. It is read when first needed and
 * read again when a compose matches none of it, since a release may have been
 * published since. That happens at most once per refreshMs, so a gateway that runs
 * no release cannot make every connection read GitHub again.
 */
export class ReleaseList {
  #list = null; // Promise of the current list
  #at = -Infinity; // when it was requested

  constructor({ fetch = fetchReleases, refreshMs = 60_000, timeoutMs } = {}) {
    Object.assign(this, { fetch, refreshMs, timeoutMs });
  }

  /** The current list, read the first time it is asked for. */
  get() {
    return this.#list ?? this.#read();
  }

  /** A list read now, or the current one when that was read less than refreshMs ago. */
  refresh() {
    if (this.#list && Date.now() - this.#at < this.refreshMs) return this.#list;
    return this.#read();
  }

  #read() {
    const prev = this.#list;
    const next = this.fetch({ timeoutMs: this.timeoutMs });
    this.#list = next;
    this.#at = Date.now();
    // A failed read keeps the list there was; #at still counts it, so a refresh that
    // failed is not retried on every connection.
    next.catch(() => {
      if (this.#list === next) this.#list = prev;
    });
    return next;
  }
}
