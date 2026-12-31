// deployments.json as it is published now, read only to explain a refusal: a registry that
// has been replaced since this version was built no longer gets new records, and "not in the
// registry" alone does not say so. It decides nothing. Whoever can write that file could
// otherwise name a contract that approves anything, so the deployments a certificate is
// judged by are the pinned ones (registry.js), and only a new version of this package adds one.

import { directFetch } from './fetch.js';

// A fixed address: versions already installed read it (contracts/README.md, "Replacing the contract").
export const PUBLISHED_DEPLOYMENTS = 'https://raw.githubusercontent.com/0gfoundation/0g-pc-trust/main/contracts/deployments.json';
const MAX_BYTES = 1 << 20;

/** The published list, kept keepMs; after a read that failed, not read again for retryMs. */
export class PublishedDeployments {
  #read = null;
  #until = -Infinity;

  constructor({ fetchImpl = directFetch, timeoutMs = 3000, keepMs = 600_000, retryMs = 60_000, now = () => performance.now() } = {}) {
    Object.assign(this, { fetchImpl, timeoutMs, keepMs, retryMs, now });
  }

  /** The list, or null when it cannot be read within timeoutMs. Never rejects. Concurrent calls share one read. */
  get() {
    if (this.now() < this.#until) return this.#read;
    this.#until = Infinity; // until this read ends
    this.#read = this.#fetch().then(
      (list) => {
        this.#until = this.now() + this.keepMs;
        return list;
      },
      () => {
        this.#until = this.now() + this.retryMs;
        return null;
      },
    );
    return this.#read;
  }

  async #fetch() {
    const res = await this.fetchImpl(PUBLISHED_DEPLOYMENTS, { signal: AbortSignal.timeout(this.timeoutMs) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = Buffer.from(await res.arrayBuffer());
    if (body.length > MAX_BYTES) throw new Error(`larger than ${MAX_BYTES} bytes`);
    return JSON.parse(body.toString('utf8'));
  }
}
