// Verify-before-send: a TLS connection to a 0G Private Computer gateway is used only
// once the certificate it presents is shown, from the gateway's own evidence, to have
// been obtained inside an attested CVM running an approved OS image and an approved
// compose (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md V1–V6, with collateral fetched now),
// and that its CA has not revoked it (§6.4), which is how a retired release stops being
// trusted before its certificates expire.
//
// Why this is enough: the certificate's private key was generated inside the CVM and
// never leaves it (dstack-ingress), and the quote binds the bundle that names this
// certificate. A connection that completes a TLS handshake with that certificate
// therefore ends inside that CVM — whatever DNS, the CDN or the network did.
//
// Runtime: dstack (on Phala Cloud today; on GCP the same code applies, with that
// image's OS_IMAGE record). Other runtimes (tapp) need their own evidence adapter.

import { X509Certificate } from 'node:crypto';
import { Agent, Client, Dispatcher1Wrapper, EnvHttpProxyAgent, Pool, ProxyAgent, Request, buildConnector, errors, fetch as undiciFetch, request } from 'undici';
import { verifyRecord } from './record.js';
import { sha256hex, pemCertificates } from '../attest/x509.js';
import { checkRevocation } from '../attest/crl.js';
import { checkQuoteNow } from '../attest/dcap.js';
import { Registry } from '../attest/registry.js';
import { PUBLISHED_DEPLOYMENTS, PublishedDeployments } from '../attest/published.js';
import { DOMAIN_ENVIRONMENTS } from './domains.js';
import { ReleaseList } from './releases.js';
import { parseManifest } from '../dstack/evidence.js';
import { OS_IMAGES } from '../dstack/osimages.js';

const MAX_FILE = 1 << 20;
const EVIDENCE = '/evidences/';
const APP_COMPOSE = '/v1/gateway/app-compose';
const PACKAGE = '@0gfoundation/pc-gateway-verify';

/**
 * A live check's status (GATEWAY-EVIDENCE.md §6.3): the record's outcome, and what the CA
 * says of the certificate. The latter only ever takes `attested` away: a revocation is no
 * excuse for evidence that fails, and one that could not be looked up is not a pass.
 */
export function liveStatus(outcome, revocation) {
  if (outcome === 'fail') return 'attestation_failed';
  if (outcome !== 'pass') return 'attestation_incomplete';
  if (revocation?.state === 'revoked') return 'revoked';
  return revocation?.state === 'not_revoked' ? 'attested' : 'attestation_incomplete';
}

export class GatewayNotAttested extends Error {
  constructor(domain, result) {
    const bad = (result.steps || []).map((s, i) => [i, s]).filter(([, s]) => s && s.outcome !== 'pass' && s.outcome !== 'skipped');
    const findings = bad.map(([i, s]) => `V${i + 1} ${s.outcome}: ${s.detail}`);
    const rc = result.revocation;
    if (rc?.state === 'revoked') findings.unshift(rc.detail);
    else if (rc && rc.state !== 'not_revoked') findings.push(`whether its CA revoked it is not known: ${rc.detail}`);
    if (result.registryReplaced) findings.push(result.registryReplaced.detail);
    const why = findings.join('; ') || result.error || 'unknown';
    super(`${domain}: the certificate it serves (${result.certSha256 || '?'}) is not attested (${result.status}): ${why}`);
    this.result = result;
  }
}

/**
 * The check did not finish within the time the connection had: its connect timeout
 * (undici's connectTimeout, 10 s by default), counted from the start of the connection.
 * The check goes on without the connection, and an attested verdict is kept, so a retry
 * can use it. It is undici's ConnectTimeoutError, as a slow handshake would be.
 */
export class GatewayCheckTimeout extends errors.ConnectTimeoutError {
  constructor(domain, timeoutMs) {
    super(`${domain}: the check of its certificate did not finish within the connect timeout (${timeoutMs} ms); it goes on, and a retry uses its verdict`);
    this.name = 'GatewayCheckTimeout';
    Object.assign(this, { domain, timeoutMs });
  }

  // ConnectTimeoutError answers instanceof by a brand every undici connect timeout
  // carries, and a subclass inherits that: without this, a handshake that timed out
  // would pass for a check that did. This class, and its own subclasses, by prototype.
  static [Symbol.hasInstance](x) {
    return Function.prototype[Symbol.hasInstance].call(this, x);
  }
}

// undici's connect timeout, as buildConnector reads it: none given is 10 s, 0 none.
const DEFAULT_CONNECT_TIMEOUT = 10_000;
const connectTimeoutOf = (connect, pool = {}) =>
  (connect && typeof connect === 'object' && connect.timeout != null ? connect.timeout : pool.connectTimeout) ?? DEFAULT_CONNECT_TIMEOUT;

// TLS for every connection to a gateway: WebPKI on, and no session resumption, so each
// connection presents its certificate in a full handshake.
function gatewayTls(ca) {
  return { ...(ca ? { ca } : {}), rejectUnauthorized: true, maxCachedSessions: 0 };
}

// A connect function as given, or one built from connector options the way undici's
// Pool builds it (its tls, timeout and socket options, then `connect`), with the
// gateway's TLS policy over them.
function toConnector(connect, pool = {}) {
  if (typeof connect === 'function') return connect;
  const { tls, allowH2, socketPath, connectTimeout, autoSelectFamily, autoSelectFamilyAttemptTimeout } = pool;
  return buildConnector({
    ...(tls && typeof tls === 'object' ? tls : {}),
    allowH2,
    socketPath,
    timeout: connectTimeout,
    ...(typeof autoSelectFamily === 'boolean' ? { autoSelectFamily, autoSelectFamilyAttemptTimeout } : {}),
    ...connect,
    ...gatewayTls(),
  });
}

/** An undici `factory` whose pools connect through wrap(their connect, their connect timeout). */
function factoryWith(wrap) {
  return (origin, opts = {}) => {
    const o = { ...opts, connect: wrap(toConnector(opts.connect, opts), connectTimeoutOf(opts.connect, opts)) };
    return o.connections === 1 ? new Client(origin, o) : new Pool(origin, o);
  };
}

// ProxyAgent options from a `proxy` option, refusing what would bypass the check:
// undici sends a SOCKS proxy's connections past `factory`. For 'env', the proxies are
// resolved as EnvHttpProxyAgent resolves them (its options, then the environment).
function proxyOptions(proxy, { httpProxy, httpsProxy } = {}) {
  const p = typeof proxy === 'string' || proxy instanceof URL ? { uri: String(proxy) } : { ...proxy };
  const env = process.env;
  const uris = proxy === 'env' ? [httpProxy ?? env.http_proxy ?? env.HTTP_PROXY, httpsProxy ?? env.https_proxy ?? env.HTTPS_PROXY] : [p.uri];
  for (const uri of uris.filter(Boolean)) {
    const { protocol } = new URL(String(uri));
    if (protocol !== 'http:' && protocol !== 'https:') {
      throw new Error(`proxy ${protocol}// is not supported: only an HTTP CONNECT proxy is (a SOCKS proxy would bypass the check)`);
    }
  }
  return p;
}

/**
 * A dispatcher whose connections are all made through wrap(connect): directly, or
 * through an HTTP CONNECT proxy ('env': HTTPS_PROXY / HTTP_PROXY / NO_PROXY). A tunnel
 * carries the TLS handshake unopened, so the certificate wrap sees is the gateway's
 * own; a proxy that opens TLS presents its own certificate instead, and that is what
 * wrap then sees.
 */
function gatewayAgent(wrap, { ca, proxy, ...agentOptions } = {}) {
  // The dispatcher's factory is what puts wrap on every connection, so one given
  // alongside would replace the check: refused, not silently dropped.
  if (agentOptions.factory !== undefined) {
    throw new TypeError('factory cannot be given here: it would replace the check. Use verifiedFactory() in an Agent of your own');
  }
  const tlsOpts = gatewayTls(ca);
  const { connect, tls, requestTls, ...rest } = agentOptions;
  if (!proxy) {
    // Connector options (connect, tls) are kept, under the gateway's policy. A connect
    // function of your own is wrapped and used as it is: its own trust roots, and if it
    // resumes sessions, refused connections. Ours last: nothing alongside replaces them.
    return new Agent({
      ...rest,
      ...(tls !== undefined ? { tls } : {}),
      connect: typeof connect === 'function' ? connect : { ...connect, ...tlsOpts },
      factory: factoryWith(wrap),
    });
  }
  const p = proxyOptions(proxy, agentOptions);
  // The target's TLS options, wherever they were given, under the gateway's policy, so
  // that nothing given alongside turns session resumption back on.
  const targetTls = {
    ...(tls && typeof tls === 'object' ? tls : {}),
    ...requestTls,
    ...(typeof connect === 'function' ? {} : connect),
    ...p.requestTls,
    ...tlsOpts,
  };
  // proxyTunnel: plain http through the tunnel too, so that it reaches wrap and is
  // refused there instead of being forwarded by the proxy. Ours last: no option given
  // alongside replaces the proxy, the tunnel or the factory.
  const ours = { proxyTunnel: true, factory: factoryWith(wrap), requestTls: targetTls };
  const direct = typeof connect === 'function' ? { connect } : {};
  if (proxy === 'env') return new EnvHttpProxyAgent({ ...rest, ...direct, ...ours });
  return new ProxyAgent({ ...rest, ...p, ...ours });
}

/**
 * The ways to the CA's CRL behind `proxy`, in the order to try them. Its address is plain
 * http, which a proxy is asked to forward, as is usual, and then to tunnel (CONNECT), which
 * is all some proxies do. HTTP_PROXY is the variable for it. Where the environment sets only
 * HTTPS_PROXY, some networks let http out directly and others mean that proxy for
 * everything: it is tried first (it answers, where a firewall says nothing), then the
 * direct way. (For a host in NO_PROXY each of these is direct.)
 */
function crlAgents(proxy) {
  const p = proxyOptions(proxy);
  if (proxy !== 'env') return [false, true].map((proxyTunnel) => new ProxyAgent({ ...p, proxyTunnel }));
  const env = process.env;
  const http = env.http_proxy ?? env.HTTP_PROXY;
  const httpProxy = http ?? env.https_proxy ?? env.HTTPS_PROXY;
  const agents = httpProxy ? [false, true].map((proxyTunnel) => new EnvHttpProxyAgent({ httpProxy, proxyTunnel })) : [];
  if (!httpProxy || http === undefined) agents.push(new EnvHttpProxyAgent());
  return agents;
}

const peerCertificate = (socket) => (typeof socket?.getPeerCertificate === 'function' ? socket.getPeerCertificate(false)?.raw : undefined);

/** The leaf a TLS handshake with domain presents now. No request is sent. */
async function handshake(domain, { port = 443, timeoutMs, ca, proxy }) {
  let leaf;
  const read = new Error('certificate read');
  const agent = gatewayAgent(
    (connect) => (opts, cb) =>
      connect(opts, (err, socket) => {
        if (err) return cb(err);
        leaf = peerCertificate(socket);
        socket.destroy();
        cb(read);
      }),
    { ca, proxy },
  );
  try {
    await request(`https://${domain}:${port}/`, { dispatcher: agent, signal: AbortSignal.timeout(timeoutMs) }).catch((e) => {
      if (e !== read) throw e;
    });
    if (!leaf) throw new Error(`${domain} presented no certificate`);
    return Buffer.from(leaf);
  } finally {
    agent.close().catch(() => {});
  }
}

/**
 * An undici dispatcher whose every connection must present the certificate whose
 * SHA-256 is certSha256. A deployment can be several CVMs behind one name, each with
 * its own certificate, so a connection that lands on another is closed and retried.
 */
function pinnedAgent(certSha256, { ca, proxy, tries = 6 }) {
  const pin = (connect) => (opts, cb) => {
    if (opts.protocol !== 'https:') return cb(new Error('only https'));
    let left = tries;
    const attempt = () =>
      connect(opts, (err, socket) => {
        if (err) return cb(err);
        const raw = peerCertificate(socket);
        const got = raw ? sha256hex(raw) : 'none';
        if (got === certSha256) return cb(null, socket);
        socket.destroy();
        if (--left > 0) return attempt();
        cb(new Error(`could not reach the replica serving certificate ${certSha256} (last: ${got})`));
      });
    attempt();
  };
  return gatewayAgent(pin, { ca, proxy });
}

async function get(dispatcher, url, signal) {
  const res = await request(url, { dispatcher, signal, headers: { accept: '*/*' } });
  if (res.statusCode !== 200) {
    await res.body.dump();
    const e = new Error(`GET ${new URL(url).pathname} returned ${res.statusCode}`);
    e.status = res.statusCode;
    throw e;
  }
  const chunks = [];
  let n = 0;
  for await (const c of res.body) {
    n += c.length;
    if (n > MAX_FILE) throw new Error(`GET ${new URL(url).pathname}: larger than ${MAX_FILE} bytes`);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

/**
 * Verifies gateways and remembers the verdict per certificate.
 *
 * options:
 *   env          'staging' | 'mainnet' (default: from the domain, for the pinned domains)
 *   rpcUrl       JSON-RPC endpoint for the registry's chain (default: the public one)
 *   pccsUrl      PCCS for collateral (default: Intel PCS)
 *   osImages     the stand-in's OS images (default: src/pins/osimages.json)
 *   releases     the stand-in's approved composes [{label, content}] (default: fetched
 *                from GitHub when first needed, and again when a compose matches none
 *                of them; only where the registry does not decide)
 *   releasesRefreshMs  the least time between two reads of that list (default 1 min;
 *                after a failed read, 5 s, doubling up to it)
 *   ttlMs        how long an attested verdict is reused (default 10 min; never past
 *                the certificate's notAfter). A failed verdict is not cached.
 *   ca           extra trust roots for the WebPKI check (default: Node's), and for the
 *                path to the CA whose CRL is read
 *   proxy        an HTTP CONNECT proxy for the connections to the gateway itself (its
 *                certificate and evidence) and to its CA's CRL host: a URL, 'env'
 *                (HTTPS_PROXY, HTTP_PROXY and NO_PROXY, as undici's EnvHttpProxyAgent
 *                reads them), or undici ProxyAgent options. SOCKS proxies are refused.
 *                The chain, Intel PCS and GitHub are read through undici's global
 *                dispatcher: in a network that only has a proxy, point that at the
 *                proxy too (setGlobalDispatcher). Without `proxy`, so is the CRL.
 *
 * An option given as undefined keeps its default.
 */
export class GatewayVerifier {
  constructor(options = {}) {
    this.o = { ttlMs: 10 * 60_000, timeoutMs: 30_000, releasesRefreshMs: 60_000 };
    for (const [k, v] of Object.entries(options)) if (v !== undefined) this.o[k] = v;
    if (this.o.proxy) proxyOptions(this.o.proxy);
    this.cache = new Map(); // `${domain} ${certSha256}` -> { result, until }
    this.inflight = new Map();
    this.published = new PublishedDeployments();
    this.releaseList = new ReleaseList({ refreshMs: this.o.releasesRefreshMs, timeoutMs: this.o.timeoutMs });
  }

  #env(domain) {
    const known = DOMAIN_ENVIRONMENTS[domain];
    const env = this.o.env ?? known;
    if (!env) throw new Error(`no registry environment is known for ${domain}: pass env`);
    if (known && env !== known) throw new Error(`${domain} belongs to the ${known} registry, not ${env}`);
    if (!known && env === 'mainnet') throw new Error('only router-api.0g.ai is judged by the mainnet registry');
    return env;
  }

  /** The cached verdict for this certificate, if still fresh. */
  cached(domain, certSha256) {
    const key = `${domain.toLowerCase()} ${certSha256}`;
    const c = this.cache.get(key);
    if (c && Date.now() < c.until) return c.result;
    if (c) this.cache.delete(key);
    return null;
  }

  /**
   * Verifies the certificate with SHA-256 certSha256 that domain serves (or, without
   * one, whichever it serves now). Throws GatewayNotAttested unless it is attested.
   * Concurrent calls for one certificate share one check.
   *
   * timeoutMs bounds the wait for the verdict (none: as long as the check takes). Past
   * it, ensure throws GatewayCheckTimeout, but the check is not cut short: it is shared
   * with other callers, it goes on, and an attested verdict is kept for the next call.
   * (Without the handshake that certSha256 saves, timeoutMs covers only the wait.)
   */
  async ensure(domain, certSha256, { timeoutMs } = {}) {
    domain = domain.toLowerCase();
    if (!certSha256) certSha256 = sha256hex(await handshake(domain, this.o));
    const hit = this.cached(domain, certSha256);
    if (hit) return hit;
    const key = `${domain} ${certSha256}`;
    if (!this.inflight.has(key)) {
      this.inflight.set(key, this.verify(domain, certSha256).finally(() => this.inflight.delete(key)));
    }
    const result = await waitFor(this.inflight.get(key), timeoutMs, () => new GatewayCheckTimeout(domain, timeoutMs));
    if (result.status !== 'attested') throw new GatewayNotAttested(domain, result);
    return result;
  }

  /** One full check of the certificate certSha256 that domain serves. Never throws for a finding. */
  async verify(domain, certSha256) {
    domain = domain.toLowerCase();
    const began = this.releaseList.now(); // a release list read before this may predate the release it runs
    const signal = AbortSignal.timeout(this.o.timeoutMs);
    const agent = pinnedAgent(certSha256, this.o);
    const base = `https://${domain}`;
    const files = new Map();
    const result = { domain, certSha256, checkedAt: Math.floor(Date.now() / 1000) };
    try {
      // The bundle, over connections that present exactly this certificate.
      try {
        const manifest = await get(agent, `${base}${EVIDENCE}sha256sum.txt`, signal);
        files.set('sha256sum.txt', manifest);
        for (const name of parseManifest(manifest).keys()) {
          files.set(name, await get(agent, `${base}${EVIDENCE}${encodeURIComponent(name)}`, signal));
        }
        files.set('quote.json', await get(agent, `${base}${EVIDENCE}quote.json`, signal));
      } catch (e) {
        return { ...result, status: 'attestation_incomplete', error: `evidence: ${e.message}`, steps: [] };
      }

      const env = this.#env(domain);
      const revoked = this.#checkRevocation(files.get(`cert-${domain}.pem`), certSha256); // while the rest runs
      const registry = new Registry(env, { rpcUrl: this.o.rpcUrl });
      const cfg = {
        registry,
        osImages: this.o.osImages ?? OS_IMAGES,
        releases: this.o.releases,
        // Read only when the stand-in decides V6, and kept by the verifier.
        loadReleases: () => this.releaseList.get(),
        reloadReleases: this.o.releases ? undefined : () => this.releaseList.refresh(began),
      };
      const r = await verifyRecord({
        domain,
        certDir: certSha256,
        quoteDir: sha256hex(files.get('quote.json')),
        live: true,
        read: (name) => files.get(name) ?? null,
        checkQuote: (raw) => this.#checkQuoteNow(raw),
        // Only the stand-in reads the app-compose; the registry decides by the hash alone.
        // Its own deadline: the evidence's may be spent by now, after collateral, the
        // chain and the release list.
        readAppCompose: () => get(agent, `${base}${APP_COMPOSE}`, AbortSignal.timeout(this.o.timeoutMs)).catch(() => null),
        cfg,
      });

      const [revocation, registryReplaced] = await Promise.all([revoked, this.#registryReplaced(registry, r)]);
      const status = liveStatus(r.outcome, revocation);
      const out = { ...result, ...r, status, ...(revocation ? { revocation } : {}), ...(registryReplaced ? { registryReplaced } : {}) };
      if (status === 'attested') {
        const leaf = pemCertificates(files.get(`cert-${domain}.pem`))[0];
        const notAfter = Date.parse(new X509Certificate(leaf).validTo);
        this.cache.set(`${domain} ${certSha256}`, { result: out, until: Math.min(Date.now() + this.o.ttlMs, notAfter) });
      }
      return out;
    } finally {
      agent.close().catch(() => {});
    }
  }

  // Where the registry refused: whether that is because it has been replaced by one this
  // version does not know. It explains the refusal, and changes nothing in it: see
  // attest/published.js.
  async #registryReplaced(registry, r) {
    if (![r.osImageApproval, r.composeApproval].some((v) => v?.outcome === 'rejected')) return null;
    const by = await registry.replacement(await this.published.get(), r.issued);
    if (!by) return null;
    return {
      ...by,
      detail:
        `the ${registry.env} registry has been replaced: certificates issued since block ${by.fromBlock}, as this one was, are judged by ` +
        `${by.address} (${PUBLISHED_DEPLOYMENTS}), which this version of ${PACKAGE} does not know. That may be the only reason ` +
        `for this refusal: upgrade ${PACKAGE}`,
    };
  }

  // §6.4, from the CRL the certificate names, as the CA serves it now. Null when the
  // bundle does not hold the certificate, which fails V1. Never rejects: it runs beside
  // the rest of the check, where nothing would handle that yet, which ends the process.
  async #checkRevocation(certFile, certSha256) {
    let chain;
    try {
      chain = pemCertificates(certFile);
    } catch {
      return null;
    }
    if (sha256hex(chain[0]) !== certSha256) return null;
    let agents = [];
    try {
      if (this.o.proxy) agents = crlAgents(this.o.proxy);
      const ways = agents.length > 0 ? agents.map((dispatcher) => (url, init) => undiciFetch(url, { ...init, dispatcher })) : undefined;
      return await checkRevocation(chain, { ca: [this.o.ca ?? []].flat(), ways, timeoutMs: this.o.timeoutMs });
    } catch (e) {
      return { state: 'unknown', detail: `the revocation check could not be made: ${e.message}` };
    } finally {
      for (const a of agents) a.destroy().catch(() => {}); // a CONNECT nothing answers outlives its request
    }
  }

  // V2, live: DCAP with collateral as Intel serves it now, at now. This is also the
  // revocation check (§6.2): a PCK certificate revoked since fails here.
  async #checkQuoteNow(raw) {
    return checkQuoteNow(raw, { pccsUrl: this.o.pccsUrl, signal: AbortSignal.timeout(this.o.timeoutMs) });
  }
}

// p, or timeout() once ms have passed (ms null or undefined: no limit). The timer does
// not keep the process alive.
function waitFor(p, ms, timeout) {
  if (ms == null) return p;
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(timeout()), Math.max(ms, 0));
    timer.unref?.();
  });
  return Promise.race([p, late]).finally(() => clearTimeout(timer));
}

// The gateway domains a dispatcher accepts. By default every domain the SDK knows a
// registry environment for, each judged by its own (mainnet by mainnet's).
function gatewayDomains(domains) {
  domains ??= Object.keys(DOMAIN_ENVIRONMENTS);
  // URL hostnames arrive lowercased.
  const allowed = new Set((typeof domains === 'string' ? [domains] : [...domains]).map((d) => String(d).toLowerCase()));
  if (allowed.size === 0) throw new Error('no gateway domains: leave `domains` out for the known ones');
  return allowed;
}

// connect -> a connect that hands a connection over only once its certificate is
// attested. undici's connect timeout ends with the TLS handshake, so the check keeps to
// what is left of it (timeoutMs from the start of the connection; 0: no limit).
function verifying(allowed, verifier) {
  return (connect, timeoutMs = DEFAULT_CONNECT_TIMEOUT) => (opts, cb) => {
    if (opts.protocol !== 'https:') return cb(new Error('gateway connections must be https'));
    const host = String(opts.hostname).toLowerCase();
    if (!allowed.has(host)) return cb(new Error(`${opts.hostname} is not a configured gateway`));
    const deadline = timeoutMs ? performance.now() + timeoutMs : null;
    connect(opts, (err, socket) => {
      if (err) return cb(err);
      const raw = peerCertificate(socket);
      if (!raw) {
        // Node gives a resumed TLS session no peer certificate, and resuming a session
        // whose certificate was refused must not pass: so no resumption, ever.
        const why = socket?.isSessionReused?.() ? 'a resumed TLS session presents none (build the connector with maxCachedSessions: 0)' : 'none was presented';
        socket?.destroy();
        return cb(new Error(`${host}: no certificate to check: ${why}`));
      }
      const left = deadline === null ? undefined : Math.round(deadline - performance.now());
      verifier.ensure(host, sha256hex(raw), { timeoutMs: left }).then(
        () => cb(null, socket),
        (e) => {
          socket.destroy();
          cb(e);
        },
      );
    });
  };
}

/**
 * Puts the verify-before-send check into a dispatcher of your own. Wraps an undici
 * connect function (or connector options, or nothing for the defaults) so that a
 * connection is handed to undici only once the certificate it presents is attested
 * (GatewayVerifier.ensure); otherwise it is closed and the request fails with
 * GatewayNotAttested. Plain http and hosts not in `domains` are refused.
 *
 *   new Pool(origin, { connect: verifiedConnect() })
 *
 * The check is on the certificate the TLS layer of `connect` presents, so it holds for
 * any connect that does the TLS handshake itself, through a tunnel or not. A connect
 * function of your own must not resume TLS sessions (maxCachedSessions: 0): a resumed
 * session presents no certificate, so its connections are refused. Options given as
 * an object get that by default.
 *
 * options: domains (default: every known gateway domain), verifier (default: a new one;
 * share one across dispatchers so that they share its verdicts), connectTimeout (ms,
 * for a connect function: how long a connection, check included, may take; default
 * connect.timeout for options, else undici's 10 s; 0: no limit). A check that takes
 * longer fails the connection with GatewayCheckTimeout.
 */
export function verifiedConnect(connect, { domains, verifier = new GatewayVerifier(), connectTimeout } = {}) {
  return verifying(gatewayDomains(domains), verifier)(toConnector(connect), connectTimeoutOf(connect, { connectTimeout }));
}

/**
 * The same, as an undici `factory`: it reaches every connection an Agent makes, and
 * every tunnelled connection of a ProxyAgent or EnvHttpProxyAgent. For those two, set
 * `proxyTunnel: true` (otherwise plain http is forwarded by the proxy without reaching
 * the check) and `requestTls: { maxCachedSessions: 0 }`, and use an HTTP proxy, not a
 * SOCKS one (undici does not use `factory` for SOCKS). createGatewayDispatcher({ proxy })
 * does all of that.
 *
 *   new Agent({ factory: verifiedFactory() })
 */
export function verifiedFactory({ domains, verifier = new GatewayVerifier() } = {}) {
  return factoryWith(verifying(gatewayDomains(domains), verifier));
}

/**
 * An undici dispatcher for talking to gateways: every new connection is held until
 * the certificate it presents is attested (GatewayVerifier.ensure), and closed with a
 * GatewayNotAttested error otherwise. Hosts not in `domains` are refused.
 *
 * options: domains (default: every known gateway domain); verifier (default: a new
 * one, given ca and proxy); ca; proxy (see GatewayVerifier); the rest are Agent (or,
 * with proxy, ProxyAgent) options, except `factory`, which is refused: the
 * dispatcher's own is what runs the check (verifiedFactory() is for an Agent of your
 * own). connect and tls options are kept, under the gateway's TLS policy; a connect
 * function is wrapped and used as it is (its own TLS settings; ca is not added to it).
 *
 * It works with undici's fetch and request, and with Node's own fetch. Only a client
 * that uses one of them is checked: one whose fetch ignores the dispatcher (node-fetch,
 * which the OpenAI client v4 defaults to) sends unchecked. A dispatcher you build with
 * verifiedFactory or verifiedConnect, or compose from this one, is plain undici 8: for
 * Node's own fetch, wrap it in undici's Dispatcher1Wrapper.
 */
export function createGatewayDispatcher({ domains, verifier, ca, proxy, ...agentOptions } = {}) {
  const wrap = verifying(gatewayDomains(domains), verifier ?? new GatewayVerifier({ ca, proxy }));
  return eitherHandlers(gatewayAgent(wrap, { ...agentOptions, ca, proxy }));
}

/**
 * A fetch whose every request goes through a gateway dispatcher
 * (createGatewayDispatcher with these options). Give it to any client that takes a
 * `fetch` (the OpenAI client of any version, Anthropic's, the AI SDK's providers), or
 * call it as fetch. This is the form to use with a client: one given only a
 * dispatcher may not pass it on (the OpenAI client v4 has no fetchOptions, and its
 * default fetch, node-fetch, ignores a dispatcher), and then nothing is checked.
 *
 * It is undici's fetch, not the global one, which other code can replace. A
 * `dispatcher` in a call's options is overridden: a request cannot step around the
 * check. gatewayFetch.dispatcher is the dispatcher; gatewayFetch.close() closes it.
 */
export function createGatewayFetch(options = {}) {
  const dispatcher = createGatewayDispatcher(options);
  const gatewayFetch = (input, init) => {
    const [url, opts] = asUndiciInput(input, init);
    return undiciFetch(url, { ...opts, dispatcher });
  };
  return Object.assign(gatewayFetch, { dispatcher, close: () => dispatcher.close() });
}

// undici's fetch takes its own Request, not one made by Node's own fetch (another
// undici), so such a Request is passed on as its parts.
function asUndiciInput(input, init) {
  if (typeof input === 'string' || input instanceof URL || input instanceof Request || typeof input?.url !== 'string') return [input, init];
  const { url, method, headers, body, signal, redirect, keepalive, integrity } = input;
  return [url, { method, headers, body, signal, redirect, keepalive, integrity, ...(body ? { duplex: 'half' } : {}), ...init }];
}

// Node's own fetch runs on the undici Node bundles (6 in Node 22), which hands a
// dispatcher handlers of the older interface; an undici 8 dispatcher refuses them
// ("invalid onRequestStart method"). This one takes both: older ones go through
// undici's Dispatcher1Wrapper (which also keeps them on HTTP/1.1, as it does for the
// global dispatcher), so globalThis.fetch, and clients whose default fetch it is, can
// be given it as it is. Either way a request reaches the same agent, and its
// connections the same check.
function eitherHandlers(agent) {
  const dispatch = agent.dispatch.bind(agent);
  const older = new Dispatcher1Wrapper({ dispatch });
  agent.dispatch = (opts, handler) => (typeof handler?.onRequestStart === 'function' ? dispatch(opts, handler) : older.dispatch(opts, handler));
  return agent;
}
