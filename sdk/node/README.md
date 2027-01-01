# sdk/node: 0g-gateway-verify (prototype)

Verify **before sending** that a TLS connection to a 0G Private API gateway ends
inside an attested CVM running an approved OS image and an approved compose. The
trust site and `pcverify` answer "was this gateway attested?" after the fact; this
answers it on the connection a request is about to use, and refuses the connection
otherwise.

```js
import OpenAI from 'openai';
import { createGatewayFetch } from '@0gfoundation/0g-gateway-verify';

const fetch = createGatewayFetch();   // accepts the known gateway domains
const client = new OpenAI({
  baseURL: 'https://router-api.0g.ai/v1',
  apiKey: process.env.ZG_API_KEY,
  fetch,
});

// Or call it yourself:
await fetch('https://router-api.0g.ai/v1/models', { headers: { authorization: `Bearer ${process.env.ZG_API_KEY}` } });
```

`createGatewayFetch` is undici's `fetch` bound to a gateway dispatcher
(`createGatewayDispatcher`, the same options; `fetch.dispatcher` is it, and
`fetch.close()` closes it). Any client that takes a `fetch` takes it: the OpenAI
client of any version, Anthropic's, the AI SDK's providers.

**Give a client the fetch, not the dispatcher.** The check runs only where the
dispatcher is used, and a client that does not pass it on sends its requests
unchecked, without an error. The OpenAI client v4 is one: it has no `fetchOptions`,
and its default fetch on Node is node-fetch, which ignores a dispatcher. So are
axios, got and `https.request`. The dispatcher itself works with undici's `fetch`
and `request` and with Node's own `fetch` (`fetch(url, { dispatcher })`).

Each new connection is held after the TLS handshake until the certificate it
presents is attested. If it is not, the connection is closed before any byte of the
request is written, and the call fails with an `APIConnectionError` whose cause is a
`GatewayNotAttested` naming the step that did not pass. The verdict is kept per
certificate (10 minutes by default, never past `notAfter`), so the check costs one
round of fetches per certificate, not per request. A failed verdict is not kept.
Runnable: [`examples/openai.mjs`](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/node/examples/openai.mjs), and behind a proxy
[`examples/proxy.mjs`](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/node/examples/proxy.mjs).

The check is part of connecting, so it has the connection's connect timeout (undici's
`connectTimeout`, 10 s unless you pass another to `createGatewayFetch`), counted from
the start of the connection. A check that takes longer fails the request with a
`GatewayCheckTimeout`, which is undici's `ConnectTimeoutError`, and nothing is sent. The
check itself goes on and its verdict is kept, so a retry uses it (the OpenAI client
retries a connection error twice by default). To keep the first check off the first
request, run it before: `await verifier.ensure('router-api.0g.ai')`, with that
`verifier` passed to `createGatewayFetch({ verifier })`.

```sh
npx @0gfoundation/0g-gateway-verify router-api.0g.ai    # the same check, from a shell
```

`domains` sets the hosts the dispatcher accepts (default: every domain in
`DOMAIN_ENVIRONMENTS`, each judged by its own registry; another domain needs a
verifier given its `env`). Any other host, and plain `http`, is refused before
connecting.

### Next.js

The package has to stay out of Next.js's bundle, where it cannot find its data files and
the build fails ("Failed to collect page data"). In `next.config.mjs`:

```js
export default {
  serverExternalPackages: ['@0gfoundation/0g-gateway-verify'], // Next.js 15
  // Next.js 14: experimental: { serverComponentsExternalPackages: ['@0gfoundation/0g-gateway-verify'] },
};
```

Next.js 16 builds without it. It runs on the server only, in the Node.js runtime, not Edge.

### Proxies, and your own dispatcher

```js
createGatewayFetch({ proxy: 'http://proxy.corp:3128' });  // or 'env': HTTPS_PROXY / NO_PROXY; createGatewayDispatcher takes it too
```

Through an HTTP CONNECT proxy the TLS handshake still runs between this client and
the CVM, inside the tunnel: the proxy relays ciphertext and learns the host name, as
any network hop does. A proxy that **opens** TLS (corporate TLS inspection) presents
its own certificate, which is not the attested one, so the connection is refused
before the request is written, even when the machine trusts the proxy's CA. Such a
network has to exempt the gateway domains from inspection. SOCKS proxies are refused:
undici routes them past the hook the check sits in.

The verifier's own reads of the gateway (its certificate, `/evidences/`) and of the CA's
CRL follow `proxy`. The CRL's address is plain `http` (Let's Encrypt: `*.c.lencr.org`,
port 80): the proxy is asked to forward it, and if that does not get a CRL that can be
used, to tunnel to it (`CONNECT`). With `'env'` that proxy is `HTTP_PROXY`; where only
`HTTPS_PROXY` is set, that one, and then the CRL is read directly if neither gets it. If
checks come out incomplete with "CRL not obtained", no way is open: allow that host, or
set `HTTP_PROXY`.

The chain, Intel PCS and GitHub are read through undici's global dispatcher: where only
a proxy reaches the internet, set that too (`setGlobalDispatcher(new EnvHttpProxyAgent())`),
or every check comes out incomplete. The CLI's `--proxy` does both, and so does
[`examples/proxy.mjs`](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/node/examples/proxy.mjs). `globalThis.fetch` is not used, since
Next.js replaces it with one that caches, and a verdict needs the chain and the CRL as
they are now.

The check itself is a wrapper around undici's `connect`, for a dispatcher of your own:

```js
import { Agent, Pool } from 'undici';
import { verifiedConnect, verifiedFactory, GatewayVerifier } from '@0gfoundation/0g-gateway-verify';

const verifier = new GatewayVerifier();          // share one: dispatchers then share its verdicts;
                                                 // behind a proxy, give it the same { proxy }
new Pool('https://router-api.0g.ai', { connect: verifiedConnect({}, { verifier }) });
new Agent({ factory: verifiedFactory({ verifier }) });
```

A connect function of your own must not resume TLS sessions (`maxCachedSessions: 0`):
Node gives a resumed session no certificate, so such connections are refused. With
undici's `ProxyAgent` / `EnvHttpProxyAgent` and `verifiedFactory`, also set
`proxyTunnel: true` (else plain `http` is forwarded by the proxy without reaching the
check); `createGatewayFetch({ proxy })` and `createGatewayDispatcher({ proxy })` do
all of this. A verifier you pass to them fetches evidence its own way: give it the
same `proxy` (and `ca`). They refuse a `factory` (their own is the one that runs the
check: use `verifiedFactory` in an Agent of yours instead) and keep `connect` and
`tls` options under the gateway's TLS policy. A `connect` function is wrapped and
used as it is, with its own TLS settings. Interceptors compose on top as usual
(`dispatcher.compose(…)`).

`createGatewayDispatcher` takes requests from Node's own `fetch` too, which runs on
the older undici Node bundles. A dispatcher you build yourself, or compose from it,
is plain undici 8: use it with undici's `fetch`, or for Node's own wrap it in
undici's `Dispatcher1Wrapper`.

## What it checks

V1–V6 of 0g-pc-e2ee's
[`protocol/GATEWAY-EVIDENCE.md`](https://github.com/0gfoundation/0g-pc-e2ee/blob/main/protocol/GATEWAY-EVIDENCE.md),
on the bundle the gateway serves at `/evidences/`, fetched over connections that
present the same certificate:

| Step | Live |
|---|---|
| V1 | The bundle's leaf **is** the certificate this connection presented; the manifest's files match; the leaf names the domain. |
| V2 | DCAP: Intel signature chain, QE identity, TDX module, TCB `UpToDate` — with collateral fetched from Intel PCS now. A PCK revoked since fails here. |
| V3 | `report_data = SHA-256(sha256sum.txt) ‖ 0×32`. |
| V4 | The OS image (MRTD, RTMR1, RTMR2) is approved: by the registry where one is deployed, else by the pinned `osimages.json`. |
| V5 | The event log replays to RTMR3. |
| V6 | The compose hash (from `mr_config_id`, rebuilt for v3) is approved: by the registry for a certificate issued when it was (SCT time), else it equals a published release's `docker-compose.release.yml`. |

Why that is enough: the certificate's key is generated inside the CVM and never
leaves it, and the quote binds the bundle that names the certificate. A handshake
with that certificate ends in that CVM, whatever DNS, a CDN or the network did. A
TLS-intercepting proxy is refused at V1 even when the machine trusts its CA.

**Revocation** (§6.4). A live check also asks whether the certificate's CA has revoked
it, which is how a release that should no longer be used stops being trusted before its
certificates expire. It reads the CRL the certificate names, signed by the CA that issued
it. A certificate on it is refused (`revoked`), and so is one whose CRL cannot be read or
judged (`attestation_incomplete`), as when Intel PCS cannot be read. So a machine that
sends requests must reach the CA's CRL host, which for Let's Encrypt is **plain http, port
80** (`*.c.lencr.org`), directly or [through the proxy](#proxies-and-your-own-dispatcher).

A CA, or a proxy, that does not answer within 3 s counts as one that cannot be read, so
that the refused connection says so ("CRL not obtained from …") before its connect timeout
ends. Where there are several ways to the CRL, one that is slow keeps its 3 s, and the next
is tried beside it.

When a revocation takes effect here: once the CA has published it and the kept verdict has
run out (10 minutes, `ttlMs`), **for a client that gets the current CRL**. A CRL is trusted
for its signature, not for how it arrived, so someone who controls the client's network can
go on serving one from before the revocation until that expires, for Let's Encrypt about 9
days after it was issued (§6.4). A cache on the way, in a proxy or in the application, is
asked not to answer. A connection already open stays open.

The same code verifies archived records offline (`verifyArchivedCert`, which does not
look up revocation) and passes
every vector in 0g-pc-e2ee's `protocol/testdata/gateway-evidence`. Paths such as
`client/…` and `protocol/…` in the source comments are in
[0g-pc-e2ee](https://github.com/0gfoundation/0g-pc-e2ee), whose Go verifier
(`pcverify`) this ports.

## What it is pinned to

A verifier never takes these from the party it is verifying, so the package carries
them:

| Copy | Source | Kept equal by |
|---|---|---|
| `src/attest/pins/deployments.json` | [`contracts/deployments.json`](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/deployments.json) | `npm run sync-pins`; `test/pins.test.js` |
| `src/dstack/pins/osimages.json` | 0g-pc-e2ee `client/evidence/osimages.json` at web.yml's `PCVERIFY_REF` | `npm run sync-pins`; `test/pins.test.js` |
| `DOMAIN_ENVIRONMENTS` (`src/gateway/domains.js`) | [`web/src/lib/domains.json`](https://github.com/0gfoundation/0g-pc-trust/blob/main/web/src/lib/domains.json) | `test/pins.test.js` |

They are copies, not imports, because a published package cannot reach files
outside its directory. `osimages.json` is the stand-in for an environment with no
registry deployment. There is none today.

## Tests

```sh
git clone https://github.com/0gfoundation/0g-pc-e2ee ../../.e2ee   # once
git -C ../../.e2ee checkout <PCVERIFY_REF from .github/workflows/web.yml>
npm ci && npm test
```

or `PC_E2EE_DIR=/path/to/a/checkout npm test`. Without a checkout, the vector and
`osimages.json` tests are skipped; under CI they fail instead
([`sdk-node.yml`](https://github.com/0gfoundation/0g-pc-trust/blob/main/.github/workflows/sdk-node.yml) checks it out at that
commit). The dispatcher tests need `openssl` on the path.

`test/capture-parity.test.js` holds pcverify's verdict on about 165 damaged or
doctored versions of a vector's collateral capture, the one unsigned input of the
offline check, and requires this verifier to give the same; the table is the same as
the Python SDK's. After changing a case or moving `PCVERIFY_REF`, re-record them with
`node scripts/capture-parity.mjs` (needs Go and a checkout in `PC_E2EE_DIR`; it runs
pcverify's own code from it, and prints the table to paste into
`test/capture-cases.js`). `test/appcompose-parity.test.js` does the same for about
110 versions of its app-compose.json, which only its digest authenticates (the
gateway's operator writes it): `node scripts/appcompose-parity.mjs`, into
`test/appcompose-cases.js`. `test/evidence-parity.test.js` holds what pcverify reads in
about 165 versions of the other two files the gateway writes, its certificate file and
the JSON around its quote (the quote, the event log, a key-provider event):
`node scripts/evidence-parity.mjs`, into `test/evidence-cases.js`.
`test/revocation.test.js` runs [`../testdata/revocation`](https://github.com/0gfoundation/0g-pc-trust/tree/main/sdk/testdata/revocation), which
the [SDKs' README](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/README.md#consistency-across-languages) describes.

## Platforms

The evidence format is dstack's. dstack on Phala Cloud today and dstack on GCP later
are the same code; GCP's firmware gives a different MRTD/RTMR1/RTMR2, so it needs its
OS_IMAGE record (or `osimages.json` entry), and nothing else. tapp has a different
evidence format and needs its own adapter.

## Prototype limits

- **Timestamps** (§5.4, archive mode only) are not cryptographically verified: the
  vector test reads a Sigstore bundle's `integratedTime` once its digest matches. Live
  checks do not use timestamps.
- **Archived captures, certificate files and quote.json are read as pcverify reads
  them**, with one known gap: certificates and CRLs are parsed by `node:crypto` and
  `@peculiar/asn1-x509`, not Go's `crypto/x509` (a CRL's dates and the checks pcverify
  relies on are ported), so a malformed one that only one of the two parsers accepts
  can get a different verdict. A TCB Info or QE Identity that repeats its Intel-signed
  member (`tcbInfo`, `enclaveIdentity`, in any letter case) fails V2 in both, archived
  or live (§5.2).
- **The quote's PCK certificate chain** is read by dcap-qvl, which takes layouts
  go-tdx-guest refuses: bytes after the root (other than one NUL), or a chain without
  its root. Such a quote passes here, live and archived, and fails pcverify and the Go
  client; with a capture that also lacks an item it is *incomplete* here, *failed*
  there. The certificates are still verified up to Intel's root, which dcap-qvl pins.
- **TCB policy is strict** (`UpToDate`, as §6.2 requires). After an Intel TCB recovery,
  gateways fail V2 until their hosts are updated — clients then refuse them.
- **First connection per certificate** waits for evidence, Intel PCS, the CRL and the chain:
  about 1–3 s.
- **A registry contract that is replaced** needs a new version of this package: the
  contract's address is pinned in it, and never taken from anywhere else at runtime. When
  the registry refuses a certificate, the verifier reads the
  [published list](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/deployments.json) from `raw.githubusercontent.com`
  (3 s at most, then without it), and if a newer contract judges that certificate the error
  says to upgrade (`result.registryReplaced`). It stays refused. How a replacement is meant
  to go without breaking installed versions:
  [Replacing the contract](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/README.md#replacing-the-contract).
- **The stand-in**, for an environment with no registry deployment (there is none today),
  reads GitHub releases when first needed (every release's
  compose file, 8 at a time: a few seconds more on the first connection), and again
  when a compose matches none of them, so a release published after the client
  started is found. GitHub is read at most once a minute (`releasesRefreshMs`); after
  a failed read, again 5 s later, doubling up to that. Until it can be read again, a
  compose missing from a list read before the check began is *incomplete*, not
  *failed*: its release may be newer than the list. GitHub allows 60 anonymous
  API calls an hour per IP; set `GITHUB_TOKEN`.
- **Not a global dispatcher**: `setGlobalDispatcher` with it would refuse every
  other host the process talks to (the verifier's own Intel PCS reads among them).
  Give `createGatewayFetch` to the client that talks to the gateway.
- **Evidence is fetched over separate connections** pinned to the same certificate,
  not over the connection being verified; with several replicas behind one name it
  retries until one presents that certificate.
- **Size**: about 3,500 lines; 63 kB packed; 7 MB of dependencies installed, most
  of it `undici` (2.8 MB), which the dispatcher needs.
- **DCAP library**: `@phala/dcap-qvl` 0.7.5 (pure JS). Not `@phala/dcap-qvl-node` ≤0.3.3,
  which skips QE identity verification (GHSA-796p-j2gh-9m2q). `npm audit` reports a
  low-severity `elliptic` advisory; dcap-qvl uses `elliptic` only in browsers, Node
  uses `node:crypto`.
