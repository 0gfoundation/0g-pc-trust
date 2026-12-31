# sdk/python: 0g-gateway-verify (prototype)

Verify **before sending** that a TLS connection to a 0G Private API gateway ends
inside an attested CVM running an approved OS image and an approved compose. The
trust site and `pcverify` answer "was this gateway attested?" after the fact; this
answers it on the connection a request is about to use, and refuses the connection
otherwise. The Python counterpart of [`../node`](https://github.com/0gfoundation/0g-pc-trust/tree/main/sdk/node), with the same checks.

```python
import openai
from zg_gateway_verify.httpx2 import Client      # openai 3.x, anthropic 2.x
# from zg_gateway_verify.httpx import Client     # older clients, on httpx

client = openai.OpenAI(
    base_url="https://router-api.0g.ai/v1",
    api_key=os.environ["ZG_API_KEY"],
    http_client=Client(),                        # accepts the known gateway domains
)
```

`Client` and `AsyncClient` are the library's own `Client` / `AsyncClient` with a
checking transport, so they go wherever a client takes an `http_client`: OpenAI's
(`OpenAI`, `AsyncOpenAI`), Anthropic's, or your own calls (`Client().get(...)`). They
take the library's client options (`timeout`, `headers`, `http2`, `limits`, `proxy`,
`verify`, `cert`, `trust_env`, …) and its transport's (`retries`, `local_address`,
`socket_options`), except `transport` and `mounts`, which would replace
or bypass the check, and httpx 0.27's `proxies` (use `proxy`), which mounts an unchecked
transport. Pick the module of the library the client is built on: openai 3.x and
anthropic 2.x use httpx2 (openai 3.x takes an httpx client too; anthropic refuses one),
earlier versions httpx.

For a client of your own make, use `GatewayTransport` / `AsyncGatewayTransport` as its
`transport`, **give the proxy to the transport, not to the client**, and let
`check_client` confirm it:

```python
import httpx2
from zg_gateway_verify.httpx2 import GatewayTransport, check_client

client = check_client(httpx2.Client(transport=GatewayTransport(proxy="http://proxy.corp:3128"), timeout=60))
```

A client's own `proxy=` (or `mounts=`, or httpx 0.27's `proxies=`) mounts a transport
of the library's for every URL, and requests take it instead of the checked one:
unchecked, and without an error. `check_client` raises `TypeError` unless every
request the client makes goes through the check, and returns the client otherwise. It
reads where requests go from the library client's private attributes, so on a library
version that has moved them it raises `RuntimeError` ("this version is not
supported") rather than guess; `Client` and `AsyncClient` run it, so they refuse such
a version the same way.

Each new connection is held after the TLS handshake until the certificate it
presents is attested. If it is not, the connection is closed before any byte of the
request is written, and the call fails with the library's `ConnectError` (OpenAI's and
Anthropic's `APIConnectionError` around it) whose `__cause__` is a
`GatewayNotAttested` naming the step that did not pass, or a `GatewayRefused` for a
request refused by policy. The verdict is kept per certificate (10 minutes by
default, never past `notAfter`), so the check costs one round of fetches per
certificate, not per request. A failed verdict is not kept. Runnable:
[`examples/openai_chat.py`](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/python/examples/openai_chat.py), and behind a proxy
[`examples/proxy_chat.py`](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/python/examples/proxy_chat.py).

The check is part of connecting, so it has the connection's connect timeout (the
client's `timeout`, or the request's: 5 s in OpenAI's and Anthropic's clients),
counted from the start of the TLS handshake. A check that takes longer fails the
request with the library's `ConnectTimeout` (`__cause__`: `GatewayCheckTimeout`), and
nothing is sent. The check itself goes on and its verdict is kept, so a retry uses it
(OpenAI's and Anthropic's clients retry twice by default). The first check of a
certificate reads the evidence, the registry, Intel PCS and the CRL, which can take seconds; to
keep that off the first request, run it before:

```python
from zg_gateway_verify import GatewayVerifier

verifier = GatewayVerifier()
verifier.ensure("router-api.0g.ai")              # raises unless attested; the verdict is kept
client = openai.OpenAI(base_url=..., api_key=..., http_client=Client(verifier=verifier))
```

```sh
0g-gateway-verify router-api.0g.ai    # the same check, from a shell (or python -m zg_gateway_verify)
```

`domains` sets the hosts the client accepts (default: every domain in
`DOMAIN_ENVIRONMENTS`, each judged by its own registry; another domain needs a
verifier given its `env`). Any other host, plain `http`, and an `sni_hostname`
extension naming another host are refused before connecting.

**`releases` is only for an environment with no registry deployment**; there is none
today. V6 there compares the gateway's compose with the published releases, and this
prototype does not read that list (from GitHub) itself. Give the verifier the approved
composes, or every check is incomplete and every request refused:

```python
from zg_gateway_verify import GatewayVerifier, Release

verifier = GatewayVerifier(releases=[Release("release-2026.12.03.1", open("docker-compose.release.yml", "rb").read())])
client = openai.OpenAI(base_url=..., api_key=..., http_client=Client(verifier=verifier))
```

(`0g-gateway-verify --release LABEL=FILE` is the same.) A compose missing from that list
is *incomplete*, not *failed*: it may be a release newer than the list. Where the
registry decides V6, it is not needed.

### Async

```python
from zg_gateway_verify.httpx2 import AsyncClient

client = openai.AsyncOpenAI(base_url=..., api_key=..., http_client=AsyncClient())
```

The check runs in a worker thread (`anyio.to_thread`), so the event loop is not held
while evidence, Intel PCS and the chain are read. Concurrent connections presenting
one certificate share one check.

### Proxies, and your own verifier

```python
Client(proxy="http://proxy.corp:3128")   # without it: HTTPS_PROXY / ALL_PROXY / NO_PROXY
                                         # (else the system's), as httpx or httpx2 reads them
```

Through an HTTP CONNECT proxy, or an `https://` proxy, the TLS handshake with the
gateway still runs between this client and the CVM, inside the tunnel: the proxy
relays ciphertext and learns the host name, as any network hop does. A proxy that
**opens** TLS (corporate TLS inspection) presents its own certificate, which is not
the attested one, so the connection is refused before the request is written, even
when the machine trusts the proxy's CA. Such a network has to exempt the gateway
domains from inspection. SOCKS proxies are refused.

The verifier reads the gateway (its certificate, `/evidences/`), the chain, Intel PCS,
the CA's CRL and, after a refusal, GitHub ([limits](#prototype-limits)) through the same
proxy: the client passes its `proxy`, `verify` and `trust_env`
to the verifier it makes. Without a `proxy`, each of those connections, and the
gateway connection itself, takes the proxy the library picks for its URL by its own
reading of the environment, so a `NO_PROXY` entry means the same to all of them. The
CRL's address is plain `http` (Let's Encrypt: `*.c.lencr.org`, port 80): the proxy is
asked to forward it, and if that does not get a CRL that can be used, to tunnel to it
(`CONNECT`). From the environment that proxy is `HTTP_PROXY`; where only `HTTPS_PROXY` is
set, that one, and then the CRL is read directly if neither gets it. If checks come out
incomplete with "CRL not obtained", no way is open: allow that host, or set `HTTP_PROXY`.

A verifier you make yourself (to share its verdicts between clients, or to give it
`releases`) reads with its own options: give it the same `proxy`.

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
| V6 | The compose hash (from `mr_config_id`, rebuilt for v3) is approved: by the registry for a certificate issued when it was (SCT time), else it equals one of the given releases' `docker-compose.release.yml`. |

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
80** (`*.c.lencr.org`), directly or [through the proxy](#proxies-and-your-own-verifier).

A CA, or a proxy, that does not answer within 3 s counts as one that cannot be read, so
that the refused connection says so ("CRL not obtained from …") before its connect timeout
ends. Where there are several ways to the CRL, one that is slow keeps its 3 s, and the next
is tried beside it.

When a revocation takes effect here: once the CA has published it and the kept verdict has
run out (10 minutes by default), **for a client that gets the current CRL**. A CRL is trusted
for its signature, not for how it arrived, so someone who controls the client's network can
go on serving one from before the revocation until that expires, for Let's Encrypt about 9
days after it was issued (§6.4). A cache on the way, in a proxy or in the application, is
asked not to answer. A connection already open stays open.

The attested check is added to the library's normal certificate verification, never
in place of it: `verify=False`, or an `SSLContext` that does not verify the chain and
the host name, is refused.

The same code verifies archived records offline (`verify_archived_cert`, which does not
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
| `src/zg_gateway_verify/attest/pins/deployments.json` | [`contracts/deployments.json`](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/deployments.json) | `python scripts/sync_pins.py`; `tests/test_pins.py` |
| `src/zg_gateway_verify/dstack/pins/osimages.json` | 0g-pc-e2ee `client/evidence/osimages.json` at web.yml's `PCVERIFY_REF` | `python scripts/sync_pins.py`; `tests/test_pins.py` |
| `DOMAIN_ENVIRONMENTS` (`src/zg_gateway_verify/gateway/domains.py`) | [`web/src/lib/domains.json`](https://github.com/0gfoundation/0g-pc-trust/blob/main/web/src/lib/domains.json) | `tests/test_pins.py` |

`osimages.json` is the stand-in for an environment with no registry deployment. There is
none today.

## Tests

```sh
git clone https://github.com/0gfoundation/0g-pc-e2ee ../../.e2ee   # once
git -C ../../.e2ee checkout <PCVERIFY_REF from .github/workflows/web.yml>
uv sync --group test --all-extras && uv run pytest
```

or `PC_E2EE_DIR=/path/to/a/checkout uv run pytest`. Without a checkout, the vector and
`osimages.json` tests are skipped; under CI they fail instead
([`sdk-python.yml`](https://github.com/0gfoundation/0g-pc-trust/blob/main/.github/workflows/sdk-python.yml) checks it out at that
commit). The transport tests run local TLS servers and proxies, for httpx and httpx2,
sync and async; the client tests drive the OpenAI and Anthropic clients through them.

`tests/test_capture_parity.py` holds pcverify's verdict on about 165 damaged or
doctored versions of a vector's collateral capture, the one unsigned input of the
offline check, and requires this verifier to give the same.
`tests/test_appcompose_parity.py` does the same for about 110 versions of its
app-compose.json, which only its digest authenticates: the gateway's operator writes it.
`tests/test_evidence_parity.py` holds what pcverify reads in about 165 versions of the
other two files the gateway writes, its certificate file and the JSON around its quote
(the quote, the event log, a key-provider event). After changing a case or moving
`PCVERIFY_REF`, re-record them with `uv run python scripts/capture_parity.py`,
`scripts/appcompose_parity.py` and `scripts/evidence_parity.py` (needs Go; they run
pcverify's own code from the checkout).
`tests/test_revocation.py` runs [`../testdata/revocation`](https://github.com/0gfoundation/0g-pc-trust/tree/main/sdk/testdata/revocation), which
the [SDKs' README](https://github.com/0gfoundation/0g-pc-trust/blob/main/sdk/README.md#consistency-across-languages) describes.

## Platforms

The evidence format is dstack's. dstack on Phala Cloud today and dstack on GCP later
are the same code; GCP's firmware gives a different MRTD/RTMR1/RTMR2, so it needs its
OS_IMAGE record (or `osimages.json` entry), and nothing else. tapp has a different
evidence format and needs its own adapter.

## Prototype limits

- **A registry contract that is replaced** needs a new version of this package: the
  contract's address is pinned in it, and never taken from anywhere else at runtime. When
  the registry refuses a certificate, the verifier reads the
  [published list](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/deployments.json) from `raw.githubusercontent.com`
  (3 s at most, then without it), and if a newer contract judges that certificate the error
  says to upgrade (`result.registry_replaced`). It stays refused. How a replacement is meant
  to go without breaking installed versions:
  [Replacing the contract](https://github.com/0gfoundation/0g-pc-trust/blob/main/contracts/README.md#replacing-the-contract).
- **The published release list is not read** (see above): pass `releases` for an
  environment with no registry deployment. The Node SDK reads it from GitHub.
- **Timestamps** (§5.4, archive mode only) are not cryptographically verified: the
  vector test reads a Sigstore bundle's `integratedTime` once its digest matches. Live
  checks do not use timestamps.
- **Archived captures, certificate files and quote.json are read as pcverify reads
  them**, with one known gap: certificates and CRLs are parsed by `cryptography`, not
  Go's `crypto/x509`, so a malformed one that only one of the two parsers accepts can
  get a different verdict.
  A TCB Info or QE Identity that repeats its Intel-signed member (`tcbInfo`,
  `enclaveIdentity`, in any letter case) fails V2 in both, archived or live (§5.2).
- **TCB policy is strict** (`UpToDate`, as §6.2 requires). After an Intel TCB recovery,
  gateways fail V2 until their hosts are updated — clients then refuse them.
- **First connection per certificate** waits for evidence, Intel PCS, the CRL and the chain:
  about 1–3 s. A refused gateway costs that on every attempt, retries included
  (OpenAI's client retries a connection error twice by default).
- **It hooks httpcore's connection pool** (`transport._pool._network_backend`), which
  is not public API. A pool it does not recognise is refused with an error rather than
  left unchecked. The extras bound the versions; CI runs the tests at both ends (httpx
  0.27 and httpx2 2.12, and the locked ones).
- **Evidence is fetched over separate connections** pinned to the same certificate,
  not over the connection being verified; with several replicas behind one name it
  retries until one presents that certificate.
- **Python 3.11 or later** (httpx2 needs it).
- **Size**: about 3,900 lines; a 76 kB wheel; 26 MB installed with its dependencies,
  most of it `cryptography` (15 MB) and `dcap-qvl` (6 MB, Phala's Rust verifier).
