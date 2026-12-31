"""Verify-before-send: a TLS connection to a 0G Private Computer gateway is used only
once the certificate it presents is shown, from the gateway's own evidence, to have been
obtained inside an attested CVM running an approved OS image and an approved compose
(0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md V1–V6, with collateral fetched now), and that
its CA has not revoked it (§6.4), which is how a retired release stops being trusted
before its certificates expire.

Why this is enough: the certificate's private key was generated inside the CVM and never
leaves it (dstack-ingress), and the quote binds the bundle that names this certificate.
A connection that completes a TLS handshake with that certificate therefore ends inside
that CVM, whatever DNS, the CDN or the network did.

Runtime: dstack (on Phala Cloud today; on GCP the same code applies, with that image's
OS_IMAGE record). Other runtimes (tapp) need their own evidence adapter."""

import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as _WaitTimeout
from dataclasses import dataclass, field
from functools import partial
from urllib.parse import quote

from .._util import UNCACHED, UNCOMPRESSED, read_body, run_apart
from ..attest.crl import FETCH_TIMEOUT, Revocation, check_revocation, trusted_roots
from ..attest.dcap import INTEL_PCS_URL, CannotVerify, RepeatedSignedMember, fetch_collateral, iso, verify_quote
from ..attest.published import PUBLISHED_DEPLOYMENTS, PublishedDeployments, fetch_published
from ..attest.registry import DEFAULT_RPC, DEPLOYMENTS, Registry, Rpc
from ..attest.x509 import not_after_secs, pem_certificates, sha256hex
from ..dstack.appcompose import Release
from ..dstack.evidence import parse_manifest
from ..dstack.osimages import OS_IMAGES, OsImage
from . import _hooks, _net
from .domains import DOMAIN_ENVIRONMENTS
from .errors import GatewayCheckTimeout, GatewayNotAttested, GatewayRefused
from .record import Config, RecordResult, Step, fail, incomplete, pass_, verify_record

MAX_FILE = 1 << 20
EVIDENCE = "/evidences/"
APP_COMPOSE = "/v1/gateway/app-compose"
PACKAGE = "pc-gateway-verify"
_URI_SAFE = "!~*'()"  # as encodeURIComponent leaves them
REPLICA_TRIES = 6  # a deployment can be several CVMs behind one name, each with its own certificate


@dataclass(frozen=True)
class RegistryReplaced:
    """The registry that refused the certificate has been replaced, by one this version
    does not know. It explains the refusal, and changes nothing in it."""

    address: str
    from_block: int
    detail: str


@dataclass
class LiveResult:
    domain: str
    cert_sha256: str
    checked_at: int
    status: str = "attestation_incomplete"  # 'attested' | 'revoked' | 'attestation_failed' | 'attestation_incomplete'
    error: str | None = None
    record: RecordResult | None = None
    revocation: Revocation | None = None  # None: the evidence did not hold the certificate
    registry_replaced: RegistryReplaced | None = None

    @property
    def steps(self) -> list[Step]:
        return list(self.record.steps) if self.record else []


def live_status(outcome: str, revocation: Revocation | None) -> str:
    """A live check's status (GATEWAY-EVIDENCE.md §6.3): the record's outcome, and what the
    CA says of the certificate. The latter only ever takes `attested` away: a revocation is
    no excuse for evidence that fails, and one that could not be looked up is not a pass."""
    if outcome == "fail":
        return "attestation_failed"
    if outcome != "pass" or revocation is None:
        return "attestation_incomplete"
    return {"not_revoked": "attested", "revoked": "revoked"}.get(revocation.state, "attestation_incomplete")


class _WrongReplica(Exception):
    def __init__(self, got: str):
        super().__init__(f"the connection reached a replica serving certificate {got}")
        self.got = got


class _Captured(Exception):
    def __init__(self, der: bytes):
        super().__init__("certificate read")
        self.der = der


@dataclass
class _Cached:
    result: LiveResult
    until: float


class GatewayVerifier:
    """Verifies gateways and remembers the verdict per certificate. Thread-safe; ensure()
    blocks (an async transport runs it in a worker thread).

    env          'staging' | 'mainnet' (default: from the domain, for the known domains)
    rpc_url      JSON-RPC endpoint for the registry's chain (default: the public one)
    pccs_url     PCCS for collateral (default: Intel PCS)
    os_images    the stand-in's OS images (default: the pinned osimages.json)
    releases     the stand-in's approved composes, [Release(label, content)]. Only where
                 the registry does not decide (mainnet, until it has a registry). Reading
                 the published list from GitHub is not implemented in this prototype:
                 without this, such a check comes out incomplete.
    ttl          seconds an attested verdict is reused (default 600; never past the
                 certificate's notAfter). A failed verdict is not cached.
    timeout      seconds for each part of a check (default 30). A connection waits for
                 a check only until its own connect timeout (see ensure's timeout)
    verify       trust roots for the WebPKI check, as httpx takes them (default: its own),
                 and, with Mozilla's, for the path to the CA whose CRL is read
    proxy        an HTTP CONNECT proxy for every read the verifier makes (the gateway,
                 the chain, Intel PCS, the CA's CRL, GitHub). Default, with trust_env: for each, the
                 one the HTTP library picks for its URL from the environment (or the
                 system); for the CRL, whose URL is plain http, the one for https where
                 there is none for http, then none.
    trust_env    read proxies (and, for httpx2, the system trust store) from the
                 environment (default True)
    http         the HTTP library to read with: the httpx2 or httpx module (default:
                 httpx2 if installed)
    """

    def __init__(self, *, env: str | None = None, rpc_url: str | None = None, pccs_url: str = INTEL_PCS_URL,
                 os_images: list[OsImage] | None = None, releases: list[Release] | None = None, ttl: float = 600,
                 timeout: float = 30, verify=True, proxy=None, trust_env: bool = True, http=None):
        _net.require_verification(verify)
        _net.check_proxy(proxy)
        self.env, self.rpc_url, self.pccs_url = env, rpc_url, pccs_url
        self.os_images = OS_IMAGES if os_images is None else list(os_images)
        self.releases = None if releases is None else list(releases)
        self.ttl, self.timeout = ttl, timeout
        self.tls_verify, self.proxy, self.trust_env = verify, proxy, trust_env
        self.http = http or _net.default_lib()
        self._cache: dict[tuple[str, str], _Cached] = {}
        self._inflight: dict[tuple[str, str], Future] = {}
        self._lock = threading.Lock()
        self._published = PublishedDeployments(self._fetch_published)

    # ---- the verdict ----

    def cached(self, domain: str, cert_sha256: str) -> LiveResult | None:
        """The cached verdict for this certificate, if still fresh."""
        key = (domain.lower(), cert_sha256)
        with self._lock:
            c = self._cache.get(key)
            if c and time.time() < c.until:
                return c.result
            if c:
                del self._cache[key]
        return None

    def ensure(self, domain: str, cert_sha256: str | None = None, *, timeout: float | None = None) -> LiveResult:
        """Verifies the certificate with SHA-256 cert_sha256 that domain serves (or,
        without one, whichever it serves now). Raises GatewayNotAttested unless it is
        attested. Concurrent calls for one certificate share one check.

        timeout bounds the wait for the verdict, in seconds (None: as long as the check
        takes). Past it, ensure raises GatewayCheckTimeout, but the check is not cut
        short: it is shared with other callers, it goes on in a thread of its own, and
        an attested verdict is kept for the next call. (Without the handshake that
        cert_sha256 saves, timeout covers only the wait.)"""
        domain = domain.lower()
        if cert_sha256 is None:
            self._env(domain)  # a configuration error before any connection
            cert_sha256 = sha256hex(self.handshake(domain))
        hit = self.cached(domain, cert_sha256)
        if hit:
            return hit
        key = (domain, cert_sha256)
        with self._lock:
            fut = self._inflight.get(key)
            owner = fut is None
            if owner:
                fut = self._inflight[key] = Future()
        if owner:
            if timeout is None:
                self._run(key, fut)
            else:
                try:
                    threading.Thread(target=self._run, args=(key, fut), name=f"pc-gateway-verify {domain}", daemon=True).start()
                except BaseException as e:
                    # Not left in flight: whoever joined it gets this, and the next call
                    # starts afresh.
                    with self._lock:
                        self._inflight.pop(key, None)
                    fut.set_exception(e)
                    raise
        try:
            result = fut.result(None if timeout is None else max(timeout, 0))
        except _WaitTimeout:
            if not fut.done():
                raise GatewayCheckTimeout(domain, timeout) from None
            result = fut.result()  # it finished as the wait ended
        if result.status != "attested":
            raise GatewayNotAttested(domain, result)
        return result

    def _run(self, key: tuple[str, str], fut: Future) -> None:
        try:
            fut.set_result(self.verify(*key))
        except BaseException as e:
            fut.set_exception(e)
        finally:
            with self._lock:
                self._inflight.pop(key, None)

    def verify(self, domain: str, cert_sha256: str) -> LiveResult:
        """One full check of the certificate cert_sha256 that domain serves. Returns the
        verdict whatever it is; raises only for a configuration error."""
        domain = domain.lower()
        env = self._env(domain)
        result = LiveResult(domain, cert_sha256, int(time.time()))
        deadline = time.monotonic() + self.timeout
        base = f"https://{domain}"
        with self._plain_client() as plain, self._pinned_client(domain, cert_sha256) as pinned:
            files: dict[str, bytes] = {}
            try:
                manifest = self._get(pinned, f"{base}{EVIDENCE}sha256sum.txt", deadline, cert_sha256)
                files["sha256sum.txt"] = manifest
                for name in parse_manifest(manifest):
                    files[name] = self._get(pinned, f"{base}{EVIDENCE}{quote(name, safe=_URI_SAFE)}", deadline, cert_sha256)
                files["quote.json"] = self._get(pinned, f"{base}{EVIDENCE}quote.json", deadline, cert_sha256)
            except Exception as e:
                result.error = f"evidence: {e}"
                return result

            def read_app_compose(_h):
                # Only the stand-in reads it; the registry decides by the hash alone. Its own
                # deadline: the evidence's may be spent by now.
                try:
                    return self._get(pinned, f"{base}{APP_COMPOSE}", time.monotonic() + self.timeout, cert_sha256)
                except Exception:
                    return None

            registry = self._registry(env, plain)
            cfg = Config(
                registry=registry,
                os_images=self.os_images,
                releases=self.releases,
                load_releases=_releases_not_implemented,
                # A compose missing from a list given once may be a newer release: as
                # sdk/node does with a list read before the check began, that is
                # incomplete, not failed. It has no newer list to read.
                reload_releases=_fixed_release_list,
            )
            # While the rest runs: the connection waits for both.
            revocation = run_apart(lambda: self._check_revocation(files.get(f"cert-{domain}.pem", b""), cert_sha256),
                                   f"pc-gateway-verify CRL {domain}")
            r = verify_record(
                domain=domain,
                cert_dir=cert_sha256,
                quote_dir=sha256hex(files["quote.json"]),
                live=True,
                read=files.get,
                check_quote=lambda raw, *_: self._check_quote_now(raw, plain),
                read_app_compose=read_app_compose,
                cfg=cfg,
            )
            result.registry_replaced = self._registry_replaced(registry, r)
            result.revocation = revocation.result()
        result.record = r
        result.status = live_status(r.outcome, result.revocation)
        if result.status == "attested":
            leaf = pem_certificates(files[f"cert-{domain}.pem"])[0]
            until = min(time.time() + self.ttl, not_after_secs(leaf))
            with self._lock:
                self._cache[(domain, cert_sha256)] = _Cached(result, until)
        return result

    def _env(self, domain: str) -> str:
        known = DOMAIN_ENVIRONMENTS.get(domain)
        env = self.env or known
        if not env:
            raise GatewayRefused(f"no registry environment is known for {domain}: pass env")
        if known and env != known:
            raise GatewayRefused(f"{domain} belongs to the {known} registry, not {env}")
        if not known and env == "mainnet":
            raise GatewayRefused("only router-api.0g.ai is judged by the mainnet registry")
        return env

    def _registry(self, env: str, plain) -> Registry:
        e = DEPLOYMENTS.get(env)
        if e is None:
            raise GatewayRefused(f"no registry environment {env!r}")
        url = self.rpc_url or DEFAULT_RPC.get(e.get("chainId"))
        if not url:
            raise GatewayRefused(f"no public RPC endpoint is known for chain {e.get('chainId')}: pass rpc_url")
        return Registry(env, rpc=Rpc(url, plain))

    # Where the registry refused: whether that is because it has been replaced by one this
    # version does not know. See attest/published.py.
    def _registry_replaced(self, registry: Registry, r: RecordResult) -> RegistryReplaced | None:
        if not any(v and v.outcome == "rejected" for v in (r.os_image_approval, r.compose_approval)):
            return None
        by = registry.replacement(self._published.get(), r.issued)
        if by is None:
            return None
        return RegistryReplaced(by.address, by.from_block, (
            f"the {registry.env} registry has been replaced: certificates issued since block {by.from_block}, as this one was, "
            f"are judged by {by.address} ({PUBLISHED_DEPLOYMENTS}), which this version of {PACKAGE} does not know. "
            f"That may be the only reason for this refusal: upgrade {PACKAGE}"
        ))

    def _fetch_published(self):
        with self._plain_client() as c:  # its own: the read may outlive the check that began it
            return fetch_published(c)

    # §6.4, from the CRL the certificate names, as the CA serves it now. None when the
    # bundle does not hold the certificate, which fails V1.
    def _check_revocation(self, cert_file: bytes, cert_sha256: str) -> Revocation | None:
        try:
            chain = pem_certificates(cert_file)
        except ValueError:
            return None
        if sha256hex(chain[0]) != cert_sha256:
            return None

        def roots():
            return trusted_roots(self.http.create_ssl_context(verify=self.tls_verify, trust_env=self.trust_env))

        return check_revocation(chain, ways_for=self._crl_ways, roots=roots, timeout=min(self.timeout, FETCH_TIMEOUT))

    # V2, live: DCAP with collateral as Intel serves it now, at now. This is also the
    # revocation check (§6.2): a PCK certificate revoked since fails here.
    def _check_quote_now(self, raw: bytes, plain) -> Step:
        def get(url):
            r = plain.get(url)
            return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content

        try:
            collateral = fetch_collateral(raw, get, self.pccs_url)
        except RepeatedSignedMember as e:
            return fail(str(e))  # served, but not as Intel signed it (§5.2)
        except Exception as e:
            return incomplete(f"current collateral could not be fetched: {e}")
        now = int(time.time())
        try:
            v = verify_quote(raw, collateral, now)
        except CannotVerify as e:
            return incomplete(str(e))
        except Exception as e:
            return fail(str(e))
        return pass_(f"DCAP verified with current collateral at {iso(now)} ({v.status})")

    # ---- the verifier's own connections ----

    def _plain_client(self):
        """The chain and Intel PCS: ordinary HTTPS."""
        hx = self.http
        kw = {"proxy": self.proxy} if self.proxy is not None else {}
        return hx.Client(verify=self.tls_verify, trust_env=self.trust_env, timeout=self.timeout, headers=UNCACHED, **kw)

    def _crl_ways(self, url: str) -> list:
        """The ways to the CA's CRL, in the order to try them: each a function giving a
        client that ends everything it does within the Limit it is given. A CRL is plain
        http (its signature is checked), so anyone on the way can answer, as slowly as they
        like."""
        hx = self.http

        def client(proxy, tunnel, limit):
            kw = {"proxy": proxy} if proxy is not None and not tunnel else {}
            t = _hooks.bound(hx.HTTPTransport(verify=self.tls_verify, trust_env=self.trust_env, **kw), limit)
            if tunnel:
                _hooks.tunnel(t, proxy if hasattr(proxy, "raw_auth") else hx.Proxy(url=proxy), hx.create_ssl_context)
            return hx.Client(transport=t, trust_env=False)

        # A proxy is asked to forward plain http, as is usual, and then to tunnel it
        # (CONNECT), which is all some proxies do.
        return [partial(client, p, tunnel)
                for p in _net.proxies_for_crl(url, self.proxy, self.trust_env, hx)
                for tunnel in ((False, True) if _net.can_tunnel(p) else (False,))]

    def _checked_client(self, domain: str, on_tls):
        """A client for domain whose handshakes go to on_tls(ctx, server_hostname, tls,
        proxy), with the proxy the connections take."""
        hx = self.http
        proxy = _net.proxy_for(domain, self.proxy, self.trust_env, hx)
        kw = {"proxy": proxy} if proxy is not None else {}

        def hook(ctx, server_hostname, tls, _deadline):
            # These connections carry the verifier's own reads, each bounded by its own
            # timeout (timeout=): they check the certificate, not wait for a verdict.
            return on_tls(ctx, server_hostname, tls, proxy)

        t = _hooks.install(hx.HTTPTransport(verify=self.tls_verify, trust_env=self.trust_env, **kw), hook, is_async=False)
        return hx.Client(transport=t, timeout=self.timeout, trust_env=False)

    def _pinned_client(self, domain: str, cert_sha256: str):
        """Connections to the gateway that present exactly this certificate. One that lands
        on another replica (another certificate) is closed before any request is sent."""

        def on_tls(ctx, server_hostname, tls, proxy):
            got = _net.gateway_handshake(domain, ctx, server_hostname, tls, proxy)
            if got is not None and got != cert_sha256:
                raise _WrongReplica(got)

        return self._checked_client(domain, on_tls)

    def handshake(self, domain: str, port: int = 443) -> bytes:
        """The leaf a TLS handshake with domain presents now. No request is sent."""
        domain = domain.lower()

        def on_tls(ctx, server_hostname, tls, proxy):
            if _net.gateway_handshake(domain, ctx, server_hostname, tls, proxy):
                raise _Captured(_net.peer_der(domain, tls))

        with self._checked_client(domain, on_tls) as c:
            try:
                c.get(f"https://{domain}:{port}/")
            except _Captured as e:
                return e.der
        raise GatewayRefused(f"{domain} presented no certificate")

    def _get(self, client, url: str, deadline: float, cert_sha256: str) -> bytes:
        path = url.split("/", 3)[-1]
        last = None
        for _ in range(REPLICA_TRIES):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"GET /{path}: no answer in {self.timeout} s")
            try:
                with client.stream("GET", url, headers={"accept": "*/*", **UNCOMPRESSED}, timeout=left) as res:
                    if res.status_code != 200:
                        raise RuntimeError(f"GET /{path} returned {res.status_code}")
                    try:
                        return read_body(res, MAX_FILE)
                    except RuntimeError as e:
                        raise RuntimeError(f"GET /{path}: {e}") from None
            except _WrongReplica as e:
                last = e.got
        raise RuntimeError(f"could not reach the replica serving certificate {cert_sha256} (last: {last})")


def _fixed_release_list():
    raise LookupError("releases= is a fixed list: a release published after it cannot be found")


def _releases_not_implemented():
    raise NotImplementedError(
        "reading the published release list is not implemented in this prototype (pass releases= to GatewayVerifier)"
    )
