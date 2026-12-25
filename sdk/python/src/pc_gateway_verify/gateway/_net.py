"""Shared pieces of the checked connections: the HTTP library, proxies, and the TLS
policy a gateway connection is held to."""

import hashlib
import importlib
import ssl
from urllib.parse import urlsplit

from .domains import DOMAIN_ENVIRONMENTS
from .errors import GatewayRefused


def default_lib():
    """httpx2 if it is installed (openai 3.x, anthropic 2.x), else httpx."""
    for name in ("httpx2", "httpx"):
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    raise ImportError("pc-gateway-verify needs httpx2 or httpx: pip install 'pc-gateway-verify[httpx2]'")


def gateway_domains(domains) -> frozenset[str]:
    """The gateway domains a transport accepts. By default every domain the SDK knows a
    registry environment for, each judged by its own (mainnet by mainnet's)."""
    if domains is None:
        domains = DOMAIN_ENVIRONMENTS.keys()
    elif isinstance(domains, str):
        domains = [domains]
    allowed = frozenset(str(d).lower() for d in domains)
    if not allowed:
        raise ValueError("no gateway domains: leave `domains` out for the known ones")
    return allowed


def require_verification(verify) -> None:
    """The attested check is added on top of normal certificate verification, never in
    place of it."""
    if verify is False:
        raise ValueError("verify=False: certificate verification cannot be turned off for gateway connections")
    if isinstance(verify, ssl.SSLContext):
        check_context(verify)


def check_context(ctx) -> None:
    if ctx is None or ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise GatewayRefused("the TLS context does not verify the certificate and its host name; "
                             "gateway connections require both")


def proxy_url(proxy) -> str | None:
    if proxy is None:
        return None
    url = getattr(proxy, "url", proxy)  # an httpx Proxy, URL or str
    return str(url)


def check_proxy(proxy) -> None:
    """Only HTTP CONNECT proxies (http:// or https://) are supported."""
    url = proxy_url(proxy)
    if url is None:
        return
    scheme = urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise GatewayRefused(f"proxy {scheme}:// is not supported: only an HTTP CONNECT proxy is")


def can_tunnel(proxy) -> bool:
    url = proxy_url(proxy)
    return url is not None and urlsplit(url).scheme.lower() in ("http", "https")


def proxy_for(host: str, proxy, trust_env: bool, hx):
    """The proxy a connection to https://host uses: `proxy` if given; else, with
    trust_env, the one the HTTP library hx (httpx or httpx2) itself takes from the
    environment for that URL, by its own rules and as its Client picks it (HTTPS_PROXY,
    ALL_PROXY, NO_PROXY; where those are unset, the system's on macOS and Windows); else
    none. The verifier's other reads (Intel PCS, the chain) are made by a Client of the
    same library, so a gateway connection and those reads cannot part ways over it."""
    if proxy is not None:
        check_proxy(proxy)
        return proxy
    if not trust_env:
        return None
    p = _environment_proxy(f"https://{host}", hx)
    if p:
        check_proxy(p)
    return p or None


def proxies_for_crl(url: str, proxy, trust_env: bool, hx) -> list:
    """The proxies to read a CRL through, to try in turn (None: directly). As proxy_for,
    but for its own URL, which is plain http. Where the environment has a proxy for https
    and none for http, some networks let http out directly and others mean that proxy for
    everything: it is tried first (it answers, where a firewall says nothing), then the
    direct way."""
    if proxy is not None or not trust_env:
        return [proxy]
    p = _environment_proxy(url, hx)
    if p != _NOT_SET:
        return [p]
    https = _environment_proxy(hx.URL(url).copy_with(scheme="https", port=None), hx)
    return [https, None] if https else [None]


_NOT_SET = ""  # as opposed to None: NO_PROXY names the host


def _environment_proxy(url, hx):
    # What the library's Client does with trust_env: its mounts, most specific first.
    u = getattr(hx, "_utils", None)
    if not (hasattr(u, "get_environment_proxies") and hasattr(u, "URLPattern")):
        raise RuntimeError(f"cannot read the environment's proxy as {hx.__name__} {getattr(hx, '__version__', '?')} "
                           "does: this version is not supported (pass proxy=, or trust_env=False)")
    url = hx.URL(url)
    for pattern, p in sorted({u.URLPattern(k): v for k, v in u.get_environment_proxies().items()}.items()):
        if pattern.matches(url):
            return p
    return _NOT_SET


def proxy_tls_host(proxy) -> str | None:
    """The host name an https:// proxy's own TLS handshake is made with, if any."""
    url = proxy_url(proxy)
    if url is None:
        return None
    u = urlsplit(url)
    return (u.hostname or "").lower() if u.scheme.lower() == "https" else None


def peer_der(domain: str, tls) -> bytes:
    """The leaf certificate a finished handshake presented. A resumed session is refused:
    its certificate was checked, if at all, on another connection."""
    sslobj = tls.get_extra_info("ssl_object")
    if sslobj is None:
        raise GatewayRefused(f"{domain}: the connection has no TLS session to read the certificate from")
    if sslobj.session_reused:
        raise GatewayRefused(f"{domain}: a resumed TLS session: its certificate cannot be checked")
    der = sslobj.getpeercert(True)
    if not der:
        raise GatewayRefused(f"{domain}: no certificate was presented")
    return der


def gateway_handshake(domain: str, ctx, server_hostname, tls, proxy) -> str | None:
    """The SHA-256 of the certificate to check, for a handshake on a connection made for
    `domain`; None for the handshake with an https proxy. Anything else is refused."""
    host = (server_hostname or "").lower()
    if host == domain:
        check_context(ctx)
        return hashlib.sha256(peer_der(domain, tls)).hexdigest()
    if host and host == proxy_tls_host(proxy):
        return None
    raise GatewayRefused(f"a TLS handshake with {host or 'no host name'} on a connection to {domain}: refused")
