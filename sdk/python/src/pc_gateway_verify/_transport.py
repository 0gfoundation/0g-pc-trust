"""The checked transports, written once for httpx and httpx2 (pc_gateway_verify.httpx
and pc_gateway_verify.httpx2 bind them to one library).

A transport routes each request by host to an HTTPTransport of the library's own, one
per gateway domain, built with the options given, whose connections all pass through
the check (gateway/_hooks.py). Requests for any other host, and plain http, are refused
before connecting."""

import functools
import threading
import time

from .gateway import _hooks, _net
from .gateway.errors import GatewayCheckTimeout, GatewayError, GatewayRefused
from .gateway.live import GatewayVerifier

_REFUSED_CLIENT_OPTIONS = {
    "transport": "it would replace the check. Use GatewayTransport in a client of your own",
    "mounts": "a mounted transport would bypass the check. Use GatewayTransport in a client of your own",
    "proxies": "httpx before 0.28 mounts an unchecked transport for it. Use proxy=",
}


def refuse_client_options(kwargs: dict) -> None:
    for k, why in _REFUSED_CLIENT_OPTIONS.items():
        if k in kwargs:
            raise TypeError(f"{k} cannot be given here: {why}")


_MISSING = object()


def check_client(client, transport_cls):
    """client, if every request it makes goes to its transport, a transport_cls. A
    library client sends a request to a mounted transport instead when one matches its
    URL, and `proxy=`, httpx 0.27's `proxies=` and `mounts=` all mount one (for
    all://, for a proxy), with no error: such a client never reaches the check. Raises
    TypeError otherwise. (A mount of None, for NO_PROXY, falls back on the transport.)

    It reads two private attributes of the library's client, _transport and _mounts.
    A library version without them is refused with RuntimeError, as _hooks.install and
    _net.proxy_for refuse one: read as "nothing mounted", a client given proxy= would
    pass while every request went around the check. Anything but the library's Client
    or AsyncClient is a TypeError."""
    hx = transport_cls._hx
    if not isinstance(client, (hx.Client, hx.AsyncClient)):
        raise TypeError(f"{type(client).__name__} is not a {hx.__name__} Client or AsyncClient")
    t, mounts = getattr(client, "_transport", _MISSING), getattr(client, "_mounts", _MISSING)
    if t is _MISSING or not isinstance(mounts, dict):
        raise RuntimeError(f"cannot tell where a {hx.__name__} {getattr(hx, '__version__', '?')} client sends a "
                           "request: this version is not supported")
    if not isinstance(t, transport_cls):
        raise TypeError(f"the client's transport is {type(t).__name__}, not {transport_cls.__name__}")
    mounted = [str(p.pattern) for p, m in mounts.items() if m is not None]
    if mounted:
        raise TypeError(f"the client mounted transports that bypass the check ({', '.join(mounted)}): "
                        "give a proxy to the transport, not to the client")
    return client


class _Base:
    _hx = None  # the httpx or httpx2 module, set by the bound subclass
    _is_async = False

    def __init__(self, *, domains=None, verifier: GatewayVerifier | None = None, proxy=None, verify=True, cert=None,
                 trust_env: bool = True, http1: bool = True, http2: bool = False, limits=None, retries: int = 0,
                 local_address: str | None = None, socket_options=None):
        _net.require_verification(verify)
        _net.check_proxy(proxy)
        self._domains = _net.gateway_domains(domains)
        self._verifier = verifier if verifier is not None else GatewayVerifier(
            proxy=proxy, verify=verify, trust_env=trust_env, http=self._hx)
        self._proxy, self._trust_env = proxy, trust_env
        self._opts = {"verify": verify, "cert": cert, "trust_env": trust_env, "http1": http1, "http2": http2,
                      "retries": retries, "local_address": local_address, "socket_options": socket_options}
        if limits is not None:
            self._opts["limits"] = limits
        self._inner: dict[str, object] = {}
        self._lock = threading.Lock()
        self._closed = False

    @property
    def verifier(self) -> GatewayVerifier:
        return self._verifier

    def _route(self, request) -> str:
        url = request.url
        if url.scheme != "https":
            raise GatewayRefused(f"gateway connections must be https, not {url.scheme}")
        host = url.host.lower()
        if host not in self._domains:
            raise GatewayRefused(f"{url.host} is not a configured gateway")
        sni = request.extensions.get("sni_hostname")
        if sni is not None:
            if str(sni).lower() != host:
                raise GatewayRefused(f"sni_hostname {sni!r} differs from the gateway {host}")
            request.extensions.pop("sni_hostname")
        return host

    def _inner_for(self, host: str):
        with self._lock:
            if self._closed:
                raise GatewayRefused("the transport is closed")
            t = self._inner.get(host)
            if t is None:
                proxy = _net.proxy_for(host, self._proxy, self._trust_env, self._hx)
                kw = dict(self._opts, **({"proxy": proxy} if proxy is not None else {}))
                cls = self._hx.AsyncHTTPTransport if self._is_async else self._hx.HTTPTransport
                t = _hooks.install(cls(**kw), self._on_tls(host, proxy), is_async=self._is_async)
                self._inner[host] = t
            return t

    def _closing(self) -> list:
        with self._lock:
            self._closed = True
            inner, self._inner = list(self._inner.values()), {}
        return inner

    def _connect_error(self, e: Exception, request):
        cls = self._hx.ConnectTimeout if isinstance(e, GatewayCheckTimeout) else self._hx.ConnectError
        return cls(str(e), request=request)


def _left(deadline):
    """Seconds the check may take: until the connection's deadline (None: no limit)."""
    return None if deadline is None else deadline - time.monotonic()


def _unexpected(domain: str, e: Exception) -> GatewayRefused:
    err = GatewayRefused(f"{domain}: the check could not run: {e}")
    err.__cause__ = e
    return err


class SyncTransportMixin(_Base):
    def _on_tls(self, domain: str, proxy):
        verifier = self._verifier

        def on_tls(ctx, server_hostname, tls, deadline):
            sha = _net.gateway_handshake(domain, ctx, server_hostname, tls, proxy)
            if sha is None:
                return
            try:
                verifier.ensure(domain, sha, timeout=_left(deadline))
            except GatewayError:
                raise
            except Exception as e:
                raise _unexpected(domain, e) from e

        return on_tls

    def handle_request(self, request):
        try:
            inner = self._inner_for(self._route(request))
            return inner.handle_request(request)
        except GatewayError as e:
            raise self._connect_error(e, request) from e

    def close(self) -> None:
        for t in self._closing():
            t.close()


class AsyncTransportMixin(_Base):
    _is_async = True

    def _on_tls(self, domain: str, proxy):
        verifier = self._verifier

        async def on_tls(ctx, server_hostname, tls, deadline):
            sha = _net.gateway_handshake(domain, ctx, server_hostname, tls, proxy)
            if sha is None:
                return
            # The verifier blocks (its reads, and other callers' checks of the same
            # certificate): in a worker thread, so the event loop keeps running. It
            # returns by the deadline, so the thread does too. The thread is not one of
            # the app's default pool: waiting for a free one would not be bounded.
            import anyio
            import anyio.to_thread

            try:
                await anyio.to_thread.run_sync(
                    functools.partial(verifier.ensure, domain, sha, timeout=_left(deadline)), abandon_on_cancel=True,
                    limiter=anyio.CapacityLimiter(1),
                )
            except GatewayError:
                raise
            except Exception as e:
                raise _unexpected(domain, e) from e

        return on_tls

    async def handle_async_request(self, request):
        try:
            inner = self._inner_for(self._route(request))
            return await inner.handle_async_request(request)
        except GatewayError as e:
            raise self._connect_error(e, request) from e

    async def aclose(self) -> None:
        for t in self._closing():
            await t.aclose()
