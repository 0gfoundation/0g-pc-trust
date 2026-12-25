"""The place the check sits: httpcore's network backend. Every connection an httpx
(or httpx2) transport makes is opened through its pool's backend, and its TLS handshake
is that stream's start_tls. A wrapper there sees the certificate the handshake produced
before the pool writes a byte of the request on it, and can close the connection
instead: directly, through a CONNECT tunnel (TLS inside the tunnel), or through an https
proxy (TLS inside TLS).

on_tls(ssl_context, server_hostname, tls_stream, deadline) runs after each handshake;
whatever it raises closes the connection and fails the request. The async form awaits
it. deadline is the time.monotonic() by which the connection must be ready: the start
of the handshake plus the connect timeout httpcore gave it (the client's, or the
request's), or None without one. httpcore's timeout covers the handshake and nothing
after it, so on_tls must keep to the deadline itself."""

import base64
import socket
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as _WaitTimeout


def run_apart(fn, name: str) -> Future:
    """fn() in a thread of its own, which does not keep the process from ending."""
    fut: Future = Future()

    def run():
        try:
            fut.set_result(fn())
        except BaseException as e:
            fut.set_exception(e)

    try:
        threading.Thread(target=run, name=name, daemon=True).start()
    except RuntimeError:  # no more threads: here, then
        run()
    return fut


def _tls_args(args, kwargs):
    ctx = kwargs["ssl_context"] if "ssl_context" in kwargs else (args[0] if args else None)
    host = kwargs["server_hostname"] if "server_hostname" in kwargs else (args[1] if len(args) > 1 else None)
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return ctx, host


def _deadline(started: float, args, kwargs):
    timeout = kwargs["timeout"] if "timeout" in kwargs else (args[2] if len(args) > 2 else None)
    return None if timeout is None else started + timeout


class _SyncStream:
    def __init__(self, inner, on_tls):
        self._inner = inner
        self._on_tls = on_tls

    def read(self, max_bytes, timeout=None):
        return self._inner.read(max_bytes, timeout)

    def write(self, buffer, timeout=None):
        return self._inner.write(buffer, timeout)

    def close(self):
        return self._inner.close()

    def get_extra_info(self, info):
        return self._inner.get_extra_info(info)

    def start_tls(self, *args, **kwargs):
        started = time.monotonic()
        tls = self._inner.start_tls(*args, **kwargs)
        ctx, host = _tls_args(args, kwargs)
        try:
            self._on_tls(ctx, host, tls, _deadline(started, args, kwargs))
        except BaseException:
            try:
                tls.close()
            except Exception:
                pass
            raise
        return _SyncStream(tls, self._on_tls)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _SyncBackend:
    def __init__(self, inner, on_tls):
        self._inner = inner
        self._on_tls = on_tls

    def connect_tcp(self, *args, **kwargs):
        return _SyncStream(self._inner.connect_tcp(*args, **kwargs), self._on_tls)

    def connect_unix_socket(self, *args, **kwargs):
        return _SyncStream(self._inner.connect_unix_socket(*args, **kwargs), self._on_tls)

    def sleep(self, seconds):
        return self._inner.sleep(seconds)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _AsyncStream:
    def __init__(self, inner, on_tls):
        self._inner = inner
        self._on_tls = on_tls

    async def read(self, max_bytes, timeout=None):
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer, timeout=None):
        return await self._inner.write(buffer, timeout)

    async def aclose(self):
        return await self._inner.aclose()

    def get_extra_info(self, info):
        return self._inner.get_extra_info(info)

    async def start_tls(self, *args, **kwargs):
        started = time.monotonic()
        tls = await self._inner.start_tls(*args, **kwargs)
        ctx, host = _tls_args(args, kwargs)
        try:
            await self._on_tls(ctx, host, tls, _deadline(started, args, kwargs))
        except BaseException:
            try:
                await tls.aclose()
            except Exception:
                pass
            raise
        return _AsyncStream(tls, self._on_tls)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _AsyncBackend:
    def __init__(self, inner, on_tls):
        self._inner = inner
        self._on_tls = on_tls

    async def connect_tcp(self, *args, **kwargs):
        return _AsyncStream(await self._inner.connect_tcp(*args, **kwargs), self._on_tls)

    async def connect_unix_socket(self, *args, **kwargs):
        return _AsyncStream(await self._inner.connect_unix_socket(*args, **kwargs), self._on_tls)

    async def sleep(self, seconds):
        return await self._inner.sleep(seconds)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _BoundedStream:
    def __init__(self, inner, limit):
        self._inner = inner
        self._limit = limit

    def read(self, max_bytes, timeout=None):
        return self._inner.read(max_bytes, _left(self._limit, timeout))

    def write(self, buffer, timeout=None):
        return self._inner.write(buffer, _left(self._limit, timeout))

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return _BoundedStream(self._inner.start_tls(ssl_context, server_hostname, _left(self._limit, timeout)), self._limit)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _BoundedBackend:
    def __init__(self, inner, limit):
        self._inner = inner
        self._limit = limit

    def connect_tcp(self, host, port, timeout=None, **kwargs):
        # The name apart, since looking it up takes no timeout; then one address at a time,
        # since given the name the backend allows each the whole timeout.
        found = run_apart(lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), f"look up {host}")
        try:
            addresses = list(dict.fromkeys(a[4][0] for a in found.result(_left(self._limit, timeout))))
        except _WaitTimeout:
            raise TimeoutError(f"{host} did not resolve in time") from None
        error = None
        for i, address in enumerate(addresses):
            share = _left(self._limit, timeout) / (len(addresses) - i)
            try:
                return _BoundedStream(self._inner.connect_tcp(address, port, timeout=share, **kwargs), self._limit)
            except Exception as e:
                error = e
        raise error or OSError(f"{host} has no address")

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _left(limit, timeout) -> float:
    left = limit.at - time.monotonic()
    if left <= 0:
        raise TimeoutError("timed out")
    return left if timeout is None else min(left, timeout)


def bound(transport, limit):
    """Ends everything `transport` (a fresh httpx HTTPTransport) does by limit.at, a
    time.monotonic() that may be moved meanwhile. httpx's own timeouts bound each read, so a
    peer that sends a byte at a time, in the response's headers for one, holds a request for
    as long as it likes."""
    pool = getattr(transport, "_pool", None)
    backend = getattr(pool, "_network_backend", None)
    if backend is None:
        raise RuntimeError(f"cannot bound the time of {type(transport).__module__}.{type(transport).__name__}: this httpx version is not supported")
    pool._network_backend = _BoundedBackend(backend, limit)
    return transport


class _TunnelBackend:
    def __init__(self, inner, proxy, default_ssl_context):
        self._inner = inner
        self._proxy = proxy
        self._default_ssl_context = default_ssl_context

    def connect_tcp(self, host, port, timeout=None, **kwargs):
        proxy, tls = self._proxy, self._proxy.url.scheme == "https"
        stream = self._inner.connect_tcp(proxy.url.host, proxy.url.port or (443 if tls else 80), timeout=timeout, **kwargs)
        try:
            if tls:
                stream = stream.start_tls(proxy.ssl_context or self._default_ssl_context(), proxy.url.host, timeout)
            target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            headers = [(b"Host", target.encode()), *proxy.headers.raw]
            if proxy.raw_auth is not None:
                headers.append((b"Proxy-Authorization", b"Basic " + base64.b64encode(b":".join(proxy.raw_auth))))
            stream.write(b"\r\n".join([f"CONNECT {target} HTTP/1.1".encode(), *(k + b": " + v for k, v in headers), b"", b""]), timeout)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = stream.read(4096, timeout)
                head += chunk
                if not chunk or len(head) > 65536:
                    raise OSError("the proxy did not answer CONNECT with an HTTP response")
            status = head.split(None, 2)[1]
            if not status.startswith(b"2"):
                raise OSError(f"proxy status {status.decode('ascii', 'replace')} for CONNECT")
        except BaseException:
            stream.close()
            raise
        return stream

    def __getattr__(self, name):
        return getattr(self._inner, name)


def tunnel(transport, proxy, default_ssl_context) -> None:
    """Sends the connections of `transport` (from bound, made without a proxy) through
    `proxy` (httpx's Proxy) with CONNECT. httpcore does that for https alone: it has a proxy
    forward plain http."""
    pool = transport._pool
    pool._network_backend = _TunnelBackend(pool._network_backend, proxy, default_ssl_context)


_POOLS = {"ConnectionPool", "HTTPProxy", "AsyncConnectionPool", "AsyncHTTPProxy"}


def install(transport, on_tls, *, is_async: bool):
    """Puts on_tls on every connection `transport` (a fresh httpx HTTPTransport or
    AsyncHTTPTransport) opens. Refuses, rather than leave connections unchecked, a
    transport whose pool it does not know."""
    pool = getattr(transport, "_pool", None)
    backend = getattr(pool, "_network_backend", None)
    if type(pool).__name__ not in _POOLS or backend is None:
        raise RuntimeError(
            f"cannot check connections of {type(transport).__module__}.{type(transport).__name__} "
            f"(pool {type(pool).__name__}): this httpx version is not supported"
        )
    if getattr(pool, "connections", None):
        raise RuntimeError("the transport already has connections")
    pool._network_backend = (_AsyncBackend if is_async else _SyncBackend)(backend, on_tls)
    return transport
