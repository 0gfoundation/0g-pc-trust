"""The place the check sits: httpcore's network backend. Every connection an httpx
(or httpx2) transport makes is opened through its pool's backend, and its TLS handshake
is that stream's start_tls. A wrapper there sees the certificate the handshake produced
before the pool writes a byte of the request on it, and can close the connection
instead: directly, through a CONNECT tunnel (TLS inside the tunnel), or through an https
proxy (TLS inside TLS).

on_tls(ssl_context, server_hostname, tls_stream) runs after each handshake; whatever it
raises closes the connection and fails the request. The async form awaits it."""


def _tls_args(args, kwargs):
    ctx = kwargs["ssl_context"] if "ssl_context" in kwargs else (args[0] if args else None)
    host = kwargs["server_hostname"] if "server_hostname" in kwargs else (args[1] if len(args) > 1 else None)
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return ctx, host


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
        tls = self._inner.start_tls(*args, **kwargs)
        ctx, host = _tls_args(args, kwargs)
        try:
            self._on_tls(ctx, host, tls)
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
        tls = await self._inner.start_tls(*args, **kwargs)
        ctx, host = _tls_args(args, kwargs)
        try:
            await self._on_tls(ctx, host, tls)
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
