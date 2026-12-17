"""The checked transports against local TLS servers, for httpx and httpx2, sync and
async: what is checked, what is refused, and that a refused connection carries no
request. The verdict itself is a stand-in here (FakeVerifier); test_live.py runs the
real verifier."""

import importlib
import inspect
import os
import socket
import ssl
import time
import types
import urllib.request

import pytest
from servers import CA, Gateway, Proxy

from pc_gateway_verify.gateway import _hooks, _net
from pc_gateway_verify.gateway.errors import GatewayNotAttested, GatewayRefused
from pc_gateway_verify.gateway.live import LiveResult

DOMAIN = "localhost"


class FakeVerifier:
    """Approves exactly the certificates in `approve`; records every check."""

    def __init__(self, approve=()):
        self.approve = set(approve)
        self.calls = []
        self.timeouts = []

    def ensure(self, domain, sha, *, timeout=None):
        self.calls.append((domain, sha))
        self.timeouts.append(timeout)
        if sha in self.approve:
            return LiveResult(domain, sha, 0, "attested")
        raise GatewayNotAttested(domain, LiveResult(domain, sha, 0, "attestation_failed", error="not on the fake list"))


@pytest.fixture(params=["httpx", "httpx2"])
def flavor(request):
    return importlib.import_module(f"pc_gateway_verify.{request.param}"), importlib.import_module(request.param)


@pytest.fixture(scope="module")
def ca():
    return CA()


@pytest.fixture
def certs(ca, tmp_path):
    gw, other, proxy = ca.issue(DOMAIN), ca.issue(DOMAIN), ca.issue("127.0.0.1")
    return {"gw": gw, "other": other, "proxy": proxy, "ctx": lambda c, n: c.context(tmp_path, n)}


@pytest.fixture
def gateway(certs):
    g = Gateway([certs["ctx"](certs["gw"], "gw")]).start()
    yield g
    g.stop()


def url(g, path="/v1/models"):
    return f"https://{DOMAIN}:{g.port}{path}"


def client(mod, ca, verifier, **kw):
    return mod.Client(domains=[DOMAIN], verifier=verifier, verify=ca.client_context(), trust_env=False, **kw)


def cause_chain(e):
    out = []
    while e is not None:
        out.append(e)
        e = e.__cause__
    return out


def settle():
    time.sleep(0.2)  # let the server threads record what reached them


def test_an_attested_connection_is_used_and_checked_once(flavor, ca, certs, gateway):
    mod, _ = flavor
    v = FakeVerifier({certs["gw"].sha256})
    with client(mod, ca, v) as c:
        assert c.get(url(gateway)).status_code == 200
        assert c.get(url(gateway)).status_code == 200
    assert v.calls == [(DOMAIN, certs["gw"].sha256)], "one check per connection, and the connection is reused"
    assert len(gateway.requests) == 2


# httpcore's connect timeout ends with the TLS handshake; the check after it is given
# what is left of it, measured from the start of the handshake.
def test_the_check_is_given_what_is_left_of_the_connect_timeout(flavor, ca, certs, gateway):
    mod, lib = flavor
    v = FakeVerifier({certs["gw"].sha256})
    with client(mod, ca, v, timeout=lib.Timeout(30, connect=4)) as c:
        assert c.get(url(gateway)).status_code == 200
    with client(mod, ca, v, timeout=lib.Timeout(30, connect=None)) as c:
        assert c.get(url(gateway)).status_code == 200
    with client(mod, ca, v, timeout=lib.Timeout(30, connect=None)) as c:
        assert c.get(url(gateway), timeout=lib.Timeout(30, connect=2)).status_code == 200
    first, unbounded, per_request = v.timeouts
    assert 3 < first <= 4, first
    assert unbounded is None
    assert 1 < per_request <= 2, per_request


def test_an_unattested_connection_is_closed_before_the_request(flavor, ca, certs, gateway):
    mod, lib = flavor
    v = FakeVerifier()
    with client(mod, ca, v) as c, pytest.raises(lib.ConnectError) as ei:
        c.get(url(gateway))
    assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
    assert v.calls == [(DOMAIN, certs["gw"].sha256)]
    settle()
    assert gateway.requests == [], "no request byte reached the server"
    assert gateway.silent, "the TLS handshake finished, then the connection was closed"


def test_with_http2_offered_the_handshake_is_still_checked(flavor, ca, certs, gateway):
    # The client offers h2 by ALPN; the check runs on the TLS stream before either
    # protocol speaks (this server answers HTTP/1.1).
    mod, lib = flavor
    v = FakeVerifier({certs["gw"].sha256})
    with client(mod, ca, v, http2=True) as c:
        assert c.get(url(gateway)).status_code == 200
    assert v.calls == [(DOMAIN, certs["gw"].sha256)]
    with client(mod, ca, FakeVerifier(), http2=True) as c, pytest.raises(lib.ConnectError):
        c.get(url(gateway))
    settle()
    assert len(gateway.requests) == 1


# Client and AsyncClient hand the transport the options it takes, and the client the
# rest: an option the transport takes but the library's client does not (retries,
# local_address, socket_options) must reach the transport, not the client.
def test_client_takes_every_transport_option(flavor):
    mod, _ = flavor
    for t in (mod.GatewayTransport, mod.AsyncGatewayTransport):
        assert set(inspect.signature(t).parameters) == set(mod._TRANSPORT_OPTIONS), t.__name__


TRANSPORT_ONLY = {"retries": 2, "local_address": "127.0.0.1",
                  "socket_options": [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]}


def _pool_options(c):
    pool = c._transport._inner[DOMAIN]._pool
    return {"retries": pool._retries, "local_address": pool._local_address, "socket_options": pool._socket_options}


def test_transport_only_options_reach_the_checked_connection(flavor, ca, certs, gateway):
    mod, _ = flavor
    v = FakeVerifier({certs["gw"].sha256})
    with client(mod, ca, v, **TRANSPORT_ONLY) as c:
        assert c.get(url(gateway)).status_code == 200
        assert _pool_options(c) == TRANSPORT_ONLY
    assert v.calls == [(DOMAIN, certs["gw"].sha256)]


def test_other_hosts_and_plain_http_are_refused_before_connecting(flavor, ca, gateway):
    mod, lib = flavor
    v = FakeVerifier()
    with client(mod, ca, v) as c:
        for u in ("https://example.com/", f"http://{DOMAIN}:{gateway.port}/"):
            with pytest.raises(lib.ConnectError) as ei:
                c.get(u)
            assert isinstance(ei.value.__cause__, GatewayRefused), u
    assert v.calls == []
    assert gateway.requests == [] and not gateway.silent


def test_certificate_verification_cannot_be_turned_off(flavor, ca, certs, gateway):
    mod, lib = flavor
    with pytest.raises(ValueError):
        mod.Client(verify=False)
    off = ssl.create_default_context()
    off.check_hostname = False
    off.verify_mode = ssl.CERT_NONE
    with pytest.raises(GatewayRefused):
        mod.Client(verify=off)
    # A context turned off after the client was made is refused at the handshake.
    ctx = ca.client_context()
    v = FakeVerifier({certs["gw"].sha256})
    with mod.Client(domains=[DOMAIN], verifier=v, verify=ctx, trust_env=False) as c:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with pytest.raises(lib.ConnectError) as ei:
            c.get(url(gateway))
    assert isinstance(ei.value.__cause__, GatewayRefused)
    assert v.calls == []


def test_a_transport_or_mounts_cannot_replace_the_check(flavor):
    mod, lib = flavor
    for k, val in (("transport", lib.HTTPTransport()), ("mounts", {"all://": None})):
        with pytest.raises(TypeError):
            mod.Client(**{k: val})


def test_an_sni_name_other_than_the_gateway_is_refused(flavor, ca, certs, gateway):
    mod, lib = flavor
    v = FakeVerifier({certs["gw"].sha256})
    with client(mod, ca, v) as c:
        with pytest.raises(lib.ConnectError) as ei:
            c.get(url(gateway), extensions={"sni_hostname": "example.com"})
        assert isinstance(ei.value.__cause__, GatewayRefused)
        assert c.get(url(gateway), extensions={"sni_hostname": DOMAIN}).status_code == 200


def test_through_a_connect_tunnel_the_gateway_certificate_is_checked(flavor, ca, certs, gateway):
    mod, _ = flavor
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}).start()
    try:
        v = FakeVerifier({certs["gw"].sha256})
        with client(mod, ca, v, proxy=f"http://127.0.0.1:{px.port}") as c:
            assert c.get(url(gateway)).status_code == 200
        assert px.connects == [("CONNECT", f"{DOMAIN}:{gateway.port}")]
        assert v.calls == [(DOMAIN, certs["gw"].sha256)]
    finally:
        px.stop()


def test_through_an_https_proxy_only_the_gateway_certificate_is_checked(flavor, ca, certs, gateway):
    mod, lib = flavor
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}, tls=certs["ctx"](certs["proxy"], "proxy")).start()
    try:
        v = FakeVerifier({certs["gw"].sha256})
        proxy = lib.Proxy(f"https://127.0.0.1:{px.port}", ssl_context=ca.client_context())
        with client(mod, ca, v, proxy=proxy) as c:
            assert c.get(url(gateway)).status_code == 200
        assert px.connects == [("CONNECT", f"{DOMAIN}:{gateway.port}")]
        assert v.calls == [(DOMAIN, certs["gw"].sha256)]
    finally:
        px.stop()


def test_a_proxy_that_opens_tls_is_refused_even_when_its_ca_is_trusted(flavor, ca, certs, gateway):
    mod, lib = flavor
    mitm = certs["other"]
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}, inspect=certs["ctx"](mitm, "mitm")).start()
    try:
        v = FakeVerifier({certs["gw"].sha256})
        with client(mod, ca, v, proxy=f"http://127.0.0.1:{px.port}") as c, pytest.raises(lib.ConnectError) as ei:
            c.get(url(gateway))
        assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
        assert v.calls == [(DOMAIN, mitm.sha256)], "the certificate checked is the proxy's"
        settle()
        assert px.inspected and all(b"GET" not in x for x in px.inspected), "the proxy read no request"
    finally:
        px.stop()


def test_socks_proxies_are_refused(flavor, monkeypatch):
    mod, lib = flavor
    with pytest.raises(GatewayRefused, match="socks5"):
        mod.Client(proxy="socks5://127.0.0.1:1080")
    for k in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
    v = FakeVerifier()
    with mod.Client(domains=[DOMAIN], verifier=v) as c, pytest.raises(lib.ConnectError) as ei:
        c.get(f"https://{DOMAIN}:1/")
    assert isinstance(ei.value.__cause__, GatewayRefused)


def test_the_environment_proxy_is_followed_with_trust_env(flavor, ca, certs, gateway, monkeypatch):
    mod, _ = flavor
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}).start()
    try:
        for k in ("https_proxy", "all_proxy", "ALL_PROXY", "NO_PROXY", "no_proxy"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{px.port}")
        v = FakeVerifier({certs["gw"].sha256})
        with mod.Client(domains=[DOMAIN], verifier=v, verify=ca.client_context()) as c:
            assert c.get(url(gateway)).status_code == 200
        assert px.connects == [("CONNECT", f"{DOMAIN}:{gateway.port}")]
        monkeypatch.setenv("NO_PROXY", DOMAIN)
        with mod.Client(domains=[DOMAIN], verifier=v, verify=ca.client_context()) as c:
            assert c.get(url(gateway)).status_code == 200
        assert len(px.connects) == 1, "NO_PROXY is honoured"
    finally:
        px.stop()


def test_an_environment_proxy_without_a_scheme_is_http_as_httpx_reads_it(flavor, ca, certs, gateway, monkeypatch):
    # HTTPS_PROXY=host:port is common; httpx takes it as http://host:port.
    mod, _ = flavor
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}).start()
    try:
        for k in ("https_proxy", "all_proxy", "ALL_PROXY", "NO_PROXY", "no_proxy"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("HTTPS_PROXY", f"127.0.0.1:{px.port}")
        v = FakeVerifier({certs["gw"].sha256})
        with mod.Client(domains=[DOMAIN], verifier=v, verify=ca.client_context()) as c:
            assert c.get(url(gateway)).status_code == 200
        assert px.connects == [("CONNECT", f"{DOMAIN}:{gateway.port}")]
    finally:
        px.stop()


def test_proxies_cannot_mount_an_unchecked_transport(flavor):
    # httpx 0.27 still takes proxies=, and mounts a plain proxy transport for it, which
    # the client would use instead of the checked one.
    mod, _ = flavor
    with pytest.raises(TypeError, match="cannot be given here"):
        mod.Client(proxies="http://127.0.0.1:1", trust_env=False)


def test_an_unknown_pool_is_refused_rather_than_left_unchecked():
    class T:
        _pool = object()

    with pytest.raises(RuntimeError, match="not supported"):
        _hooks.install(T(), lambda *a: None, is_async=False)


# ---- async ----


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_async_transport_only_options_reach_the_checked_connection(flavor, ca, certs, gateway):
    mod, _ = flavor
    v = FakeVerifier({certs["gw"].sha256})
    async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False,
                               **TRANSPORT_ONLY) as c:
        assert (await c.get(url(gateway))).status_code == 200
        assert _pool_options(c) == TRANSPORT_ONLY
    assert v.calls == [(DOMAIN, certs["gw"].sha256)]


@pytest.mark.anyio
async def test_async_attested_and_unattested(flavor, ca, certs, gateway):
    mod, lib = flavor
    v = FakeVerifier({certs["gw"].sha256})
    async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False) as c:
        assert (await c.get(url(gateway))).status_code == 200
        assert (await c.get(url(gateway))).status_code == 200
    assert v.calls == [(DOMAIN, certs["gw"].sha256)]
    assert len(gateway.requests) == 2

    v = FakeVerifier()
    async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False) as c:
        with pytest.raises(lib.ConnectError) as ei:
            await c.get(url(gateway))
        assert any(isinstance(x, GatewayNotAttested) for x in cause_chain(ei.value))
        with pytest.raises(lib.ConnectError) as ei:
            await c.get("https://example.com/")
        assert isinstance(ei.value.__cause__, GatewayRefused)
    settle()
    assert len(gateway.requests) == 2


# The check does not queue for the app's default worker threads: with all of them busy,
# a wait for one would outlast any connect timeout.
@pytest.mark.anyio
async def test_async_the_check_takes_no_thread_from_the_apps_pool(flavor, ca, certs, gateway):
    import anyio
    import anyio.to_thread

    mod, lib = flavor
    v = FakeVerifier({certs["gw"].sha256})
    limiter = anyio.to_thread.current_default_thread_limiter()
    tokens, limiter.total_tokens = limiter.total_tokens, 1
    held, done = anyio.Event(), anyio.Event()

    async def busy():
        async with limiter:
            held.set()
            await done.wait()

    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(busy)
            await held.wait()
            try:
                async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False) as c:
                    with anyio.fail_after(3):
                        r = await c.get(url(gateway), timeout=lib.Timeout(30, connect=1))
                assert r.status_code == 200
            finally:
                done.set()
    finally:
        limiter.total_tokens = tokens


@pytest.mark.anyio
async def test_async_through_a_connect_tunnel_and_an_inspecting_proxy(flavor, ca, certs, gateway):
    mod, lib = flavor
    targets = {f"{DOMAIN}:{gateway.port}": gateway.port}
    tunnel = Proxy(targets).start()
    mitm = Proxy(targets, inspect=certs["ctx"](certs["other"], "mitm")).start()
    try:
        v = FakeVerifier({certs["gw"].sha256})
        async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False,
                                   proxy=f"http://127.0.0.1:{tunnel.port}") as c:
            assert (await c.get(url(gateway))).status_code == 200
        async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False,
                                   proxy=f"http://127.0.0.1:{mitm.port}") as c:
            with pytest.raises(lib.ConnectError):
                await c.get(url(gateway))
        assert v.calls == [(DOMAIN, certs["gw"].sha256), (DOMAIN, certs["other"].sha256)]
    finally:
        tunnel.stop()
        mitm.stop()


# A client of your own make: its `proxy=` (and `mounts=`, and httpx 0.27's `proxies=`)
# mounts a transport of the library's own for all:// that every request then takes
# instead of the checked one, without an error. The proxy belongs on the transport;
# check_client says whether a client routes everything through it.
def test_a_proxy_on_your_own_client_bypasses_its_transport_and_check_client_refuses_it(flavor, ca, certs, gateway):
    mod, lib = flavor
    px = Proxy({f"{DOMAIN}:{gateway.port}": gateway.port}).start()
    proxy = f"http://127.0.0.1:{px.port}"
    try:
        def transport(cls=mod.GatewayTransport, **kw):
            return cls(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False, **kw)

        v = FakeVerifier()  # approves nothing
        with lib.Client(transport=transport(), proxy=proxy, verify=ca.client_context(), trust_env=False) as own:
            assert own.get(url(gateway)).status_code == 200, "the hazard: the request went out unchecked"
            assert v.calls == []
            with pytest.raises(TypeError, match="bypass the check"):
                mod.check_client(own)
        with lib.Client(transport=transport(), mounts={"all://": lib.HTTPTransport()}, trust_env=False) as own:
            with pytest.raises(TypeError, match="bypass the check"):
                mod.check_client(own)
        if "proxies" in inspect.signature(lib.Client).parameters:  # httpx 0.27
            with pytest.warns(DeprecationWarning, match="proxies"):
                own = lib.Client(transport=transport(), proxies=proxy, trust_env=False)
            with own, pytest.raises(TypeError, match="bypass the check"):
                mod.check_client(own)
        with lib.Client(trust_env=False) as plain, pytest.raises(TypeError, match="not GatewayTransport"):
            mod.check_client(plain)
        with pytest.raises(TypeError, match="not AsyncGatewayTransport"):
            mod.check_client(lib.AsyncClient(transport=transport(), trust_env=False))

        # The proxy on the transport: checked, through the tunnel.
        v = FakeVerifier({certs["gw"].sha256})
        with mod.check_client(lib.Client(transport=transport(proxy=proxy), trust_env=False)) as own:
            assert own.get(url(gateway)).status_code == 200
        assert v.calls == [(DOMAIN, certs["gw"].sha256)]
        assert px.connects[-1] == ("CONNECT", f"{DOMAIN}:{gateway.port}")
        assert mod.check_client(mod.Client(domains=[DOMAIN], verifier=v, trust_env=False)) is not None
        assert mod.check_client(lib.AsyncClient(transport=transport(mod.AsyncGatewayTransport), trust_env=False))
    finally:
        px.stop()


# check_client reads two private attributes of the library's client: _transport and
# _mounts. A version that renamed either is refused, not read as "nothing mounted": a
# client given proxy= would then pass while every request went around the check.
def test_a_library_whose_client_routing_moved_is_refused_rather_than_guessed(flavor):
    mod, lib = flavor
    for cls, transport in ((lib.Client, mod.GatewayTransport), (lib.AsyncClient, mod.AsyncGatewayTransport)):
        for moved in ("_mounts", "_transport"):
            c = cls(transport=transport(domains=[DOMAIN], verifier=FakeVerifier(), trust_env=False),
                    proxy="http://127.0.0.1:9", trust_env=False)
            c.__dict__["_renamed" + moved] = c.__dict__.pop(moved)
            with pytest.raises(RuntimeError, match="not supported"):
                mod.check_client(c)
    other = importlib.import_module("httpx2" if lib.__name__ == "httpx" else "httpx")
    for c in (object(), other.Client(trust_env=False)):
        with pytest.raises(TypeError, match=f"not a {lib.__name__} Client"):
            mod.check_client(c)


# Where no proxy is given, a gateway connection takes the one the HTTP library itself
# picks from the environment, by its own rules: the verifier's other reads (Intel PCS,
# the chain) are made by a client of that library, so the two must not part ways.
PROXY_ENVS = {
    "https": {"HTTPS_PROXY": "http://p.test:1"},
    "schemeless": {"HTTPS_PROXY": "p.test:1"},
    "all": {"ALL_PROXY": "http://a.test:1"},
    "https over all": {"HTTPS_PROXY": "http://p.test:1", "ALL_PROXY": "http://a.test:1"},
    "http only": {"HTTP_PROXY": "http://h.test:1"},
    "no_proxy domain": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "0g.ai"},
    "no_proxy dot": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": ".0g.ai"},
    "no_proxy star prefix": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "*.0g.ai"},
    "no_proxy star in list": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "example.com, *"},
    "no_proxy url": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "https://router-api.0g.ai"},
    "no_proxy pattern": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "all://*0g.ai"},
    "no_proxy upper": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "ROUTER-API.0G.AI"},
    "no_proxy other": {"HTTPS_PROXY": "http://p.test:1", "NO_PROXY": "intel.com"},
    "system only": {},  # macOS and Windows: getproxies() falls back on the system's settings
}


@pytest.mark.parametrize("case", PROXY_ENVS)
def test_a_gateway_connection_takes_the_proxy_the_library_itself_takes(flavor, case, monkeypatch):
    _, lib = flavor
    for k in [k for k in os.environ if k.lower().endswith("_proxy")]:
        monkeypatch.delenv(k)
    for k, val in PROXY_ENVS[case].items():
        monkeypatch.setenv(k, val)
    if case == "system only":
        system = {"https": "http://system.test:3128"}
        env = urllib.request.getproxies_environment
        monkeypatch.setattr(urllib.request, "getproxies", lambda: env() or dict(system))
        monkeypatch.setattr(lib._utils, "getproxies", urllib.request.getproxies)  # one function, as on darwin

    def library(host):
        with lib.Client(trust_env=True) as c:
            t = c._transport_for_url(lib.URL(f"https://{host}/"))
            if t is c._transport:
                return None
            u = t._pool._proxy_url
            return f"{u.scheme.decode()}://{u.host.decode()}:{u.port}"

    for host in ("router-api.0g.ai", "router-api-staging.0g.ai", "api.trustedservices.intel.com"):
        assert _net.proxy_for(host, None, True, lib) == library(host), host


def test_a_library_whose_proxy_reading_moved_is_refused_rather_than_guessed():
    lib = types.SimpleNamespace(__name__="httpx", __version__="9.9", _utils=types.SimpleNamespace(), URL=str)
    with pytest.raises(RuntimeError, match="not supported"):
        _net.proxy_for("router-api.0g.ai", None, True, lib)
    assert _net.proxy_for("router-api.0g.ai", "http://p.test:1", True, lib) == "http://p.test:1"
    assert _net.proxy_for("router-api.0g.ai", None, False, lib) is None
