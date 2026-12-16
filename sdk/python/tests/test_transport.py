"""The checked transports against local TLS servers, for httpx and httpx2, sync and
async: what is checked, what is refused, and that a refused connection carries no
request. The verdict itself is a stand-in here (FakeVerifier); test_live.py runs the
real verifier."""

import importlib
import ssl
import time

import pytest
from servers import CA, Gateway, Proxy

from pc_gateway_verify.gateway import _hooks
from pc_gateway_verify.gateway.errors import GatewayNotAttested, GatewayRefused
from pc_gateway_verify.gateway.live import LiveResult

DOMAIN = "localhost"


class FakeVerifier:
    """Approves exactly the certificates in `approve`; records every check."""

    def __init__(self, approve=()):
        self.approve = set(approve)
        self.calls = []

    def ensure(self, domain, sha):
        self.calls.append((domain, sha))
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
