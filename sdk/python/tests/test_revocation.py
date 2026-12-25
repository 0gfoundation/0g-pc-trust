"""Has the CA revoked the certificate (GATEWAY-EVIDENCE.md §6.4): the cases of
sdk/testdata/revocation, for which pcverify's own conclusions are recorded, then what they
leave out (the download's bounds) and what a verdict makes of the result."""

import base64
import contextlib
import datetime
import gzip
import importlib
import json
import queue
import socket
import ssl
import threading
import time
import warnings
import zlib

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from e2ee import REPO_ROOT
from servers import CA, Gateway, Proxy

from pc_gateway_verify.attest import crl
from pc_gateway_verify.attest.crl import Limit, Revocation, check_revocation, trusted_roots
from pc_gateway_verify.gateway import _hooks, live
from pc_gateway_verify.gateway.errors import GatewayNotAttested
from pc_gateway_verify.gateway.live import GatewayVerifier, LiveResult, live_status
from pc_gateway_verify.gateway.record import RecordResult, pass_

DATA = json.loads((REPO_ROOT / "sdk/testdata/revocation/cases.json").read_text())
CASES = {c["name"]: c for c in DATA["cases"]}
NOW = datetime.datetime.fromisoformat(DATA["now"].replace("Z", "+00:00"))

# Where this verifier is stricter than pcverify, in both SDKs. No public CA signs with SHA-1.
DIVERGES = {"signed with SHA1-RSA": "unknown"}
# `cryptography` does not say which code RFC 5280 does not define it met.
REASONS = {"reason 42": "unrecognized"}


def ders(v):
    return [base64.b64decode(b) for b in v or []]


def check(c, ways_for, **kw):
    return check_revocation(ders(c["chain"]), ways_for=ways_for, roots=lambda: (ders(c["roots"]), None), now=NOW, **kw)


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
@pytest.mark.parametrize("name", CASES)
def test_the_same_conclusion_as_pcverify(name, lib_name):
    lib, c, asked = importlib.import_module(lib_name), CASES[name], []

    def answer(request):
        asked.append(str(request.url))
        headers = {"location": "http://crl.example/elsewhere.crl"} if c["status"] == 302 else {}
        return lib.Response(c["status"], content=base64.b64decode(c["crl"] or ""), headers=headers)

    # follow_redirects: the check does not follow one, whatever the client does.
    with lib.Client(transport=lib.MockTransport(answer), follow_redirects=True) as client:
        got = check(c, lambda url: [lambda limit: contextlib.nullcontext(client)])
    want = c["want"]
    assert got.state == DIVERGES.get(name, want["state"]), got.detail
    assert got.detail
    assert len(asked) == want["fetched"]
    if name in DIVERGES:
        return
    assert got.url == want.get("url")
    assert got.reason == REASONS.get(want.get("reason"), want.get("reason"))
    assert (got.revoked_at, got.this_update, got.next_update) == tuple(want.get(k) for k in ("revoked_at", "this_update", "next_update"))


def through(port, lib_name="httpx"):
    """The verifier's own client for a CRL, sent to a local port as its proxy."""
    v = GatewayVerifier(proxy=f"http://127.0.0.1:{port}", trust_env=False, http=importlib.import_module(lib_name))
    return v._crl_ways


def raw_server(handle):
    """handle(s) for each connection, once s.head, what it sent first, has been read."""
    srv = socket.create_server(("127.0.0.1", 0))

    class Conn(socket.socket):
        head = b""

    def one(s):
        with contextlib.suppress(OSError), s:
            s.head = s.recv(65536)
            handle(s)

    def run():
        with contextlib.suppress(OSError):
            while True:
                s = Conn(fileno=srv.accept()[0].detach())
                threading.Thread(target=one, args=(s,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return srv


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
@pytest.mark.parametrize("head", [b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\n", b"HTTP/1.1 200 OK\r\nx: ", b""], ids=["body", "headers", "status line"])
def test_a_ca_that_does_not_answer_in_time_leaves_the_result_unknown(head, lib_name):
    def drip(s):  # a byte at a time, so that no single read times out
        s.sendall(head)
        for b in b"HTTP/1.1 200 " + b"0" * 87:
            s.sendall(bytes([b]))
            time.sleep(0.05)

    with raw_server(drip) as srv:
        t0 = time.monotonic()
        got = check(CASES["not listed"], through(srv.getsockname()[1], lib_name), timeout=0.3)
    assert got.state == "unknown" and "CRL not obtained" in got.detail, got
    assert time.monotonic() - t0 < 2
    got = check(CASES["not listed"], through(1))
    assert got.state == "unknown" and "CRL not obtained" in got.detail, got


def test_a_host_with_many_dead_addresses_does_not_extend_the_time(monkeypatch):
    dead = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 80)) for i in range(1, 9)]
    monkeypatch.setattr(_hooks.socket, "getaddrinfo", lambda *a, **kw: dead)
    tried = []

    class Inner:
        def connect_tcp(self, host, port, timeout=None, **kw):
            tried.append(host)
            time.sleep(timeout)
            raise TimeoutError(host)

    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        _hooks._BoundedBackend(Inner(), Limit(t0 + 0.4)).connect_tcp("crl.example", 80, timeout=0.4)
    assert len(tried) == 8, "each gets a share of the time"
    assert time.monotonic() - t0 < 1


def test_a_crl_that_does_not_end_is_not_read_to_the_end():
    sent = [0]

    def flood(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
        while sent[0] < 64:
            s.sendall(bytes(1 << 20))
            sent[0] += 1

    with raw_server(flood) as srv:
        got = check(CASES["not listed"], through(srv.getsockname()[1]))
    assert got.state == "unknown" and "larger than" in got.detail, got
    assert sent[0] < 64


def test_a_file_full_of_certificates_named_like_the_ca_is_given_up_on():
    c = CASES["another key under the issuer's identifier before the real one"]
    leaf, other, real = c["chain"]
    t0 = time.monotonic()
    got = check(dict(c, chain=[leaf, *[other] * 2000, real]), through(1))
    assert got.state == "unknown"
    assert "does not chain" in got.detail  # though the real one is there, after 2000 others
    assert time.monotonic() - t0 < 3


def test_a_slow_connection_has_longer_than_a_silent_ca(monkeypatch):
    monkeypatch.setattr(crl, "ANSWER_TIMEOUT", 0.3)
    c = CASES["not listed"]
    body = base64.b64decode(c["crl"])

    def slow(s):
        s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(body) + body[:100])
        time.sleep(0.8)
        s.sendall(body[100:])

    with raw_server(slow) as srv:
        got = check(c, through(srv.getsockname()[1]))
    assert got.state == "not_revoked", got


def test_a_name_that_does_not_resolve_does_not_extend_the_time(monkeypatch):
    monkeypatch.setattr(_hooks.socket, "getaddrinfo", lambda *a, **kw: time.sleep(1.5))
    t0 = time.monotonic()
    got = check(CASES["not listed"], GatewayVerifier(trust_env=False)._crl_ways, timeout=0.3)
    assert got.state == "unknown" and "crl.example did not resolve in time" in got.detail
    assert time.monotonic() - t0 < 1


def subjects(ders):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return {x509.load_der_x509_certificate(d).subject.rfc4514_string() for d in ders}


def test_the_roots_are_mozillas_and_the_contexts():
    ca = CA()
    roots, problem = trusted_roots(ca.client_context())
    assert problem is None
    assert any("ISRG Root X1" in s for s in subjects(roots))
    assert ca.cert.subject.rfc4514_string() in subjects(roots)

    class Platform:  # a context that leaves verification to the platform
        def get_ca_certs(self, binary_form=False):
            raise NotImplementedError

    assert len(trusted_roots(Platform())[0]) > 50


def test_the_processs_warnings_are_left_alone(monkeypatch):
    # Mozilla's bundle and the system's hold roots `cryptography` warns of. Silencing that
    # with warnings.catch_warnings, which is not thread-safe, can leave a program that runs
    # two checks at once without warnings for good.
    c = CASES["listed, reason 5"]
    fetch = through(1)

    def roots():
        found, problem = trusted_roots(ssl.create_default_context())
        return [*found, *ders(c["roots"])], problem

    with warnings.catch_warnings(record=True) as emitted:
        warnings.simplefilter("always")
        with monkeypatch.context() as m:
            for name in ("catch_warnings", "simplefilter", "filterwarnings", "resetwarnings"):
                m.setattr(warnings, name, lambda *a, _name=name, **kw: pytest.fail(f"warnings.{_name} called"))
            got = check_revocation(ders(c["chain"]), ways_for=fetch, roots=roots, now=NOW)
    assert "CRL not obtained" in got.detail, got  # so a path was found
    assert not [w for w in emitted if "serial" in str(w.message)]


@pytest.fixture
def certifi_holds(monkeypatch, tmp_path):
    def holds(content):
        path = tmp_path / "cacert.pem"
        if content is not None:
            path.write_bytes(content)
        monkeypatch.setattr(certifi, "where", lambda: str(path))
        crl._mozilla_roots.cache_clear()

    yield holds
    crl._mozilla_roots.cache_clear()


@pytest.mark.parametrize("content", [None, b"", b"\xff not a bundle", b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"])
def test_a_certifi_bundle_that_cannot_be_read_is_named_and_the_contexts_roots_still_count(certifi_holds, content):
    certifi_holds(content)
    ca, c = CA(), CASES["not listed"]
    roots, problem = trusted_roots(ca.client_context())
    assert ca.cert.subject.rfc4514_string() in subjects(roots)
    assert "certifi" in problem
    got = check_revocation(ders(c["chain"]), ways_for=through(1), roots=trusted_roots, now=NOW)
    assert got.state == "unknown" and "does not chain to a trusted CA (Mozilla's roots could not be read from the certifi package" in got.detail


def test_a_damaged_certificate_in_certifis_bundle_is_told_and_the_others_count(certifi_holds):
    with open(certifi.where(), "rb") as f:
        good = f.read()
    head = b"-----BEGIN CERTIFICATE-----\n"
    total = good.count(head)
    certifi_holds(good.replace(head + b"MII", head + b"MII****", 1).replace(head + b"MII", head + b"M", 1))
    roots, problem = trusted_roots()
    assert len(roots) in (total - 1, total - 2) and f"{len(roots)} of {total} certificates can be read" in problem


def rc(state):
    return Revocation(state, "why")


def test_the_verdict_only_a_certificate_known_not_to_be_revoked_is_attested():
    assert live_status("pass", rc("not_revoked")) == "attested"
    assert live_status("pass", rc("revoked")) == "revoked"
    for r in (rc("unknown"), rc("expired"), None):
        assert live_status("pass", r) == "attestation_incomplete"
    # Evidence that fails, or is not complete, is not made to look better or worse by the CA.
    for state in ("not_revoked", "revoked", "unknown"):
        assert live_status("fail", rc(state)) == "attestation_failed"
        assert live_status("incomplete", rc(state)) == "attestation_incomplete"


def test_not_attested_says_that_the_certificate_is_revoked_or_why_that_is_not_known():
    def message(status, state):
        return str(GatewayNotAttested("d", LiveResult("d", "aa", 0, status, revocation=rc(state))))

    assert message("revoked", "revoked").endswith("is not attested (revoked): why")
    assert message("attestation_incomplete", "unknown").endswith("whether its CA revoked it is not known: why")


# ---- GatewayVerifier against a gateway whose CA lists, or does not list, its certificate ----


def crl_of(ca, *revoked, at=None):
    now = at or datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateRevocationListBuilder().issuer_name(ca.cert.subject).last_update(now - datetime.timedelta(hours=1)).next_update(now + datetime.timedelta(days=9))
    b = b.add_extension(x509.CRLNumber(1), critical=False)
    for serial in revoked:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now - datetime.timedelta(hours=2))
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False).build()
        )
    return b.sign(ca.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_the_verifier_refuses_a_revoked_certificate(tmp_path, monkeypatch, certifi_holds, lib_name):
    lib = importlib.import_module(lib_name)
    ca = CA()
    crl_server = Gateway([], routes={}).start(plain=True)
    served = ca.issue("localhost", crl=f"http://127.0.0.1:{crl_server.port}/ca.crl")
    serial = x509.load_der_x509_certificate(served.der).serial_number
    pem = served.cert_pem + ca.pem
    routes = {"/evidences/sha256sum.txt": (200, b"%s  cert-localhost.pem\n" % (b"0" * 64)), "/evidences/cert-localhost.pem": (200, pem), "/evidences/quote.json": (200, b"{}")}
    gw = Gateway([served.context(tmp_path, "a")], routes=routes).start()

    class Port(GatewayVerifier):
        def _get(self, client, url, deadline, cert_sha256):
            return super()._get(client, url.replace("https://localhost/", f"https://localhost:{gw.port}/"), deadline, cert_sha256)

    # The evidence itself passes: a test cannot have a genuine quote for its own certificate.
    record = RecordResult(cert_sha256=served.sha256, quote_sha256="", steps=[pass_("stub")] * 6, outcome="pass")
    monkeypatch.setattr(live, "verify_record", lambda **kw: record)
    v = Port(env="staging", verify=ca.client_context(), trust_env=False, timeout=5, http=lib)
    try:
        crl_server.routes["/ca.crl"] = (200, crl_of(ca, serial))
        with pytest.raises(GatewayNotAttested, match=r"\(revoked\): revoked by the CA at .* \(keyCompromise\)") as ei:
            v.ensure("localhost", served.sha256)
        assert ei.value.result.revocation.reason == "keyCompromise"
        del crl_server.routes["/ca.crl"]
        crl_server.routes["/ca.crl"] = (503, b"")
        with pytest.raises(GatewayNotAttested, match=r"\(attestation_incomplete\): whether its CA revoked it is not known: CRL not obtained from http://127.0.0.1.*: status 503"):
            v.ensure("localhost", served.sha256)
        # Neither verdict was kept: once the CA answers that it is not revoked, it passes.
        crl_server.routes["/ca.crl"] = (200, crl_of(ca, serial + 1))
        r = v.ensure("localhost", served.sha256)
        assert r.status == "attested" and r.revocation.state == "not_revoked"
        n = len(crl_server.requests)
        assert v.ensure("localhost", served.sha256) is r and len(crl_server.requests) == n, "an attested verdict is reused"

        # certifi's bundle is missing: the client's own roots still lead to the CA.
        certifi_holds(None)
        v._cache.clear()
        assert v.ensure("localhost", served.sha256).status == "attested"

        # A CA that does not answer is what the refusal names, within the 5 s OpenAI's client
        # allows a connection, though the rest of the check takes half of that.
        def slowly(**kw):
            time.sleep(2.5)
            return record

        monkeypatch.setattr(live, "verify_record", slowly)
        v._cache.clear()
        crl_server.delays["/ca.crl"] = 4
        with pytest.raises(GatewayNotAttested, match="known: CRL not obtained from http://127.0.0.1"):
            v.ensure("localhost", served.sha256, timeout=5)
    finally:
        gw.stop()
        crl_server.stop()


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_the_crl_takes_the_proxy_the_environment_gives_for_https_unless_it_gives_one_for_http(monkeypatch, lib_name):
    # The CA's host does not resolve: only a proxy reaches it. Many networks set only HTTPS_PROXY.
    lib, c = importlib.import_module(lib_name), CASES["not listed"]
    proxy = Gateway([], routes={"http://crl.example/90.crl": (200, base64.b64decode(c["crl"]))}).start(plain=True)
    url, dead = f"http://127.0.0.1:{proxy.port}", "http://127.0.0.1:1"
    try:
        for env, state in [
            ({"HTTPS_PROXY": url}, "not_revoked"),
            ({"ALL_PROXY": url}, "not_revoked"),
            ({"HTTPS_PROXY": dead, "HTTP_PROXY": url}, "not_revoked"),
            ({"HTTPS_PROXY": url, "HTTP_PROXY": dead}, "unknown"),
            ({"HTTPS_PROXY": url, "NO_PROXY": "crl.example"}, "unknown"),
            ({"HTTPS_PROXY": url, "NO_PROXY": "http://crl.example"}, "unknown"),
            ({}, "unknown"),
        ]:
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
                monkeypatch.delenv(k, raising=False)
                monkeypatch.delenv(k.lower(), raising=False)
            for k, v in env.items():
                monkeypatch.setenv(k, v)
            got = check(c, GatewayVerifier(http=lib)._crl_ways, timeout=3)
            assert got.state == state, (env, got.detail)
        monkeypatch.setenv("HTTPS_PROXY", url)
        got = check(c, GatewayVerifier(http=lib, trust_env=False)._crl_ways, timeout=3)
        assert got.state == "unknown"
    finally:
        proxy.stop()


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_where_the_https_proxy_does_not_get_the_crl_it_is_read_directly(monkeypatch, lib_name):
    # A network that lets http out directly, behind a proxy that only tunnels.
    lib, ca = importlib.import_module(lib_name), CA()
    host = Gateway([], routes={"/ca.crl": (200, crl_of(ca))}).start(plain=True)
    address = f"http://127.0.0.1:{host.port}/ca.crl"
    refusing = Gateway([], routes={address: (405, b"")}).start(plain=True)
    leaf = ca.issue("localhost", crl=address).der
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(k, raising=False)
        monkeypatch.delenv(k.lower(), raising=False)

    def state(proxy=None):
        return check_revocation([leaf], ways_for=GatewayVerifier(http=lib, proxy=proxy)._crl_ways, roots=lambda: ([ca.cert.public_bytes(serialization.Encoding.DER)], None), timeout=1)

    try:
        with raw_server(lambda s: time.sleep(2)) as silent:
            for port in (refusing.port, silent.getsockname()[1]):
                monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{port}")
                assert state().state == "not_revoked", state()
        assert refusing.requests, "the proxy was asked first"
        # A proxy given as such is not gone around.
        got = state(f"http://127.0.0.1:{refusing.port}")
        assert got.state == "unknown" and "405" in got.detail
    finally:
        host.stop()
        refusing.stop()


@pytest.fixture
def crl_host(monkeypatch):
    """A CA whose CRL host only a proxy can name, a leaf of its, and the check of it."""
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(k, raising=False)
        monkeypatch.delenv(k.lower(), raising=False)
    ca = CA()
    host = Gateway([], routes={"/ca.crl": (200, crl_of(ca))}).start(plain=True)
    roots = [ca.cert.public_bytes(serialization.Encoding.DER)]

    def state(lib, proxy, address="http://ca.example/ca.crl", timeout=2):
        leaf = ca.issue("localhost", crl=address).der
        return check_revocation([leaf], ways_for=GatewayVerifier(http=lib, proxy=proxy)._crl_ways, roots=lambda: (roots, None), timeout=timeout)

    yield ca, host, state
    host.stop()


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_proxy_that_only_tunnels_is_asked_to(crl_host, monkeypatch, tmp_path, lib_name):
    ca, host, state = crl_host
    lib = importlib.import_module(lib_name)
    targets = {"ca.example:80": host.port}
    plain, over_tls = Proxy(targets).start(), Proxy(targets, tls=ca.issue("localhost").context(tmp_path, "proxy")).start()
    refusing = Proxy({}).start()
    try:
        for proxy in (
            f"http://user:p%40ss@127.0.0.1:{plain.port}",
            lib.Proxy(f"http://127.0.0.1:{plain.port}", auth=("user", "p@ss"), headers={"x-own": "1"}),
            lib.Proxy(f"https://localhost:{over_tls.port}", auth=("user", "p@ss"), ssl_context=ca.client_context()),
        ):
            got = state(lib, proxy)
            assert got.state == "not_revoked", got
        for px in (plain, over_tls):
            assert px.connects[-1] == ("CONNECT", "ca.example:80")
            assert "Proxy-Authorization: Basic dXNlcjpwQHNz" in px.heads[-1]
        assert "x-own: 1" in [h.lower() for h in plain.heads[-1]]
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{plain.port}")
        assert state(lib, None).state == "not_revoked"

        got = state(lib, f"http://127.0.0.1:{refusing.port}")
        assert got.state == "unknown" and got.detail.endswith(": status 403; then proxy status 403 for CONNECT"), got
    finally:
        for px in (plain, over_tls, refusing):
            px.stop()


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_proxys_answer_that_is_not_a_crl_to_decide_by_leaves_it_to_the_next_way(crl_host, monkeypatch, lib_name):
    ca, host, state = crl_host
    lib = importlib.import_module(lib_name)
    address = f"http://127.0.0.1:{host.port}/ca.crl"
    now = datetime.datetime.now(datetime.timezone.utc)
    stale = crl_of(ca, at=now - datetime.timedelta(days=20))

    def stalls(s):
        s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\nx")
        time.sleep(3)

    pages = [Gateway([], routes={address: (200, body)}).start(plain=True) for body in (b"<html>blocked</html>", stale)]
    try:
        with raw_server(stalls) as stalling:
            for port in (*(p.port for p in pages), stalling.getsockname()[1]):
                monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{port}")
                t0 = time.monotonic()
                got = state(lib, None, address, timeout=3)
                assert got.state == "not_revoked" and time.monotonic() - t0 < 2.7, got  # it does not hold up the next
        # HTTP_PROXY, and a proxy given as such, are not gone around.
        monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{pages[1].port}")
        for proxy in (None, f"http://127.0.0.1:{pages[1].port}"):
            got = state(lib, proxy, address)
            assert got.state == "unknown" and got.detail.startswith("CRL is stale: ") and got.next_update, got
    finally:
        for p in pages:
            p.stop()


@pytest.mark.parametrize("answer", [b"", b"nonsense", b"x" * 70000, b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"])
def test_a_tunnel_that_does_not_open_leaves_the_result_unknown(crl_host, answer):
    _, _, state = crl_host
    with raw_server(lambda s: s.sendall(answer)) as srv:
        t0 = time.monotonic()
        got = state(importlib.import_module("httpx"), f"http://127.0.0.1:{srv.getsockname()[1]}", timeout=1)
    assert got.state == "unknown" and "CRL not obtained" in got.detail and time.monotonic() - t0 < 2, got


def test_however_many_ways_are_silent_the_wait_is_not_their_sum(crl_host, monkeypatch):
    _, _, state = crl_host
    monkeypatch.setattr(crl, "ANSWER_TIMEOUT", 1.0)
    with raw_server(lambda s: time.sleep(3)) as silent:
        t0 = time.monotonic()
        got = state(importlib.import_module("httpx"), f"http://127.0.0.1:{silent.getsockname()[1]}", timeout=10)
    assert got.state == "unknown" and time.monotonic() - t0 < 1.6, got


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_slow_proxy_has_the_whole_time_to_answer(crl_host, monkeypatch, lib_name):
    ca, _, state = crl_host
    monkeypatch.setattr(crl, "ANSWER_TIMEOUT", 0.9)
    body = crl_of(ca)

    def slow(s):
        if s.head.startswith(b"GET "):  # it forwards, and does not answer a CONNECT
            time.sleep(0.6)
            s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(body) + body)
        time.sleep(1)

    with raw_server(slow) as srv:
        proxy = f"http://127.0.0.1:{srv.getsockname()[1]}"
        assert state(importlib.import_module(lib_name), proxy).state == "not_revoked"
        monkeypatch.setenv("HTTPS_PROXY", proxy)
        assert state(importlib.import_module(lib_name), None).state == "not_revoked"


def test_the_next_way_is_not_asked_while_one_that_answers_is_being_read(crl_host, monkeypatch):
    ca, _, state = crl_host
    body, asked = crl_of(ca), []

    def slow(s):
        asked.append(s.head[:4])
        s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(body) + body[:50])
        time.sleep(0.5)
        s.sendall(body[50:])

    with raw_server(slow) as srv:
        assert state(importlib.import_module("httpx"), f"http://127.0.0.1:{srv.getsockname()[1]}").state == "not_revoked"
    assert asked == [b"GET "]


def test_once_one_way_has_decided_the_others_are_ended(crl_host, monkeypatch):
    _, host, state = crl_host
    ended = queue.Queue()

    def drips(s):
        try:
            for _ in range(60):
                s.sendall(b"H")
                time.sleep(0.05)
        except OSError:
            ended.put(time.monotonic())

    with raw_server(drips) as srv:
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{srv.getsockname()[1]}")
        assert state(importlib.import_module("httpx"), None, f"http://127.0.0.1:{host.port}/ca.crl", timeout=9).state == "not_revoked"
        t0 = time.monotonic()
        assert max(ended.get(timeout=3) for _ in range(2)) - t0 < 0.5  # asked to forward, and to tunnel


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_proxy_is_asked_not_to_answer_from_its_cache(crl_host, lib_name):
    """One that does would hide a revocation until its copy expires."""
    ca, _, state = crl_host
    lib = importlib.import_module(lib_name)
    body, heads = crl_of(ca), []

    def answer(s):
        heads.append(s.head.decode().lower().split("\r\n"))
        s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: %d\r\n\r\n" % len(body) + body)

    with raw_server(answer) as srv:
        proxy = f"http://127.0.0.1:{srv.getsockname()[1]}"
        assert state(lib, proxy).state == "not_revoked"
        with GatewayVerifier(http=lib, proxy=proxy)._plain_client() as plain:  # Intel PCS, the chain
            plain.get("http://pcs.example/")
            plain.post("http://rpc.example/", json={})
    assert len(heads) == 3
    for head in heads:
        assert "cache-control: no-cache, no-store" in head and "pragma: no-cache" in head, head


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_compressed_answer_is_not_unpacked(crl_host, lib_name, monkeypatch):
    """httpx unpacks a chunk whole: a few kB would take gigabytes."""
    ca, _, state = crl_host
    lib = importlib.import_module(lib_name)
    unpacked = []
    monkeypatch.setattr(zlib, "decompressobj", lambda *a: unpacked.append(a))
    bomb = gzip.compress(gzip.compress(bytes(64 << 20)))
    head = b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\nContent-Encoding: gzip\r\ncontent-length: %d\r\n\r\n" % len(bomb)
    with raw_server(lambda s: s.sendall(head + bomb)) as srv:
        url = f"http://127.0.0.1:{srv.getsockname()[1]}/ca.crl"
        got = state(lib, None, url)
        assert got.state == "unknown" and got.detail.endswith("compressed (gzip, gzip), which was not asked for"), got
        with lib.Client() as client, pytest.raises(RuntimeError, match=r"GET /ca.crl: compressed"):  # an evidence file
            GatewayVerifier(http=lib)._get(client, url, time.monotonic() + 5, "00")
    assert not unpacked
    ways = [lambda limit: lib.Client(transport=lib.MockTransport(lambda r: lib.Response(200, content=crl_of(ca), headers={"content-encoding": "Identity"})))]
    leaf = ca.issue("localhost", crl="http://ca.example/ca.crl").der
    roots = [ca.cert.public_bytes(serialization.Encoding.DER)]
    assert check_revocation([leaf], ways_for=lambda url: ways, roots=lambda: (roots, None)).state == "not_revoked"
