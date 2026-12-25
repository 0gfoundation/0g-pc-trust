"""Has the CA revoked the certificate (GATEWAY-EVIDENCE.md §6.4): the cases of
sdk/testdata/revocation, for which pcverify's own conclusions are recorded, then what they
leave out (the download's bounds) and what a verdict makes of the result."""

import base64
import datetime
import importlib
import json
import socket
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from e2ee import REPO_ROOT
from servers import CA, Gateway

from pc_gateway_verify.attest.crl import Revocation, check_revocation, trusted_roots
from pc_gateway_verify.gateway import live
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


def check(c, client, **kw):
    roots = [x509.load_der_x509_certificate(b) for b in ders(c["roots"])]
    return check_revocation(ders(c["chain"]), client=client, roots=roots, now=NOW, **kw)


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
        got = check(c, client)
    want = c["want"]
    assert got.state == DIVERGES.get(name, want["state"]), got.detail
    assert got.detail
    assert len(asked) == want["fetched"]
    if name in DIVERGES:
        return
    assert got.url == want.get("url")
    assert got.reason == REASONS.get(want.get("reason"), want.get("reason"))
    assert (got.revoked_at, got.this_update, got.next_update) == tuple(want.get(k) for k in ("revoked_at", "this_update", "next_update"))


class Redirected:
    """A client whose every request goes to a local port."""

    def __init__(self, port):
        self.port, self.client = port, importlib.import_module("httpx").Client(trust_env=False)

    def stream(self, method, url, **kw):
        return self.client.stream(method, f"http://127.0.0.1:{self.port}/", **kw)


def raw_server(handle):
    srv = socket.create_server(("127.0.0.1", 0))

    def run():
        try:
            s, _ = srv.accept()
            with s:
                s.recv(65536)
                handle(s)
        except OSError:
            pass

    threading.Thread(target=run, daemon=True).start()
    return srv


def test_a_ca_that_does_not_answer_in_time_leaves_the_result_unknown():
    def drip(s):  # a byte at a time, so that no single read times out
        s.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\n")
        for _ in range(100):
            s.sendall(b"0")
            time.sleep(0.05)

    with raw_server(drip) as srv:
        t0 = time.monotonic()
        got = check(CASES["not listed"], Redirected(srv.getsockname()[1]), timeout=0.3)
    assert got.state == "unknown" and "CRL not obtained" in got.detail, got
    assert time.monotonic() - t0 < 2
    got = check(CASES["not listed"], Redirected(1))
    assert got.state == "unknown" and "CRL not obtained" in got.detail, got


def test_a_crl_that_does_not_end_is_not_read_to_the_end():
    sent = [0]

    def flood(s):
        s.sendall(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
        while sent[0] < 64:
            s.sendall(bytes(1 << 20))
            sent[0] += 1

    with raw_server(flood) as srv:
        got = check(CASES["not listed"], Redirected(srv.getsockname()[1]))
    assert got.state == "unknown" and "larger than" in got.detail, got
    assert sent[0] < 64


def test_a_file_full_of_certificates_named_like_the_ca_is_given_up_on():
    c = CASES["another key under the issuer's identifier before the real one"]
    leaf, other, real = c["chain"]
    t0 = time.monotonic()
    got = check(dict(c, chain=[leaf, *[other] * 2000, real]), Redirected(1))
    assert got.state == "unknown"
    assert "does not chain" in got.detail  # though the real one is there, after 2000 others
    assert time.monotonic() - t0 < 3


def test_the_roots_are_mozillas_and_the_contexts():
    ca = CA()
    subjects = {r.subject.rfc4514_string() for r in trusted_roots(ca.client_context())}
    assert any("ISRG Root X1" in s for s in subjects)
    assert ca.cert.subject.rfc4514_string() in subjects

    class Platform:  # a context that leaves verification to the platform
        def get_ca_certs(self, binary_form=False):
            raise NotImplementedError

    assert len(trusted_roots(Platform())) > 50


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


def crl_of(ca, *revoked):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = x509.CertificateRevocationListBuilder().issuer_name(ca.cert.subject).last_update(now - datetime.timedelta(hours=1)).next_update(now + datetime.timedelta(days=9))
    b = b.add_extension(x509.CRLNumber(1), critical=False)
    for serial in revoked:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now - datetime.timedelta(hours=2))
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False).build()
        )
    return b.sign(ca.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_the_verifier_refuses_a_revoked_certificate(tmp_path, monkeypatch, lib_name):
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
        with pytest.raises(GatewayNotAttested, match=r"\(attestation_incomplete\): whether its CA revoked it is not known: CRL not obtained: .*503"):
            v.ensure("localhost", served.sha256)
        # Neither verdict was kept: once the CA answers that it is not revoked, it passes.
        crl_server.routes["/ca.crl"] = (200, crl_of(ca, serial + 1))
        r = v.ensure("localhost", served.sha256)
        assert r.status == "attested" and r.revocation.state == "not_revoked"
        n = len(crl_server.requests)
        assert v.ensure("localhost", served.sha256) is r and len(crl_server.requests) == n, "an attested verdict is reused"
    finally:
        gw.stop()
        crl_server.stop()
