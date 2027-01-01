"""GatewayVerifier against a local gateway serving a vector's evidence bundle, offline:
the evidence is read over connections pinned to the served certificate (one replica
of several), and a bundle for another certificate fails V1. Plus the verdict cache and
the environment rules."""

import base64
import importlib
import json
import threading
import time
import types
from datetime import datetime

import pytest
from e2ee import needs_e2ee
from servers import CA, Gateway
from test_vectors import content, load

from zg_gateway_verify.attest.registry import DEPLOYMENTS
from zg_gateway_verify.dstack.appcompose import Release
from zg_gateway_verify.gateway.errors import GatewayCheckTimeout, GatewayNotAttested, GatewayRefused
from zg_gateway_verify.gateway.live import GatewayVerifier, LiveResult

DOMAIN = "localhost"


@pytest.fixture(scope="module")
def ca():
    return CA()


def bundle_routes(vector: str):
    """The vector's first record as /evidences/, renamed for DOMAIN."""
    v = load(vector)
    files = {p.split("/", 1)[1]: content(val) for p, val in v["records"][0]["files"].items() if p.startswith("bundle/")}
    want = f"cert-{v['domain']}.pem"
    manifest = files["sha256sum.txt"].replace(want.encode(), f"cert-{DOMAIN}.pem".encode())
    routes = {"/evidences/sha256sum.txt": (200, manifest)}
    for name, b in files.items():
        if name == "sha256sum.txt":
            continue
        routes[f"/evidences/{f'cert-{DOMAIN}.pem' if name == want else name}"] = (200, b)
    return routes


def verifier(ca, gw, **kw):
    local = f"https://{DOMAIN}:{gw.port}"
    return GatewayVerifier(env="staging", verify=ca.client_context(), trust_env=False, timeout=10,
                           rpc_url=f"{local}/rpc", pccs_url=f"{local}/pcs", **kw)


class PortVerifier(GatewayVerifier):
    """Reads the gateway at a local port instead of 443."""

    port = 443

    def _get(self, client, url, deadline, cert_sha256):
        return super()._get(client, url.replace(f"https://{DOMAIN}/", f"https://{DOMAIN}:{self.port}/"), deadline, cert_sha256)


@needs_e2ee
def test_a_bundle_for_another_certificate_fails_v1(ca, tmp_path):
    served = ca.issue(DOMAIN)
    gw = Gateway([served.context(tmp_path, "a")], routes=bundle_routes("positive-staging-side-b.json")).start()
    try:
        v = verifier(ca, gw)
        v.__class__ = PortVerifier
        v.port = gw.port
        r = v.verify(DOMAIN, served.sha256)
    finally:
        gw.stop()
    assert r.status == "attestation_failed", r
    assert r.steps[0].outcome == "fail"
    assert f"the endpoint serves certificate {served.sha256}, but its evidence bundle is for" in r.steps[0].detail
    assert ("GET", "/evidences/quote.json") in gw.requests


@needs_e2ee
def test_evidence_is_read_only_from_the_replica_serving_the_certificate(ca, tmp_path):
    a, b = ca.issue(DOMAIN), ca.issue(DOMAIN)
    gw = Gateway([a.context(tmp_path, "a"), b.context(tmp_path, "b")], routes=bundle_routes("positive-staging-side-b.json")).start()
    try:
        v = verifier(ca, gw)
        v.__class__ = PortVerifier
        v.port = gw.port
        r = v.verify(DOMAIN, b.sha256)  # the first connection lands on a: closed unused, retried
        assert r.steps[0].outcome == "fail" and b.sha256 in r.steps[0].detail, r.steps[0].detail
        time.sleep(0.2)
        assert gw.silent, "the connection to the other replica carried no request"

        c = ca.issue(DOMAIN)  # no replica serves it
        r = v.verify(DOMAIN, c.sha256)
        assert r.status == "attestation_incomplete"
        assert "could not reach the replica serving certificate" in r.error
    finally:
        gw.stop()


@needs_e2ee
def test_a_compose_missing_from_a_fixed_release_list_is_incomplete_not_failed(ca, tmp_path, monkeypatch):
    # releases= is a list given once: a compose missing from it may be a newer release,
    # as with sdk/node's list read before the check began, which it re-reads first.
    # The list is read only where the environment has no registry deployment.
    monkeypatch.setitem(DEPLOYMENTS["mainnet"], "deployments", [])
    v = load("positive-mainnet-side-b.json")
    want = v["expect"]["records"][0]["release"]
    full = [Release(r["tag"], content(r["docker_compose_release_yml"])) for r in v["approval"]["releases"]]
    [(_, ac)] = v["app_compose"].items()
    routes = dict(bundle_routes("positive-mainnet-side-b.json"), **{"/v1/gateway/app-compose": (200, content(ac))})
    monkeypatch.setattr("zg_gateway_verify.gateway.live.DOMAIN_ENVIRONMENTS", {DOMAIN: "mainnet"})
    served = ca.issue(DOMAIN)
    gw = Gateway([served.context(tmp_path, "a")], routes=routes).start()

    def v6(releases):
        ver = GatewayVerifier(verify=ca.client_context(), trust_env=False, timeout=10,
                              pccs_url=f"https://{DOMAIN}:{gw.port}/pcs", releases=releases)
        ver.__class__ = PortVerifier
        ver.port = gw.port
        return ver.verify(DOMAIN, served.sha256).steps[5]

    try:
        found = v6(full)
        assert found.outcome == "pass" and want in found.detail, found.detail
        missing = v6([r for r in full if r.label != want] + [Release("release-older", "services: {}\n")])
        assert missing.outcome == "incomplete", missing.detail
        assert "releases=" in missing.detail
    finally:
        gw.stop()


class CountingVerifier(GatewayVerifier):
    def __init__(self, status, delay=0.0):
        super().__init__(env="staging")
        self.status, self.delay, self.runs = status, delay, 0

    def verify(self, domain, cert_sha256):
        self.runs += 1
        time.sleep(self.delay)
        return LiveResult(domain, cert_sha256, 0, self.status, error="stub")


def test_concurrent_checks_of_one_certificate_share_one_run_and_failures_are_not_cached():
    v = CountingVerifier("attestation_failed", delay=0.3)
    errors = []

    def call():
        try:
            v.ensure(DOMAIN, "ab" * 32)
        except GatewayNotAttested as e:
            errors.append(e)

    threads = [threading.Thread(target=call) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert v.runs == 1 and len(errors) == 5
    with pytest.raises(GatewayNotAttested):
        v.ensure(DOMAIN, "ab" * 32)
    assert v.runs == 2, "a failed verdict is not reused"


# A check outlasting the wait is not cut short: the next caller joins it.
def test_a_wait_that_times_out_leaves_the_check_to_the_next_caller():
    v = CountingVerifier("attested", delay=0.5)
    t0 = time.monotonic()
    with pytest.raises(GatewayCheckTimeout):
        v.ensure(DOMAIN, "ab" * 32, timeout=0.1)
    assert time.monotonic() - t0 < 0.4
    assert v.ensure(DOMAIN, "ab" * 32).status == "attested"
    assert v.runs == 1, "the second call waited for the first one's check"
    with pytest.raises(GatewayCheckTimeout):
        CountingVerifier("attested", delay=0.5).ensure(DOMAIN, "ab" * 32, timeout=-1)


# A check whose thread could not start is not left in flight for the next caller to wait on.
def test_a_check_that_could_not_start_is_not_waited_on(monkeypatch):
    class NoThread(threading.Thread):
        def start(self):
            raise RuntimeError("can't start new thread")

    v = CountingVerifier("attested")
    with monkeypatch.context() as m:
        m.setattr(threading, "Thread", NoThread)
        with pytest.raises(RuntimeError):
            v.ensure(DOMAIN, "ab" * 32, timeout=1)
    t0 = time.monotonic()
    assert v.ensure(DOMAIN, "ab" * 32, timeout=1).status == "attested"
    assert time.monotonic() - t0 < 0.5 and v.runs == 1


def slow_evidence_gateway(ca, tmp_path, seconds):
    served = ca.issue(DOMAIN)
    gw = Gateway([served.context(tmp_path, "a")], delays={"/evidences/sha256sum.txt": seconds}).start()
    v = verifier(ca, gw)
    v.__class__ = PortVerifier
    v.port = gw.port
    return gw, v


def slow_check_failed(ei, took, gw, lib):
    assert isinstance(ei.value, lib.ConnectTimeout), ei.value
    assert isinstance(ei.value.__cause__, GatewayCheckTimeout)
    assert took < 2.5, f"the request took {took:.1f} s with a 1 s connect timeout"
    time.sleep(0.2)
    assert ("GET", "/v1/models") not in gw.requests, "the request was not sent"


# The evidence takes 4 s to arrive, and the verifier would wait 10 s for each read, but
# the client gives connections 1 s: the request fails within it, not after the check.
@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
def test_a_slow_evidence_server_fails_the_request_within_the_connect_timeout(ca, tmp_path, lib_name):
    mod, lib = importlib.import_module(f"zg_gateway_verify.{lib_name}"), importlib.import_module(lib_name)
    gw, v = slow_evidence_gateway(ca, tmp_path, 4)
    try:
        with mod.Client(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False,
                        timeout=lib.Timeout(30, connect=1)) as c:
            t0 = time.monotonic()
            with pytest.raises(lib.TransportError) as ei:
                c.get(f"https://{DOMAIN}:{gw.port}/v1/models")
            slow_check_failed(ei, time.monotonic() - t0, gw, lib)
    finally:
        gw.stop()


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
@pytest.mark.parametrize("lib_name", ["httpx", "httpx2"])
async def test_async_a_slow_evidence_server_fails_the_request_within_the_connect_timeout(ca, tmp_path, lib_name):
    mod, lib = importlib.import_module(f"zg_gateway_verify.{lib_name}"), importlib.import_module(lib_name)
    gw, v = slow_evidence_gateway(ca, tmp_path, 4)
    try:
        async with mod.AsyncClient(domains=[DOMAIN], verifier=v, verify=ca.client_context(), trust_env=False) as c:
            t0 = time.monotonic()
            with pytest.raises(lib.TransportError) as ei:
                await c.get(f"https://{DOMAIN}:{gw.port}/v1/models", timeout=lib.Timeout(30, connect=1))
            slow_check_failed(ei, time.monotonic() - t0, gw, lib)
    finally:
        gw.stop()


def test_which_registry_judges_a_domain():
    assert GatewayVerifier()._env("router-api.0g.ai") == "mainnet"
    assert GatewayVerifier()._env("router-api-staging.0g.ai") == "staging"
    with pytest.raises(GatewayRefused, match="pass env"):
        GatewayVerifier()._env("example.com")
    with pytest.raises(GatewayRefused, match="belongs to the mainnet registry"):
        GatewayVerifier(env="staging")._env("router-api.0g.ai")
    with pytest.raises(GatewayRefused, match="only router-api.0g.ai"):
        GatewayVerifier(env="mainnet")._env("example.com")


# ---- V2 live: collateral as Intel PCS (or a mirror) serves it now ----


def pcs_serving(capture: bytes):
    """A plain client that answers as Intel PCS with a capture's responses (go-tdx-guest
    asks for the QE Identity without dcap-qvl's ?update=standard)."""
    by = {r["url"].lower(): r for r in json.loads(capture)["responses"]}

    class Plain:
        def get(self, url):
            r = by.get(url.lower().removesuffix("?update=standard"))
            if r is None:
                return types.SimpleNamespace(status_code=404, headers={}, content=b"")
            return types.SimpleNamespace(status_code=r["status"], headers=r.get("headers") or {}, content=base64.b64decode(r["body_base64"]))

    return Plain()


# A mirror that serves a TCB Info or QE Identity repeating its Intel-signed member (an
# unsigned copy in another letter case, or the same name twice) fails V2, as it does in
# pcverify (GATEWAY-EVIDENCE.md §5.2): not incomplete, as collateral that could not be
# fetched would be.
@needs_e2ee
@pytest.mark.parametrize("case", ["baseline", "qe_copy_case_variant", "qe_copy_signed_name", "tcbinfo_copy_case_variant",
                                  "tcbinfo_copy_escaped_name", "tcbinfo_copy_underscore"])
def test_live_collateral_that_repeats_its_signed_member_fails(monkeypatch, case):
    from test_capture_parity import EXPECTED, cases, vector_capture

    raw, capture, _ = vector_capture()
    at = json.loads(capture)["captured_at"]
    now = datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp()
    clock = types.SimpleNamespace(time=lambda: now, monotonic=time.monotonic)
    monkeypatch.setattr("zg_gateway_verify.gateway.live.time", clock)
    v = GatewayVerifier(env="staging", trust_env=False)
    step = v._check_quote_now(raw, pcs_serving(cases(capture)[case]))
    assert step.outcome == EXPECTED[case], step.detail
    if step.outcome == "fail":
        assert "Intel signs one" in step.detail, step.detail
