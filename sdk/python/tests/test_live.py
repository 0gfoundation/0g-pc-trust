"""GatewayVerifier against a local gateway serving a vector's evidence bundle, offline:
the evidence is read over connections pinned to the served certificate (one replica
of several), and a bundle for another certificate fails V1. Plus the verdict cache and
the environment rules."""

import json
import threading
import time

import pytest
from e2ee import needs_e2ee
from servers import CA, Gateway
from test_vectors import content, load

from pc_gateway_verify.dstack.appcompose import Release
from pc_gateway_verify.gateway.errors import GatewayNotAttested, GatewayRefused
from pc_gateway_verify.gateway.live import GatewayVerifier, LiveResult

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
    v = load("positive-mainnet-side-b.json")
    want = v["expect"]["records"][0]["release"]
    full = [Release(r["tag"], content(r["docker_compose_release_yml"])) for r in v["approval"]["releases"]]
    [(_, ac)] = v["app_compose"].items()
    routes = dict(bundle_routes("positive-mainnet-side-b.json"), **{"/v1/gateway/app-compose": (200, content(ac))})
    monkeypatch.setattr("pc_gateway_verify.gateway.live.DOMAIN_ENVIRONMENTS", {DOMAIN: "mainnet"})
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


def test_which_registry_judges_a_domain():
    assert GatewayVerifier()._env("router-api.0g.ai") == "mainnet"
    assert GatewayVerifier()._env("router-api-staging.0g.ai") == "staging"
    with pytest.raises(GatewayRefused, match="pass env"):
        GatewayVerifier()._env("example.com")
    with pytest.raises(GatewayRefused, match="belongs to the mainnet registry"):
        GatewayVerifier(env="staging")._env("router-api.0g.ai")
    with pytest.raises(GatewayRefused, match="only router-api.0g.ai"):
        GatewayVerifier(env="mainnet")._env("example.com")
