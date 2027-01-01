"""A registry replaced since this version was built: a refusal says so, and stays a
refusal (sdk/node test/published.test.js)."""

import copy
import threading
import time as clock

import httpx
import pytest
from e2ee import needs_e2ee
from servers import CA, Gateway
from test_live import DOMAIN, PortVerifier, bundle_routes, verifier
from test_registry import ADDR as A
from test_registry import DEPLOYMENTS as PINNED
from test_registry import FakeRpc, time

from zg_gateway_verify.attest import published as pub
from zg_gateway_verify.attest.published import PUBLISHED_DEPLOYMENTS, PublishedDeployments, fetch_published
from zg_gateway_verify.attest.registry import DEPLOYMENTS, Registry, Replacement
from zg_gateway_verify.gateway.errors import GatewayNotAttested

B, C = f"0x{2:040x}", f"0x{3:040x}"


def replaced(*blocks, chain_id=7):
    at = [100, *blocks]
    ends = [*blocks, None]
    return {"test": {"chainId": chain_id, "deployments": [
        {"address": a, "fromBlock": f, "toBlock": t} for a, f, t in zip((A, B, C), at, ends)]}}


def replacement(published, issued, rpc=None):
    return Registry("test", rpc=rpc or FakeRpc(), deployments=PINNED).replacement(published, issued)


def test_replacement_is_the_unknown_deployment_that_judges_the_certificate():
    assert replacement(replaced(300), time(400)) == Replacement(B, 300)
    assert replacement(replaced(300, 500), time(600)) == Replacement(C, 500)  # replaced twice: the last
    assert replacement(replaced(300, 500), time(400)) == Replacement(B, 300)  # the one of its time


@pytest.mark.parametrize("published, issued", [
    pytest.param(PINNED, time(400), id="the pinned list"),
    pytest.param(replaced(300), time(200), id="issued before the replacement: still judged by the pinned one"),
    pytest.param(replaced(1001), time(1002), id="a replacement that is not final yet"),
    pytest.param(replaced(300, chain_id=8), time(400), id="another chain"),
    pytest.param(replaced(300), None, id="no issuance time"),
    pytest.param(None, time(400), id="no list"),
    pytest.param({}, time(400), id="no such environment"),
    pytest.param([1], time(400), id="not an object"),
    pytest.param({"test": {"chainId": 7, "deployments": [{"address": "see https://example.com", "fromBlock": 300, "toBlock": None}]}},
                 time(400), id="a malformed list"),
])
def test_no_replacement_where_an_upgrade_would_change_nothing_or_that_cannot_be_told(published, issued):
    assert replacement(published, issued) is None


def test_the_pinned_address_in_another_letter_case_is_no_replacement():
    a = "0x" + "ab" * 20
    pinned = {"test": {"chainId": 7, "deployments": [{"address": a, "fromBlock": 100, "toBlock": None}]}}
    listed = {"test": {"chainId": 7, "deployments": [{"address": "0x" + "AB" * 20, "fromBlock": 100, "toBlock": None}]}}
    assert Registry("test", rpc=FakeRpc(), deployments=pinned).replacement(listed, time(400)) is None


def test_no_replacement_when_the_chain_cannot_be_read():
    class Down(FakeRpc):
        def chain_id(self):
            raise RuntimeError("down")

    assert replacement(replaced(300), time(400), Down()) is None


def test_the_list_is_read_once_kept_and_after_a_failure_not_read_again_for_a_while():
    t, reads, fail = [0.0], [], [False]

    def fetch():
        reads.append(1)
        if fail[0]:
            raise RuntimeError("down")
        return {"n": len(reads)}

    p = PublishedDeployments(fetch, keep=600, retry=60, now=lambda: t[0])
    assert p.get() == {"n": 1}
    t[0] = 599
    assert p.get() == {"n": 1}
    t[0], fail[0] = 600, True
    assert p.get() is None
    t[0] = 659
    assert p.get() is None
    assert len(reads) == 2
    t[0], fail[0] = 660, False
    assert p.get() == {"n": 3}


def test_a_list_that_does_not_come_is_waited_for_once():
    go, reads = threading.Event(), []

    def fetch():
        reads.append(1)
        go.wait(10)
        return {}

    p = PublishedDeployments(fetch, timeout=0.05)
    began = clock.monotonic()
    assert p.get() is None
    assert p.get() is None  # the same read, whose time is up
    assert clock.monotonic() - began < 5
    assert len(reads) == 1
    go.set()


def test_fetch_published(monkeypatch):
    seen = []

    def answer(status, body):
        def handle(request):
            seen.append(str(request.url))
            return httpx.Response(status, content=body)

        with httpx.Client(transport=httpx.MockTransport(handle)) as c:
            return fetch_published(c)

    assert answer(200, b'{"test": 1}') == {"test": 1}
    assert seen == [PUBLISHED_DEPLOYMENTS]
    with pytest.raises(RuntimeError, match="HTTP 503"):
        answer(503, b"{}")
    monkeypatch.setattr(pub, "MAX_BYTES", 10)
    with pytest.raises(RuntimeError, match="larger than 10 bytes"):
        answer(200, b'{"test": 1}')


@needs_e2ee
def test_a_refusal_says_the_registry_was_replaced_once_and_is_still_a_refusal(tmp_path):
    ca = CA()
    served = ca.issue(DOMAIN)
    gw = Gateway([served.context(tmp_path, "a")], routes=bundle_routes("positive-staging-side-b.json")).start()

    class Chain(FakeRpc):  # every record unknown; block n is at second n
        def __init__(self):
            super().__init__(chain_id=DEPLOYMENTS["staging"]["chainId"], finalized=0x7FFFFFFF)

        def block(self, tag):
            n = self.finalized if tag == "finalized" else tag
            return n, n

    def verify(published):
        v = verifier(ca, gw)
        v.__class__ = PortVerifier
        v.port = gw.port
        v._registry = lambda env, plain: Registry(env, rpc=Chain())
        reads = []
        v._published = PublishedDeployments(lambda: reads.append(1) or published)
        r = v.verify(DOMAIN, served.sha256)
        assert len(reads) == 1
        assert r.record.compose_approval.outcome == "rejected", r
        assert r.status == "attestation_failed"
        return r, str(GatewayNotAttested(DOMAIN, r))

    after = copy.deepcopy(DEPLOYMENTS)
    last = after["staging"]["deployments"][-1]
    last["toBlock"] = last["fromBlock"] + 1
    after["staging"]["deployments"].append({"address": C, "fromBlock": last["toBlock"], "toBlock": None})
    try:
        r, message = verify(DEPLOYMENTS)
        assert r.registry_replaced is None and "replaced" not in message
        assert verify(None)[0].registry_replaced is None  # the list could not be read
        r, message = verify(after)
    finally:
        gw.stop()
    assert r.registry_replaced.address == C
    assert message.count("the staging registry has been replaced") == 1
    assert "V6 fail: " in message and "is not in the registry" in message
    assert message.endswith(": upgrade 0g-gateway-verify")
