"""The registry verdict (GATEWAY-EVIDENCE.md §8) against a fake chain: the cases
0g-pc-e2ee client/registry's Check distinguishes (sdk/node test/registry.test.js)."""

import pytest

from pc_gateway_verify.attest.keccak import keccak256
from pc_gateway_verify.attest.registry import DEPLOYMENTS as PINNED
from pc_gateway_verify.attest.registry import SEL_UNKNOWN_RECORD, Registry, RpcError, record_id

DIGEST = bytes([0xAB]) * 32
ADDR = "0x0000000000000000000000000000000000000001"
DEPLOYMENTS = {"test": {"chainId": 7, "deployments": [{"address": ADDR, "fromBlock": 100, "toBlock": None}]}}


def time(n):  # block n is at this second
    return 1_000_000 + n * 10


def word(v):
    return int(v).to_bytes(32, "big")


def encode(kind=0, digest=DIGEST, eff=150, ret=0, rev=0, compromised_from=0):
    platform = b"dstack" + bytes(26)
    return word(kind) + platform + digest + keccak256(b"") + word(eff) + word(ret) + word(rev) + word(compromised_from)


class FakeRpc:
    def __init__(self, chain_id=7, finalized=1000, record=None):
        self.cid, self.finalized, self.record, self.calls = chain_id, finalized, record, []

    def chain_id(self):
        return self.cid

    def block(self, tag):
        n = self.finalized if tag == "finalized" else tag
        return n, time(n)

    def eth_call(self, to, data, at):
        self.calls.append((to, data, at))
        if self.record is None:
            raise RpcError({"code": 3, "message": "execution reverted", "data": "0x" + (SEL_UNKNOWN_RECORD + data[4:]).hex()})
        return encode(**self.record)


def check(rpc, issued, env="test", deployments=DEPLOYMENTS):
    return Registry(env, rpc=rpc, deployments=deployments).check(0, DIGEST, issued)


def test_record_id_matches_the_contract_encoding():
    enc = bytes(32) + b"dstack" + bytes(26) + DIGEST + keccak256(b"")
    assert record_id(0, DIGEST) == keccak256(enc)


def test_no_deployment_is_not_covered():
    v = check(FakeRpc(), time(500), "mainnet", {"mainnet": {"chainId": 16661, "deployments": []}})
    assert v.outcome == "not_covered"


def test_no_issuance_time_is_unknown():
    assert check(FakeRpc(record={}), None).outcome == "unknown"


def test_wrong_chain_is_unknown():
    v = check(FakeRpc(chain_id=8, record={}), time(500))
    assert v.outcome == "unknown"
    assert "chain 8, not 7" in v.detail


def test_in_force_at_issuance_is_approved_read_at_the_finalized_block():
    rpc = FakeRpc(record={"eff": 150})
    v = check(rpc, time(500))
    assert v.outcome == "approved", v.detail
    assert rpc.calls[0][2] == 1000


def test_absent_is_rejected():
    v = check(FakeRpc(record=None), time(500))
    assert v.outcome == "rejected"
    assert "not in the registry" in v.detail


def test_effective_after_issuance_is_rejected():
    assert check(FakeRpc(record={"eff": 600}), time(500)).outcome == "rejected"


def test_not_yet_final_is_rejected():
    assert check(FakeRpc(record={"eff": 1001}), time(500)).outcome == "rejected"


def test_revoked_or_compromised_is_rejected_whenever_issued():
    assert check(FakeRpc(record={"rev": 700}), time(500)).outcome == "rejected"
    assert check(FakeRpc(record={"compromised_from": 900}), time(500)).outcome == "rejected"


def test_retired_before_issuance_is_rejected_after_still_approved():
    assert check(FakeRpc(record={"ret": 400}), time(500)).outcome == "rejected"
    v = check(FakeRpc(record={"ret": 600}), time(500))
    assert v.outcome == "approved"
    assert "still trusted" in v.detail


def test_issued_before_the_first_deployment_the_backfilled_record_decides():
    v = check(FakeRpc(record={"eff": 150}), time(50))
    assert v.outcome == "approved"
    assert "backfilled" in v.detail
    assert "not backfilled" in check(FakeRpc(record=None), time(50)).detail


def test_a_record_that_does_not_hold_its_key_is_unknown():
    assert check(FakeRpc(record={"digest": bytes([1]) * 32}), time(500)).outcome == "unknown"


def test_a_second_deployment_is_chosen_by_issuance_time():
    deps = {"test": {"chainId": 7, "deployments": [
        {"address": ADDR, "fromBlock": 100, "toBlock": 300},
        {"address": "0x0000000000000000000000000000000000000002", "fromBlock": 300, "toBlock": None},
    ]}}
    for issued, want in ((time(200), ADDR), (time(400), "0x0000000000000000000000000000000000000002")):
        rpc = FakeRpc(record={"eff": 150})
        assert Registry("test", rpc=rpc, deployments=deps).check(0, DIGEST, issued).outcome == "approved"
        assert rpc.calls[0][0] == want


def test_deployments_json_is_checked_as_0g_pc_e2ee_client_registry_checks_it():
    for env in PINNED:
        Registry(env, rpc=FakeRpc())
    a = "0x0000000000000000000000000000000000000001"
    b = "0x0000000000000000000000000000000000000002"
    bad = {
        "out of order": [{"address": b, "fromBlock": 200, "toBlock": 300}, {"address": a, "fromBlock": 100, "toBlock": None}],
        "a gap": [{"address": a, "fromBlock": 100, "toBlock": 150}, {"address": b, "fromBlock": 200, "toBlock": None}],
        "the last one ended": [{"address": a, "fromBlock": 100, "toBlock": 200}],
        "toBlock before fromBlock": [{"address": a, "fromBlock": 100, "toBlock": 100}, {"address": b, "fromBlock": 100, "toBlock": None}],
        "not an address": [{"address": "0x1", "fromBlock": 100, "toBlock": None}],
    }
    for what, deployments in bad.items():
        with pytest.raises(ValueError):
            Registry("x", rpc=FakeRpc(), deployments={"x": {"chainId": 7, "deployments": deployments}})
    with pytest.raises(ValueError, match="chainId"):
        Registry("x", rpc=FakeRpc(), deployments={"x": {"deployments": []}})
