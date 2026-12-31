"""The PCRegistry (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §8): is a record approved for
a certificate issued at time I? A port of 0g-pc-e2ee client/registry (check.go,
registry.go, rpc.go). Deployments are pinned here, as that package pins them: a
verifier never takes the contract address from the party it is verifying."""

import json
import re
import threading
from dataclasses import dataclass
from importlib import resources
from typing import Any, Protocol

from .dcap import iso
from .keccak import keccak256

# A copy of contracts/deployments.json, the file the site and 0g-pc-e2ee read too
# (scripts/sync_pins.py; tests/test_pins.py fails when the two differ).
DEPLOYMENTS: dict = json.loads(resources.files(__package__).joinpath("pins/deployments.json").read_text("utf-8"))

DEFAULT_RPC = {16661: "https://evmrpc.0g.ai", 16602: "https://evmrpc-testnet.0g.ai"}

KIND_GATEWAY = 0
KIND_OS_IMAGE = 1


def _selector(sig: str) -> bytes:
    return keccak256(sig.encode())[:4]


SEL_GET_RECORD = _selector("getRecord(bytes32)")
SEL_UNKNOWN_RECORD = _selector("UnknownRecord(bytes32)")
_EMPTY_SCOPE_HASH = keccak256(b"")


def platform_id(name: str) -> bytes:
    """A record's platform: the runtime's name, zero-padded to bytes32 ("dstack"; tapp later)."""
    b = name.encode()
    if len(b) > 32:
        raise ValueError(f"platform name {name!r} is longer than 32 bytes")
    return b + bytes(32 - len(b))


PLATFORM_DSTACK = platform_id("dstack")


def record_id(kind: int, digest: bytes, scope: bytes = b"", platform: bytes = PLATFORM_DSTACK) -> bytes:
    """keccak256(abi.encode(uint8 kind, bytes32 platform, bytes32 digest, keccak256(scope)))."""
    if len(digest) != 32:
        raise ValueError(f"a record digest is 32 bytes, not {len(digest)}")
    return keccak256(bytes(31) + bytes([kind]) + platform + bytes(digest) + keccak256(scope))


@dataclass(frozen=True)
class Record:
    kind: int
    platform: bytes
    digest: bytes
    scope_hash: bytes
    eff: int
    ret: int
    rev: int
    compromised_from: int


def decode_record(b: bytes) -> Record:
    if len(b) != 256:
        raise ValueError(f"getRecord returned {len(b)} bytes, want 256")
    w = [b[32 * i : 32 * (i + 1)] for i in range(8)]
    for word, max_len in ((0, 1), (4, 8), (5, 8), (6, 8), (7, 8)):
        if any(w[word][: 32 - max_len]):
            raise ValueError(f"getRecord word {word} is out of range")

    def u64(i):
        return int.from_bytes(w[i][24:], "big")

    return Record(w[0][31], w[1], w[2], w[3], u64(4), u64(5), u64(6), u64(7))


class RpcError(Exception):
    def __init__(self, e: dict):
        super().__init__(f"rpc error {e.get('code')}: {e.get('message')}")
        self.data = e.get("data")


class Rpc:
    """A minimal JSON-RPC client over an httpx (or httpx2) Client."""

    def __init__(self, url: str, client: Any):
        self.url = url
        self.client = client
        self._id = 0
        self._lock = threading.Lock()

    def call(self, method: str, params: list):
        with self._lock:
            self._id += 1
            rid = self._id
        res = self.client.post(self.url, json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        if res.status_code // 100 != 2:
            raise RuntimeError(f"{method}: HTTP {res.status_code}")
        env = res.json()
        if not isinstance(env, dict):
            raise RuntimeError(f"{method}: not a JSON-RPC response")
        if env.get("error"):
            raise RpcError(env["error"])
        if env.get("result") is None:
            raise RuntimeError(f"{method}: empty result")
        return env["result"]

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block(self, tag: int | str) -> tuple[int, int]:
        """(number, timestamp) of a block by number or tag."""
        b = self.call("eth_getBlockByNumber", [hex(tag) if isinstance(tag, int) else tag, False])
        return int(b["number"], 16), int(b["timestamp"], 16)

    def eth_call(self, to: str, data: bytes, at: int) -> bytes:
        out = self.call("eth_call", [{"to": to, "data": "0x" + data.hex()}, hex(at)])
        return bytes.fromhex(out[2:] if out.startswith("0x") else out)


class RpcLike(Protocol):
    def chain_id(self) -> int: ...
    def block(self, tag: int | str) -> tuple[int, int]: ...
    def eth_call(self, to: str, data: bytes, at: int) -> bytes: ...


_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")


def _block(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 2**53 - 1


def check_deployments(env: str, e) -> None:
    """An environment's entry of deployments.json, checked as 0g-pc-e2ee client/registry
    checks it: a chain id, and deployments oldest first, each ending where the next
    begins, the last one in use. Registry.check relies on that order."""
    where = f"deployments.json: {env}"
    if not isinstance(e, dict) or not _block(e.get("chainId")) or e["chainId"] <= 0:
        raise ValueError(f"{where} has no chainId")
    deps = e.get("deployments")
    if not isinstance(deps, list):
        raise ValueError(f"{where} has no deployments list")
    for i, d in enumerate(deps):
        addr = d.get("address") if isinstance(d, dict) else None
        if not isinstance(addr, str) or not _ADDRESS.fullmatch(addr):
            raise ValueError(f"{where}: entry {i}: address {json.dumps(addr)} is not an address")
        if not _block(d.get("fromBlock")):
            raise ValueError(f"{where}: entry {i}: fromBlock is not a block number")
        to = d.get("toBlock")
        if to is not None and not (_block(to) and to > d["fromBlock"]):
            raise ValueError(f"{where}: entry {i}: toBlock {to} is not after fromBlock {d['fromBlock']}")
        if i > 0 and deps[i - 1].get("toBlock") != d["fromBlock"]:
            raise ValueError(f"{where}: entry {i}: the previous deployment must end at its fromBlock {d['fromBlock']}")
    if deps and deps[-1].get("toBlock") is not None:
        raise ValueError(f"{where}: the last deployment has a toBlock; it must be the one in use")


@dataclass(frozen=True)
class Replacement:
    """A deployment this version does not know (Registry.replacement)."""

    address: str
    from_block: int


@dataclass
class Verdict:
    outcome: str  # 'approved' | 'rejected' | 'unknown' | 'not_covered'
    detail: str
    source: str
    record_id: str


class Registry:
    """One environment's registry. check() answers for one record; the finalized block
    and block times are read once per instance, so every record of one run agrees."""

    def __init__(self, env: str, *, rpc: RpcLike, deployments: dict | None = None, platform: str = "dstack"):
        deployments = DEPLOYMENTS if deployments is None else deployments
        self.platform = platform_id(platform)
        e = deployments.get(env)
        if e is None:
            raise ValueError(f"no registry environment {json.dumps(env)}")
        check_deployments(env, e)
        self.env = env
        self.chain_id: int = e["chainId"]
        self.deployments: list[dict] = e["deployments"]
        self.rpc = rpc
        self._final: tuple[int, int] | None = None
        self._final_error: Exception | None = None
        self._blocks: dict[int, int] = {}
        self._lock = threading.Lock()

    def source(self, dep: dict | None = None) -> str:
        if dep:
            return f"{self.env} registry {dep['address']} on chain {self.chain_id}"
        return f"{self.env} registry on chain {self.chain_id}"

    def _finalized(self) -> tuple[int, int]:
        with self._lock:
            if self._final_error is not None:
                raise self._final_error
            if self._final is None:
                try:
                    got = self.rpc.chain_id()
                    if got != self.chain_id:
                        raise RuntimeError(f"the RPC endpoint serves chain {got}, not {self.chain_id}")
                    self._final = self.rpc.block("finalized")
                except Exception as e:
                    self._final_error = e
                    raise
            return self._final

    def _block_time(self, n: int) -> int:
        with self._lock:
            if n not in self._blocks:
                self._blocks[n] = self.rpc.block(n)[1]
            return self._blocks[n]

    def check(self, kind: int, digest: bytes, issued: int | None) -> Verdict:
        """kind 0 GATEWAY, 1 OS_IMAGE; digest 32 bytes; issued the certificate's issuance
        time in seconds, or None."""
        rid = record_id(kind, digest, b"", self.platform)
        rid_hex = rid.hex()

        def v(outcome, detail, dep=None):
            return Verdict(outcome, detail, self.source(dep), rid_hex)

        if not self.deployments:
            return v("not_covered", f"the {self.env} registry has no deployment yet")
        if issued is None:
            return v("unknown", "the certificate has no issuance time (no embedded SCT), so no deployment can be chosen")
        dep = None
        try:
            fin_number, _ = self._finalized()
            if self.deployments[0]["fromBlock"] > fin_number:
                return v("not_covered", f"the {self.env} registry's first deployment (block {self.deployments[0]['fromBlock']}) is not final yet")
            for d in self.deployments:
                if d["fromBlock"] > fin_number:
                    break
                if self._block_time(d["fromBlock"]) > issued:
                    break
                dep = d
            backfilled = dep is None
            if dep is None:
                dep = self.deployments[0]
        except Exception as e:
            return v("unknown", str(e))
        try:
            rec = decode_record(self.rpc.eth_call(dep["address"], SEL_GET_RECORD + rid, fin_number))
        except Exception as e:
            rd = None
            if isinstance(e, RpcError) and isinstance(e.data, str):
                try:
                    rd = bytes.fromhex(e.data[2:] if e.data.startswith("0x") else e.data)
                except ValueError:
                    rd = None
            if rd == SEL_UNKNOWN_RECORD + rid:
                extra = f" (issued {iso(issued)}, before its first deployment, and not backfilled)" if backfilled else ""
                return v("rejected", f"record {rid_hex} is not in the registry{extra}", dep)
            return v("unknown", f"getRecord({rid_hex}) at {dep['address']}, block {fin_number}: {e}", dep)
        if rec.kind != kind or rec.platform != self.platform or rec.digest != bytes(digest) or rec.scope_hash != _EMPTY_SCOPE_HASH:
            return v("unknown", f"record {rid_hex} does not hold the key it is filed under", dep)
        try:
            if rec.compromised_from != 0:
                return v("rejected", f"record {rid_hex} was compromised from block {rec.compromised_from}", dep)
            if rec.rev != 0:
                return v("rejected", f"record {rid_hex} was revoked at block {rec.rev}", dep)
            if rec.eff > fin_number:
                return v("rejected", f"record {rid_hex} takes effect at block {rec.eff}, after the finalized block {fin_number}", dep)
            if backfilled:
                return v("approved", f"issued {iso(issued)}, before the {self.env} registry's first deployment: backfilled record {rid_hex}, effective from block {rec.eff}", dep)
            eff_at = self._block_time(rec.eff)
            if eff_at > issued:
                return v("rejected", f"record {rid_hex} took effect at block {rec.eff} ({iso(eff_at)}), after the certificate was issued ({iso(issued)})", dep)
            if rec.ret != 0:
                ret_at = self._block_time(rec.ret)
                if ret_at <= issued:
                    return v("rejected", f"record {rid_hex} was retired at block {rec.ret} ({iso(ret_at)}), before the certificate was issued ({iso(issued)})", dep)
        except Exception as e:
            return v("unknown", str(e), dep)
        retired = f", retired at block {rec.ret} (after issuance; still trusted)" if rec.ret != 0 else ""
        return v("approved", f"record {rid_hex}, effective from block {rec.eff}{retired}", dep)

    def replacement(self, published, issued: int | None) -> Replacement | None:
        """The deployment that `published` (a deployments.json newer than the pinned one,
        perhaps) has a certificate issued at `issued` judged by, if it is one this
        Registry does not know; else None, and also when that cannot be told. For
        explaining a refusal: check() never uses it."""
        try:
            e = published[self.env]
            check_deployments(self.env, e)
            if e["chainId"] != self.chain_id or issued is None:
                return None
            known = {d["address"].lower() for d in self.deployments}
            fin_number, _ = self._finalized()
            found = None
            for d in e["deployments"]:
                if d["address"].lower() in known:
                    continue
                if d["fromBlock"] > fin_number or self._block_time(d["fromBlock"]) > issued:
                    break
                found = Replacement(d["address"], d["fromBlock"])
            return found
        except Exception:
            return None
