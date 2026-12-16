"""The dstack event log (RTMR3) and the compose hash a quote's mr_config_id commits to
(0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md V5, V6). A port of its
client/evidence/rtmr3.go and mrconfig.go; read those for why each rule is what it is.

V1 carries the compose hash in the clear. V3 (dstack 0.6) commits to a JSON document the
host wrote at launch, which is not in the quote reply; it is rebuilt from the boot
events the guest logged into RTMR3, once the log replays to the verified RTMR3."""

import hashlib
import json
import re
from dataclasses import dataclass, field


class UnsupportedMrConfig(Exception):
    pass


class NoEventLog(Exception):
    pass


_SYSTEM_READY = "system-ready"
_ONCE = {"app-id", "compose-hash", "gpu-policy-hash", "instance-id", "key-provider"}
# dstack-types KeyProviderKind, as the V3 document names it. The guest logs "local-sgx" for Local.
_KEY_PROVIDER_KINDS = {"none": "none", "kms": "kms", "local-sgx": "local", "tpm": "tpm"}
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")


def _absent(v) -> bool:
    return v is None or v == ""


def _unwrap(v):
    """A JSON value that may itself be a JSON document encoded as a string."""
    return json.loads(v) if isinstance(v, str) and v != "" else v


@dataclass(frozen=True)
class Event:
    event: str
    payload: bytes


def event_log_of(quote_json: bytes) -> list:
    """The event log entries in a quote.json, from event_log or tcb_info.event_log."""
    outer = json.loads(bytes(quote_json).decode("utf-8"))
    log = _unwrap(outer.get("event_log")) if isinstance(outer, dict) else None
    if _absent(log) and isinstance(outer, dict):
        tcb = _unwrap(outer.get("tcb_info"))
        if not _absent(tcb):
            log = _unwrap(tcb.get("event_log")) if isinstance(tcb, dict) else None
    if _absent(log):
        raise NoEventLog("quote.json carries no event log")
    if not isinstance(log, list):
        raise ValueError("the event log is not a list")
    return log


def event_digest(event_type: int, event: str, payload: bytes) -> bytes:
    """SHA-384(le32(event_type) ‖ ":" ‖ event ‖ ":" ‖ payload), as dstack extends RTMR3."""
    ty = (event_type & 0xFFFFFFFF).to_bytes(4, "little")
    return hashlib.sha384(ty + b":" + event.encode("utf-8") + b":" + payload).digest()


def replay_rtmr3(quote_json: bytes, rtmr3: bytes) -> list[Event]:
    """V5: replays the log's RTMR3 entries and requires the result to equal rtmr3.
    Returns those entries with their payloads decoded."""
    entries = event_log_of(quote_json)
    mr = bytes(48)
    out = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("imr") != 3 or isinstance(e.get("imr"), bool):
            continue  # the firmware's registers: compared as the boot chain, not replayed
        p = e.get("event_payload")
        if not isinstance(p, str) or not _HEX.fullmatch(p):
            raise ValueError(f"event log entry {i} ({json.dumps(e.get('event'))}): the payload is not hex")
        payload = bytes.fromhex(p)
        # As Go's json decodes them into uint32 and string: absent is zero, another type an error.
        ty = e.get("event_type")
        ty = 0 if ty is None else ty
        if isinstance(ty, bool) or not isinstance(ty, int) or not 0 <= ty <= 0xFFFFFFFF:
            raise ValueError(f"event log entry {i} ({json.dumps(e.get('event'))}): event_type is not a uint32")
        name = e.get("event")
        name = "" if name is None else name
        if not isinstance(name, str):
            raise ValueError(f"event log entry {i}: the event name is not a string")
        mr = hashlib.sha384(mr + event_digest(ty, name, payload)).digest()
        out.append(Event(name, payload))
    if mr != bytes(rtmr3):
        raise ValueError(f"the event log does not replay to the quote's RTMR3 (replayed {mr.hex()}, quote {bytes(rtmr3).hex()})")
    return out


@dataclass
class BootEvents:
    init_script_hashes: list[bytes] = field(default_factory=list)
    app_id: bytes | None = None
    compose_hash: bytes | None = None
    gpu_policy_hash: bytes | None = None
    instance_id: bytes | None = None
    key_provider: str | None = None
    key_provider_id: str | None = None


def boot_events(log: list[Event]) -> BootEvents:
    """The boot events before system-ready that a V3 document is rebuilt from."""
    b = BootEvents()
    seen = set()
    ready = False
    for e in log:
        if e.event == _SYSTEM_READY:
            ready = True
            break
        if e.event in _ONCE:
            if e.event in seen:
                raise ValueError(f"the event log carries {json.dumps(e.event)} twice before system-ready")
            seen.add(e.event)
        if e.event == "app-id":
            b.app_id = e.payload
        elif e.event == "compose-hash":
            b.compose_hash = e.payload
        elif e.event == "gpu-policy-hash":
            b.gpu_policy_hash = e.payload
        elif e.event == "instance-id":
            b.instance_id = e.payload
        elif e.event == "init-script-hash":
            b.init_script_hashes.append(e.payload)
        elif e.event == "key-provider":
            b.key_provider, b.key_provider_id = _parse_key_provider(e.payload)
    if not ready:
        raise ValueError("the event log has no system-ready entry")
    if b.compose_hash is None or len(b.compose_hash) != 32:
        raise ValueError(f"the event log's compose-hash is {len(b.compose_hash or b'')} bytes, want 32")
    if not b.key_provider:
        raise ValueError("the event log has no key-provider entry")
    return b


def _parse_key_provider(payload: bytes) -> tuple[str, str]:
    try:
        kp = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"the key-provider event is not JSON: {e}") from e
    name = kp.get("name") if isinstance(kp, dict) else None
    kind = _KEY_PROVIDER_KINDS.get(name) if isinstance(name, str) else None
    if not kind:
        raise ValueError(f"the key-provider event names {json.dumps(name)}, a provider this reader does not know")
    kid = kp.get("id")
    kid = "" if kid is None else kid
    if not isinstance(kid, str) or not _HEX.fullmatch(kid):
        raise ValueError("the key-provider event's id is not hex")
    # The document carries the id exactly as logged, case included.
    return kind, kid


def _jcs(doc: dict) -> str:
    """RFC 8785 for these values (ASCII keys, strings, one small integer, string lists):
    sorted keys, no whitespace."""
    return "{" + ",".join(f"{json.dumps(k)}:{json.dumps(doc[k], separators=(',', ':'))}" for k in sorted(doc)) + "}"


def v3_candidates(b: BootEvents) -> list[str]:
    """Every V3 document the guest would have accepted for this boot, serialized."""
    optional: list[tuple[str, object]] = []
    if b.app_id:
        optional.append(("app_id", b.app_id.hex()))
    if b.gpu_policy_hash is not None:
        optional.append(("gpu_policy_hash", b.gpu_policy_hash.hex()))
    if b.key_provider_id:
        optional.append(("key_provider_id", b.key_provider_id))
    optional.append(("init_script_hashes", [h.hex() for h in b.init_script_hashes]))
    docs = []
    for mask in range(1 << len(optional)):
        doc: dict[str, object] = {"version": 3, "compose_hash": b.compose_hash.hex(), "key_provider": b.key_provider}
        if b.instance_id:
            doc["instance_id"] = b.instance_id.hex()
        for i, (k, v) in enumerate(optional):
            if mask & (1 << i):
                doc[k] = v
        docs.append(_jcs(doc))
    return docs


def mr_config_id_v3(document: str) -> bytes:
    """0x03 ‖ SHA-256("dstack-mr-config-v3:" ‖ 0x00 ‖ document) ‖ zero padding to 48 bytes."""
    h = hashlib.sha256(b"dstack-mr-config-v3:" + b"\x00" + document.encode("utf-8")).digest()
    return b"\x03" + h + bytes(48 - 33)


def compose_hash_of(mr_config_id: bytes, log: list[Event] | None) -> bytes:
    """V6's first half: the compose hash (32 bytes) mr_config_id commits to. For a V3
    mr_config_id, `log` is replay_rtmr3's result. Raises UnsupportedMrConfig when this
    reader cannot establish one."""
    mid = bytes(mr_config_id)
    if mid[0] == 1:
        for i, x in enumerate(mid[33:]):
            if x != 0:
                raise UnsupportedMrConfig(f"mr_config_id v1 padding byte {33 + i} is not zero")
        h = mid[1:33]
        if not any(h):
            raise UnsupportedMrConfig("mr_config_id v1 compose_hash is all zero")
        return h
    if mid[0] != 3:
        raise UnsupportedMrConfig(f"mr_config_id version {mid[0]}")
    try:
        ev = boot_events(log or [])
        docs = v3_candidates(ev)
    except Exception as e:
        raise UnsupportedMrConfig(f"version 3: {e}") from e
    if any(mr_config_id_v3(d) == mid for d in docs):
        return ev.compose_hash
    raise UnsupportedMrConfig(
        f"version 3: none of the {len(docs)} documents the event log allows reproduces mr_config_id "
        "(the host may have declared a field this reader does not know)"
    )


@dataclass(frozen=True)
class BootIdentity:
    app_id: str
    instance_id: str
    key_provider: str


def boot_identity(log: list[Event]) -> BootIdentity:
    """app_id and instance_id the CVM logged at boot, hex; empty strings when absent."""
    try:
        b = boot_events(log)
    except Exception:
        return BootIdentity("", "", "")
    return BootIdentity((b.app_id or b"").hex(), (b.instance_id or b"").hex(), b.key_provider or "")
