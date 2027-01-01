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

from ..attest import _go


class UnsupportedMrConfig(Exception):
    pass


class NoEventLog(Exception):
    pass


_SYSTEM_READY = "system-ready"
_ONCE = {"app-id", "compose-hash", "gpu-policy-hash", "instance-id", "key-provider"}
# dstack-types KeyProviderKind, as the V3 document names it. The guest logs "local-sgx" for Local.
_KEY_PROVIDER_KINDS = {"none": "none", "kms": "kms", "local-sgx": "local", "tpm": "tpm"}
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")


@dataclass(frozen=True)
class Event:
    event: str
    payload: bytes


@dataclass
class LogEntry:
    """One event log entry as pcverify decodes it (rtmr3.go eventEntry): the payload is
    still hex, and the digest member is not read."""

    imr: int = 0
    event_type: int = 0
    event: str = ""
    payload: str = ""


_NIL = object()  # a json.RawMessage no member was read into


def _raw(v):
    """A json.RawMessage member read through attest.UnwrapJSONString and isAbsent: None
    when it is absent (no member, null, or a string that trims to "", "null" or '""'),
    otherwise the value json.Unmarshal goes on to decode: a string is JSON text, parsed
    here. Raises _go.Bad where that parse fails."""
    if v is _NIL or v is None:
        return None
    if isinstance(v, str):
        if _go.trim_space(v) in ("", "null", '""'):
            return None
        return _go.loads(v.encode("utf-8"))
    return v


def _decode_entry(i: int, v) -> LogEntry:
    e = LogEntry()
    if v is None:
        return e
    if not isinstance(v, _go.Obj):
        raise _go.Bad(f"entry {i} is not an object")
    for f, x in _go.members(v, "imr", "event_type", "event", "event_payload"):
        what = f"entry {i}'s {f}"
        if f == "imr":
            e.imr = _go.integer(x, e.imr, -(2**63), 2**63 - 1, what)
        elif f == "event_type":
            e.event_type = _go.integer(x, e.event_type, 0, 0xFFFFFFFF, what)
        elif f == "event":
            e.event = _go.string(x, e.event, what)
        else:
            e.payload = _go.string(x, e.payload, what)
    return e


def event_log_of(quote_json: bytes) -> list[LogEntry]:
    """The event log of a quote.json, read as pcverify's eventLogOf reads it: the
    top-level event_log, or tcb_info's when there is none; either may be a JSON array or
    a string holding one. encoding/json does the reading (attest/_go.py): member names
    match case-insensitively, the last of a repeated one counts, and a value of the
    wrong type anywhere in the log is an error. Raises NoEventLog when there is no log,
    ValueError when one does not decode."""
    try:
        outer = _go.loads(quote_json)
    except _go.Bad as e:
        raise ValueError(f"the /v1/quote reply is not JSON: {e}") from None
    if outer is not None and not isinstance(outer, _go.Obj):
        raise ValueError("the /v1/quote reply is not JSON: not an object")
    log = tcb = _NIL
    for f, x in _go.members(outer or _go.Obj(), "event_log", "tcb_info"):
        if f == "event_log":
            log = x
        else:
            tcb = x
    try:
        raw = _raw(log)
    except _go.Bad as e:
        raise ValueError(f"the event log does not decode: {e}") from None
    if raw is None:
        try:
            t = _raw(tcb)
            if t is not None:
                if not isinstance(t, _go.Obj):
                    raise _go.Bad("not an object")
                log = _NIL
                for _, x in _go.members(t, "event_log"):
                    log = x
        except _go.Bad as e:
            raise ValueError(f"the reply's tcb_info does not decode: {e}") from None
        if t is not None:
            try:
                raw = _raw(log)
            except _go.Bad as e:
                raise ValueError(f"the event log does not decode: {e}") from None
    if raw is None:
        raise NoEventLog("quote.json carries no event log")
    try:
        if not isinstance(raw, list) or isinstance(raw, _go.Obj):
            raise _go.Bad("not an array")
        return [_decode_entry(i, v) for i, v in enumerate(raw)]
    except _go.Bad as e:
        raise ValueError(f"the event log does not decode: {e}") from None


def event_digest(event_type: int, event: str, payload: bytes) -> bytes:
    """SHA-384(le32(event_type) ‖ ":" ‖ event ‖ ":" ‖ payload), as dstack extends RTMR3."""
    ty = (event_type & 0xFFFFFFFF).to_bytes(4, "little")
    return hashlib.sha384(ty + b":" + event.encode("utf-8") + b":" + payload).digest()


def replay_entries(entries: list[LogEntry]) -> tuple[bytes, list[Event]]:
    """What the log's RTMR3 entries replay to, and those entries with their payloads
    decoded. The firmware's registers are compared as the boot chain, not replayed."""
    mr = bytes(48)
    out = []
    for i, e in enumerate(entries):
        if e.imr != 3:
            continue
        if not _HEX.fullmatch(e.payload):
            raise ValueError(f"event log entry {i} ({json.dumps(e.event)}): the payload is not hex")
        payload = bytes.fromhex(e.payload)
        mr = hashlib.sha384(mr + event_digest(e.event_type, e.event, payload)).digest()
        out.append(Event(e.event, payload))
    return mr, out


def replay_rtmr3(quote_json: bytes, rtmr3: bytes) -> list[Event]:
    """V5: replays the log's RTMR3 entries and requires the result to equal rtmr3.
    Returns those entries with their payloads decoded."""
    mr, out = replay_entries(event_log_of(quote_json))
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
    """A key-provider event's payload, read as pcverify's parseKeyProvider reads it:
    encoding/json into a struct of two strings, name and id (attest/_go.py)."""
    name = kid = ""
    try:
        kp = _go.loads(payload)
        if kp is not None:
            if not isinstance(kp, _go.Obj):
                raise _go.Bad("not an object")
            for f, x in _go.members(kp, "name", "id"):
                if f == "name":
                    name = _go.string(x, name, "name")
                else:
                    kid = _go.string(x, kid, "id")
    except _go.Bad as e:
        raise ValueError(f"the key-provider event is not JSON: {e}") from None
    kind = _KEY_PROVIDER_KINDS.get(name)
    if kind is None:
        raise ValueError(f"the key-provider event names {json.dumps(name)}, a provider this reader does not know")
    if not _HEX.fullmatch(kid):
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
