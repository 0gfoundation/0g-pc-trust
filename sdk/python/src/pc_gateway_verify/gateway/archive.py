"""Verifies a certificate from archived evidence records (GATEWAY-EVIDENCE.md §6),
offline: V2 with each record's own collateral capture at the §7 time."""

import hashlib
import re
from dataclasses import dataclass, field

from ..attest.dcap import CannotVerify, iso, verify_archived
from .record import Config, RecordResult, Step, cert_status, fail, incomplete, pass_, verify_record


@dataclass
class CertResult:
    domain: str
    cert_sha256: str
    status: str
    records: list[RecordResult] = field(default_factory=list)


def verify_archived_cert(store, domain: str, cert_sha256: str, cfg: Config | None = None) -> CertResult:
    """store: MapStore/DirStore rooted at the domain's directory (§5.1)."""
    cfg = cfg or Config()
    if not re.fullmatch(r"[0-9a-f]{64}", cert_sha256):
        raise ValueError(f"certificate digest {cert_sha256!r} is not 64 lowercase hex digits")
    records = []
    for e in store.list(cert_sha256):
        if not e.dir or e.name.startswith("."):
            continue
        d = f"{cert_sha256}/{e.name}"
        records.append(
            verify_record(
                domain=domain,
                cert_dir=cert_sha256,
                quote_dir=e.name,
                read=lambda name, d=d: store.read(f"{d}/bundle/{name}"),
                check_quote=lambda raw, quote_json, not_before, r, d=d: _check_quote(store, d, raw, quote_json, not_before, cfg, r),
                read_app_compose=lambda h: store.read(f"app-compose/{h}.json"),
                cfg=cfg,
            )
        )
    return CertResult(domain, cert_sha256, cert_status(records), records)


def _json_files(store, d: str) -> list[str]:
    return [e.name for e in store.list(d) if not e.dir and e.name.endswith(".json") and not e.name.startswith(".")]


def _check_quote(store, d, raw, quote_json, not_before, cfg: Config, r: RecordResult) -> Step:
    # When the quote existed by (§7). Without it the capture is evaluated as of the leaf,
    # which can fail the quote but cannot pass it.
    ts, note = _quote_timestamp(store, d, quote_json, cfg, r)
    floor = ts if ts is not None and ts > not_before else not_before
    names = _json_files(store, f"{d}/collateral")
    if not names:
        return incomplete("the record has no collateral capture")
    fails, incompletes = [], []
    for n in names:
        b = store.read(f"{d}/collateral/{n}")
        if b is None:  # listed but unreadable: pcverify notes it and moves on
            incompletes.append(f"{n}: could not be read")
            continue
        try:
            t = verify_archived(raw, b, floor)
        except CannotVerify as e:
            incompletes.append(f"{n}: {e}")
            continue
        except Exception as e:
            fails.append(f"{n}: {e}")
            continue
        r.dcap_time = t
        r.capture = n
        if ts is None:
            return incomplete(f"DCAP verifies with collateral/{n} at {iso(t)}, but {note}, so the capture may be older than the quote (§7)")
        return pass_(f"DCAP verified with collateral/{n} at {iso(t)}; quote timestamped by {iso(ts)} ({r.timestamp_file})")
    if fails:
        return fail("; ".join(fails + incompletes))
    return incomplete("; ".join(incompletes))


def _quote_timestamp(store, d, quote_json, cfg: Config, r: RecordResult) -> tuple[float | None, str]:
    if cfg.verify_timestamp is None:
        return None, "timestamps were not checked"
    names = [n for n in _json_files(store, f"{d}/timestamps") if n.endswith(".sigstore.json")]
    if not names:
        return None, "the record has no timestamp"
    digest = hashlib.sha256(quote_json).digest()
    why = []
    for n in names:
        b = store.read(f"{d}/timestamps/{n}")
        if b is None:
            why.append(f"{n}: could not be read")
            continue
        try:
            t, signer = cfg.verify_timestamp(digest, b)
        except Exception as e:
            why.append(f"{n}: {str(e).splitlines()[0] if str(e) else type(e).__name__}")
            continue
        if r.timestamp is None or t < r.timestamp:
            r.timestamp, r.timestamp_file, r.timestamp_signer = t, n, signer
    if r.timestamp is None:
        return None, f"no timestamp verifies ({'; '.join(why)})"
    return r.timestamp, ""
