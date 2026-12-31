"""A TDX quote's TD report, and the boot-chain digest the registry files OS images
under. Parsing is not verification: read these as facts only once DCAP passed."""

import hashlib
from dataclasses import dataclass

import dcap_qvl


def quote_version(raw: bytes) -> int | None:
    """The quote's little-endian version field, or None when it is too short to carry one."""
    return int.from_bytes(raw[0:2], "little") if len(raw) >= 2 else None


@dataclass(frozen=True)
class TdReport:
    mr_td: bytes
    mr_config_id: bytes
    rtmr0: bytes
    rtmr1: bytes
    rtmr2: bytes
    rtmr3: bytes
    report_data: bytes


def td_report(raw: bytes) -> TdReport:
    """The TD report fields of a version-4 TDX quote."""
    q = dcap_qvl.Quote.parse(bytes(raw))
    td = q.report
    if not isinstance(td, dcap_qvl.TdReport10):
        raise ValueError(f"the quote carries a {type(td).__name__} report, not a TD report")
    return TdReport(
        mr_td=bytes(td.mr_td),
        mr_config_id=bytes(td.mr_config_id),
        rtmr0=bytes(td.rt_mr0),
        rtmr1=bytes(td.rt_mr1),
        rtmr2=bytes(td.rt_mr2),
        rtmr3=bytes(td.rt_mr3),
        report_data=bytes(td.report_data),
    )


def os_image_digest(td: TdReport) -> bytes:
    """The registry digest of an OS image: SHA-256(MRTD ‖ RTMR1 ‖ RTMR2)."""
    return hashlib.sha256(td.mr_td + td.rtmr1 + td.rtmr2).digest()
