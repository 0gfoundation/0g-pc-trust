"""GATEWAY-EVIDENCE.md V1–V6 for one evidence record (§6.2), and how outcomes aggregate
(§6.3): a port of 0g-pc-e2ee client/evidence/archive.go. The record's bytes come from
an archive (archive.py) or from the live gateway (live.py); V2 is the caller's, since
the two take collateral from different places."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..attest.registry import KIND_GATEWAY, KIND_OS_IMAGE, Verdict
from ..attest.tdx import TdReport, os_image_digest, quote_version, td_report
from ..attest.x509 import issuance_secs, leaf_names_domain, not_before_secs, pem_certificates, sha256hex
from ..dstack.appcompose import Release, match_compose, verify_app_compose
from ..dstack.evidence import check_report_data, check_required_names, decode_quote_json, parse_manifest
from ..dstack.mrconfig import NoEventLog, UnsupportedMrConfig, boot_identity, compose_hash_of, replay_rtmr3
from ..dstack.osimages import OsImage, match_os_image

STEPS = ("V1", "V2", "V3", "V4", "V5", "V6")
V1, V2, V3, V4, V5, V6 = range(6)

__all__ = ["STEPS", "KIND_GATEWAY", "KIND_OS_IMAGE", "Step", "RecordResult", "Config", "verify_record",
           "record_outcome", "cert_status", "pass_", "fail", "incomplete"]


@dataclass(frozen=True)
class Step:
    outcome: str  # 'pass' | 'fail' | 'incomplete' | 'skipped'
    detail: str


def pass_(detail: str) -> Step:
    return Step("pass", detail)


def fail(detail: str) -> Step:
    return Step("fail", detail)


def incomplete(detail: str) -> Step:
    return Step("incomplete", detail)


@dataclass
class RecordResult:
    cert_sha256: str
    quote_sha256: str
    steps: list[Step | None] = field(default_factory=lambda: [None] * len(STEPS))
    outcome: str = ""
    not_before: int | None = None
    issued: int | None = None
    rtmr0: str | None = None
    mr_config_version: int | None = None
    app_id: str | None = None
    instance_id: str | None = None
    key_provider: str | None = None
    compose_hash: str | None = None
    release: str | None = None
    os_image: str | None = None
    os_image_approval: Verdict | None = None
    compose_approval: Verdict | None = None
    dcap_time: float | None = None
    capture: str | None = None
    timestamp: float | None = None
    timestamp_file: str | None = None
    timestamp_signer: str | None = None


@dataclass
class Config:
    """What a record is judged against.

    registry: a Registry (attest/registry.py), or anything with check(kind, digest, issued).
    os_images, releases: the §8 stand-in's lists, used where the registry does not decide.
    load_releases(): reads the release list when first needed (only where the stand-in decides V6).
    reload_releases(): a list read since the check began, or raises saying why there is none.
    verify_timestamp(digest, bundle) -> (time, signer): archived records only.
    """

    registry: Any = None
    os_images: list[OsImage] = field(default_factory=list)
    releases: list[Release] | None = None
    releases_error: str | None = None
    load_releases: Callable[[], list[Release]] | None = None
    reload_releases: Callable[[], list[Release]] | None = None
    verify_timestamp: Callable[[bytes, bytes], tuple[float, str]] | None = None


def record_outcome(steps: list[Step]) -> str:
    """§6.2: fail if any step failed, pass if every step passed or was skipped."""
    out = "pass"
    for s in steps:
        if s.outcome == "fail":
            return "fail"
        if s.outcome == "incomplete":
            out = "incomplete"
    return out


def cert_status(records: list[RecordResult]) -> str:
    """§6.3: attested if any record passed."""
    if not records:
        return "no_record"
    if any(r.outcome == "pass" for r in records):
        return "attested"
    if any(r.outcome == "incomplete" for r in records):
        return "attestation_incomplete"
    return "attestation_failed"


def verify_record(
    *,
    domain: str,
    cert_dir: str,
    quote_dir: str,
    read: Callable[[str], bytes | None],
    check_quote: Callable[[bytes, bytes, int, RecordResult], Step],
    read_app_compose: Callable[[str], bytes | None],
    cfg: Config,
    live: bool = False,
) -> RecordResult:
    """V1–V6 for one record. cert_dir/quote_dir are the digests the record is filed under
    (live: the served leaf's, and the fetched quote.json's); read(name) reads a bundle
    file; check_quote is V2; read_app_compose(hash) the app-compose the stand-in V6 needs."""
    r = RecordResult(cert_sha256=cert_dir, quote_sha256=quote_dir)

    def not_run(start: int, why: str) -> None:
        for i in range(start, len(STEPS)):
            if r.steps[i] is None:
                r.steps[i] = incomplete(f"not checked: {why}")

    def done() -> RecordResult:
        r.outcome = record_outcome(r.steps)  # type: ignore[arg-type]
        return r

    # V1 — evidence on file.
    cert_name = f"cert-{domain}.pem"
    cert_pem = read(cert_name)
    quote_json = read("quote.json")
    manifest = read("sha256sum.txt")
    leaf: bytes | None = None

    def v1() -> Step:
        nonlocal leaf
        if not cert_pem:
            return fail(f"{cert_name}: not in the record")
        if not quote_json:
            return fail("quote.json: not in the record")
        try:
            chain = pem_certificates(cert_pem)
        except Exception as e:
            return fail(f"{cert_name}: {e}")
        if not chain:
            return fail(f"{cert_name}: no CERTIFICATE block found")
        leaf = chain[0]
        try:
            r.not_before = not_before_secs(leaf)
            r.issued = issuance_secs(leaf)
        except Exception as e:
            leaf = None
            return fail(f"{cert_name}: {e}")
        c = sha256hex(leaf)
        if c != cert_dir:
            return fail(f"the endpoint serves certificate {cert_dir}, but its evidence bundle is for {c}" if live
                        else f"filed under certificate {cert_dir} but holds {c}")
        q = sha256hex(quote_json)
        if q != quote_dir:
            return fail(f"filed under quote {quote_dir} but holds {q}")
        if not manifest:
            return fail("sha256sum.txt: not in the record")
        return _check_bundle_files(manifest, read, domain, leaf)

    r.steps[V1] = v1()

    # V2 — quote authenticity.
    if not quote_json:
        not_run(V2, "no quote.json")
        return done()
    try:
        raw = decode_quote_json(quote_json)
    except ValueError as e:
        r.steps[V2] = fail(str(e))
        not_run(V3, "the quote does not decode")
        return done()
    if quote_version(raw) != 4:
        r.steps[V2] = incomplete("quote version is not 4, the only one this version of the spec defines")
        not_run(V3, "the quote is not version 4")
        return done()
    r.steps[V2] = check_quote(raw, quote_json, r.not_before, r) if leaf is not None else incomplete(
        "no certificate to take the evaluation time from")

    # V3–V6 read the quote body; if V2 did not pass they are computed for the report but
    # cannot make the record pass.
    try:
        td = td_report(raw)
    except Exception as e:
        not_run(V3, str(e))
        return done()
    r.rtmr0 = td.rtmr0.hex()

    # V3 — binding.
    if not manifest:
        r.steps[V3] = incomplete("no sha256sum.txt to bind")
    else:
        err = check_report_data(td.report_data, manifest)
        r.steps[V3] = fail(err) if err else pass_("report_data == SHA-256(sha256sum.txt) ‖ 0×32")

    # V4 — OS image.
    r.steps[V4] = _check_os_image(td, cfg, r)

    # V5 — event log, needed only by a version-3 mr_config_id.
    r.mr_config_version = td.mr_config_id[0]
    log = None
    if r.mr_config_version != 3:
        r.steps[V5] = Step("skipped", f"mr_config_id version {r.mr_config_version} does not need the event log")
    else:
        try:
            log = replay_rtmr3(quote_json, td.rtmr3)
            r.steps[V5] = pass_("the event log replays to RTMR3")
            ident = boot_identity(log)
            r.app_id, r.instance_id, r.key_provider = ident.app_id, ident.instance_id, ident.key_provider
        except NoEventLog:
            r.steps[V5] = incomplete("quote.json carries no event log")
        except Exception as e:
            r.steps[V5] = fail(str(e))

    # V6 — code identity.
    o = r.steps[V5].outcome
    r.steps[V6] = (incomplete("not checked: the event log did not replay") if o in ("fail", "incomplete")
                   else _check_code_identity(td, log, read_app_compose, cfg, r))
    return done()


def _check_bundle_files(manifest_bytes: bytes, read, domain: str, leaf: bytes) -> Step:
    try:
        entries = parse_manifest(manifest_bytes)
        check_required_names(entries, domain)
    except ValueError as e:
        return fail(str(e))
    for name, digest in entries.items():
        b = read(name)
        if b is None:  # empty is a file like any other (pcverify, sdk/node)
            return fail(f"{name}: not in the bundle")
        got = sha256hex(b)
        if got != digest:
            return fail(f"{name} has digest {got}, sha256sum.txt says {digest}")
    try:
        names = leaf_names_domain(leaf, domain)
    except Exception as e:
        return fail(f"the leaf's names: {e}")
    if not names:
        return fail(f"the leaf does not name {domain}")
    return pass_(f"{len(entries)} file(s) match sha256sum.txt; the leaf names {domain}")


def _registry_decides(cfg: Config, kind: int, digest: bytes, r: RecordResult) -> Verdict | None:
    """Asks the registry; None when there is none or it does not cover the certificate."""
    if cfg.registry is None:
        return None
    v = cfg.registry.check(kind, digest, r.issued)
    return None if v.outcome == "not_covered" else v


def _registry_step(what: str, v: Verdict) -> Step:
    if v.outcome == "approved":
        return pass_(f"{what} approved: {v.detail} ({v.source})")
    if v.outcome == "rejected":
        return fail(f"{what} not approved: {v.detail} ({v.source})")
    return incomplete(f"{what}: the registry could not answer: {v.detail} ({v.source})")


def _check_os_image(td: TdReport, cfg: Config, r: RecordResult) -> Step:
    v = _registry_decides(cfg, KIND_OS_IMAGE, os_image_digest(td), r)
    regs = f"mrtd {td.mr_td.hex()}, rtmr1 {td.rtmr1.hex()}, rtmr2 {td.rtmr2.hex()}"
    if v is not None:
        r.os_image_approval = v
        return _registry_step(f"OS image ({regs})", v)
    images = cfg.os_images or []
    if not images:
        return incomplete("no approved OS images to compare against")
    name = match_os_image(images, td.mr_td, td.rtmr1, td.rtmr2)
    if not name:
        return fail(f"MRTD/RTMR1/RTMR2 match no allowlisted OS image ({', '.join(i.name for i in images)}) ({regs})")
    r.os_image = name
    return pass_(f"{name} (stand-in allowlist)")


def _check_code_identity(td: TdReport, log, read_app_compose, cfg: Config, r: RecordResult) -> Step:
    try:
        h = compose_hash_of(td.mr_config_id, log)
    except UnsupportedMrConfig as e:
        return incomplete(str(e))
    r.compose_hash = h.hex()
    v = _registry_decides(cfg, KIND_GATEWAY, h, r)
    if v is not None:
        r.compose_approval = v
        return _registry_step(f"compose hash {r.compose_hash}", v)
    # The release list is read only when the stand-in decides (0g-pc-e2ee client/evidence LoadReleases).
    if cfg.releases is None and cfg.releases_error is None and cfg.load_releases is not None:
        try:
            cfg.releases = cfg.load_releases()
        except Exception as e:
            cfg.releases_error = str(e) or type(e).__name__
    if cfg.releases_error is not None:
        return incomplete(f"compose hash {r.compose_hash}: the release list could not be read: {cfg.releases_error}")
    releases = cfg.releases or []
    if not releases:
        return incomplete(f"compose hash {r.compose_hash}: no releases to compare against")
    raw = read_app_compose(r.compose_hash)
    if not raw:
        return incomplete(f"compose hash {r.compose_hash}: no app-compose on file for it")
    ac = verify_app_compose(raw, h)
    if ac.no_docker_compose:
        return fail(f"compose hash {r.compose_hash}: its app-compose runs no docker-compose, so it matches no release")
    if ac.error:
        return incomplete(f"app-compose/{r.compose_hash}.json: {ac.error}")
    label = match_compose(ac.app_compose["docker_compose_file"], releases)
    # A verifier that keeps its list does not call a compose unreleased on a list read
    # before the check began: the release may be newer than the list. reload_releases
    # gives a list read since then, or raises saying why there is none.
    if not label and cfg.reload_releases is not None:
        try:
            newer = cfg.reload_releases()
        except Exception as e:
            return incomplete(f"compose hash {r.compose_hash} is in no release of the list read earlier, which may be "
                              f"older than its release, and no newer list is available: {e}")
        if newer and newer is not releases:
            cfg.releases = newer
            label = match_compose(ac.app_compose["docker_compose_file"], newer)
    if not label:
        return fail(f"compose hash {r.compose_hash} is not a published release ({', '.join(x.label for x in cfg.releases)})")
    r.release = label
    return pass_(f"compose hash {r.compose_hash} is release {label}")
