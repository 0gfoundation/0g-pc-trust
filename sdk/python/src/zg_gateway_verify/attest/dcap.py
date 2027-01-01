"""V2: DCAP verification of the quote, with go-tdx-guest's semantics as
0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §6.2 and §7 define them, on top of Phala's
dcap-qvl (the Rust verifier; it checks the QE identity policy and the TDX module).

Two sources of collateral:
  - a capture archived with an evidence record (§5.2), evaluated at the §7 time;
  - Intel PCS now (live checks), evaluated now.
"""

import binascii
import json
import math
import re
from collections.abc import Callable
from datetime import datetime, timezone
from fractions import Fraction
from urllib.parse import unquote, unquote_to_bytes

import dcap_qvl
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import _go
from .tdx import quote_version

INTEL_PCS_URL = "https://api.trustedservices.intel.com"
INTEL_ROOT_CA_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
ACCEPTED = "UpToDate"  # §6.2: for the platform and the QE alike (dcap-qvl merges the two)


class CannotVerify(Exception):
    """A check that could not run (the outcome is incomplete, not fail)."""


def iso(s: float) -> str:
    secs, ms = divmod(int(round(s * 1000)), 1000)
    out = datetime.fromtimestamp(secs, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{out}.{ms:03d}Z" if ms else f"{out}Z"


class RepeatedSignedMember(ValueError):
    """A TCB Info or QE Identity body holds its Intel-signed member more than once: a
    verification error, wherever the body came from (GATEWAY-EVIDENCE.md §5.2)."""


# The member Intel signs in a response, by the URL it answers (0g-pc-e2ee
# client/dcap/collateral.go signedMember); the CRLs are DER, signed whole.
_SIGNED_MEMBERS = (("/tdx/certification/v4/tcb?", "tcbInfo"), ("/tdx/certification/v4/qe/identity", "enclaveIdentity"))


def check_signed_member(url: str, body: bytes) -> None:
    """pcverify's signedMemberGetter: raises RepeatedSignedMember when the response for
    url holds its signed member ("tcbInfo", "enclaveIdentity") more than once, under
    that exact name or another that encoding/json reads into the same field (letter
    case; names compared unescaped). Intel sends it once. go-tdx-guest checks the
    signature over the last member of the exact name but evaluates every member it
    reads, so a copy would be judged without being signed.

    A body that is not a JSON object is let through: it fails where it is read."""
    name = next((m for part, m in _SIGNED_MEMBERS if part in url), None)
    if name is None:
        return
    try:
        doc = _go.loads(body)
    except _go.Bad:
        return
    if not isinstance(doc, _go.Obj):
        return
    key = _go.fold(name)
    n = sum(1 for k, _ in doc if _go.fold(k) == key)
    if n > 1:
        raise RepeatedSignedMember(f"the response for {url} holds {n} members named {name!r} in some letter case; Intel signs one")


def verify_quote(raw: bytes, collateral, now_secs: int):
    """Verifies raw against dcap-qvl collateral at now_secs. Returns the VerifiedReport;
    raises on a verification failure, including a TCB status other than UpToDate."""
    v = quote_version(raw)
    if v != 4:
        raise CannotVerify(f"quote version {_js(v)}; only version 4 is defined (§3.3)")
    r = dcap_qvl.verify(bytes(raw), collateral, int(now_secs))
    if r.status != ACCEPTED:
        adv = f" ({', '.join(r.advisory_ids)})" if r.advisory_ids else ""
        raise ValueError(f"TCB status is {r.status}{adv}, want {ACCEPTED}")
    return r


def _js(v) -> str:
    return "null" if v is None else str(v)


def _collateral(*, pck_crl_issuer_chain, root_ca_crl, pck_crl, tcb_info_issuer_chain, tcb_info, tcb_info_signature,
                qe_identity_issuer_chain, qe_identity, qe_identity_signature):
    return dcap_qvl.QuoteCollateralV3(
        pck_crl_issuer_chain, bytes(root_ca_crl), bytes(pck_crl), tcb_info_issuer_chain, tcb_info,
        bytes(tcb_info_signature), qe_identity_issuer_chain, qe_identity, bytes(qe_identity_signature),
    )


# ---- current collateral (live) ----

# get(url) -> (status, headers: dict with lowercase keys, body: bytes)
Getter = Callable[[str], tuple[int, dict, bytes]]


def fetch_collateral(raw: bytes, get: Getter, pccs_url: str = INTEL_PCS_URL):
    """Collateral for raw from Intel PCS (or a PCCS at pccs_url), fetched now with get.

    The same requests dcap-qvl's get_collateral makes, made with the caller's HTTP
    client, and the TCB Info and QE Identity passed on as Intel's exact bytes."""
    q = dcap_qvl.Quote.parse(bytes(raw))
    base = pccs_url.rstrip("/")
    for suffix in ("/sgx/certification/v4", "/tdx/certification/v4"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    tee = "tdx" if q.is_tdx() else "sgx"
    is_pcs = base.startswith(INTEL_PCS_URL)

    def fetch(what, url):
        status, headers, body = get(url)
        if status != 200:
            raise RuntimeError(f"{what}: HTTP {status} from {url}")
        check_signed_member(url, body)
        return headers, body

    def header(headers, *names):
        for n in names:
            v = headers.get(n.lower())
            if v:
                return unquote(v)
        raise RuntimeError(f"no {names[0]} header")

    h, pck_crl = fetch("PCK CRL", f"{base}/sgx/certification/v4/pckcrl?ca={q.ca()}&encoding=der")
    pck_chain = header(h, "SGX-PCK-CRL-Issuer-Chain")
    h, tcb = fetch("TCB Info", f"{base}/{tee}/certification/v4/tcb?fmspc={q.fmspc()}")
    tcb_chain = header(h, "SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain")
    h, qe = fetch("QE Identity", f"{base}/{tee}/certification/v4/qe/identity?update=standard")
    qe_chain = header(h, "SGX-Enclave-Identity-Issuer-Chain")
    root_crl = None
    if not is_pcs:
        try:
            _, b = fetch("root CA CRL", f"{base}/sgx/certification/v4/rootcacrl")
            root_crl = bytes.fromhex(b.decode())  # a PCCS serves it hex-encoded
        except (RuntimeError, ValueError):
            root_crl = None
    if root_crl is None:
        _, root_crl = fetch("root CA CRL", INTEL_ROOT_CA_CRL_URL)
    tcb_text, qe_text = tcb.decode(), qe.decode()
    return _collateral(
        pck_crl_issuer_chain=pck_chain,
        root_ca_crl=root_crl,
        pck_crl=pck_crl,
        tcb_info_issuer_chain=tcb_chain,
        tcb_info=raw_member(tcb_text, "tcbInfo"),
        tcb_info_signature=bytes.fromhex(json.loads(tcb_text)["signature"]),
        qe_identity_issuer_chain=qe_chain,
        qe_identity=raw_member(qe_text, "enclaveIdentity"),
        qe_identity_signature=bytes.fromhex(json.loads(qe_text)["signature"]),
    )


# ---- archived captures (§5.2) ----
#
# Read as pcverify reads them (0g-pc-e2ee client/dcap/archived.go), stage by stage,
# because the stage that finds a problem decides the verdict:
#   1. the capture file (ParseCapture): unreadable is incomplete;
#   2. every item's Intel-signed dates, whatever its status (window): unreadable is
#      incomplete, and so is a capture with no TCB Info or no QE Identity;
#   3. go-tdx-guest fetching the collateral through the capture, by exact URL, in its
#      order (TCB Info, QE Identity, PCK CRL, root CA CRL) and stopping at the first
#      error: an item it asks for that the capture lacks, or holds with a status other
#      than 200, is incomplete; anything else wrong with what it gets is fail;
# then DCAP itself, where anything wrong is fail.

TCB_INFO_CHAIN = "Tcb-Info-Issuer-Chain"  # go-tdx-guest looks these up by exact name
QE_IDENTITY_CHAIN = "Sgx-Enclave-Identity-Issuer-Chain"
PCK_CRL_CHAIN = "Sgx-Pck-Crl-Issuer-Chain"


def raw_member(text: str, key: str) -> str:
    """The raw text of top-level member `key` of a JSON object, the last one if it is
    repeated: what a Go map[string]json.RawMessage keeps (go-tdx-guest bodyToRawMessage).
    A signature over Intel's exact bytes is then checked against those bytes, not a
    re-serialization of them. Raises ValueError when there is no such member."""
    if not isinstance(json.loads(text), dict):
        raise ValueError(f'no "{key}" member')
    ws, n = " \t\n\r", len(text)

    def skip_ws(i: int) -> int:
        while i < n and text[i] in ws:
            i += 1
        return i

    def string_end(i: int) -> int:  # i at the opening quote; the index after the closing one
        i += 1
        while text[i] != '"':
            i += 2 if text[i] == "\\" else 1
        return i + 1

    def value_end(i: int) -> int:
        if text[i] == '"':
            return string_end(i)
        if text[i] in "{[":
            depth = 0
            while True:
                c = text[i]
                if c == '"':
                    i = string_end(i)
                    continue
                if c in "{[":
                    depth += 1
                elif c in "}]":
                    depth -= 1
                    if depth == 0:
                        return i + 1
                i += 1
        while i < n and text[i] not in ws + ",}]":
            i += 1
        return i

    found = None
    i = skip_ws(0) + 1  # past "{"
    while True:
        i = skip_ws(i)
        if text[i] == "}":
            break
        end = string_end(i)
        name = json.loads(text[i:end])
        i = skip_ws(skip_ws(end) + 1)  # past ":"
        end = value_end(i)
        if name == key:
            found = text[i:end]
        i = skip_ws(end)
        if text[i] == ",":
            i += 1
    if found is None:
        raise ValueError(f'no "{key}" member')
    return found


class _Response:
    """One archived Intel PCS response, as archived.go's CaptureResponse holds it."""

    def __init__(self):
        self.url, self.source, self.status = "", "", 0
        self.headers: dict | None = None
        self.body: _go.Slice | None = None
        self.doc = None  # the body as JSON, for TCB Info and QE Identity

    def bytes(self) -> bytes:
        return _go.as_bytes(self.body)


def _read_response(v, r: _Response) -> _Response:
    for f, x in _go.members(_go.struct(v, "a response"), "url", "source", "status", "headers", "body_base64"):
        if f == "url":
            r.url = _go.string(x, r.url, f)
        elif f == "source":
            r.source = _go.string(x, r.source, f)
        elif f == "status":
            r.status = _go.integer(x, r.status, -(2**63), 2**63 - 1, f)
        elif f == "headers":
            r.headers = _go.string_map(x, r.headers, f)
        else:
            r.body = _go.byte_slice(x, r.body, f)
    return r


def _parse_capture(capture: bytes) -> list[_Response]:  # archived.go ParseCapture
    try:
        top = _go.struct(_go.loads(capture), "the capture")
        responses = None
        for f, x in _go.members(top, "captured_at", "responses") if top is not None else ():
            if f == "captured_at":
                _go.go_time(x, f)
            else:
                responses = _go.slice_of(x, responses, _read_response, _Response, f)
    except _go.Bad as e:
        raise CannotVerify(f"collateral capture: {e}") from None
    return list(responses or ())


def _doc_dates(r: _Response, member: str, kind: str) -> tuple[int, int]:
    """issueDate and nextUpdate of a TCB Info or QE Identity response, in ns."""
    issued = nxt = _go.ZERO_NS
    try:
        r.doc = _go.struct(_go.loads(r.bytes()), kind)
        for _, m in _go.members(r.doc, member) if r.doc is not None else ():
            for f, x in _go.members(_go.struct(m, member) or _go.Obj(), "issueDate", "nextUpdate"):
                t = _go.go_time(x, f)
                if t is not None and f == "issueDate":
                    issued = t
                elif t is not None:
                    nxt = t
    except _go.Bad:
        issued = _go.ZERO_NS
    if issued == _go.ZERO_NS or nxt == _go.ZERO_NS:
        raise CannotVerify(f"{kind} has no readable issueDate and nextUpdate")
    return issued, nxt


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _ns(d: datetime) -> int:
    t = d - _EPOCH
    return (t.days * 86400 + t.seconds) * 10**9 + t.microseconds * 1000


def _crl_dates(r: _Response) -> tuple[int, int]:
    try:
        crl = x509.load_der_x509_crl(r.bytes())
        this, nxt = crl.last_update_utc, crl.next_update_utc
    except Exception as e:
        raise CannotVerify(f"{r.url} is not a CRL: {e}") from None
    if nxt is None or _ns(nxt) == _go.ZERO_NS:  # Go's zero time is as good as none
        raise CannotVerify(f"the CRL at {r.url} has no nextUpdate")
    return _ns(this), _ns(nxt)


def _window(responses: list[_Response]) -> tuple[int, int, str]:
    """From the latest Intel issue date in the capture to the earliest nextUpdate, in ns,
    and the item that nextUpdate belongs to (archived.go window)."""
    issued = nxt = _go.ZERO_NS
    next_item = ""
    tcb = qe = False
    for r in responses:
        if "/tdx/certification/v4/tcb?" in r.url:
            kind, tcb = "TCB Info", True
            i, n = _doc_dates(r, "tcbInfo", kind)
        elif "/tdx/certification/v4/qe/identity" in r.url:
            kind, qe = "QE Identity", True
            i, n = _doc_dates(r, "enclaveIdentity", kind)
        else:
            kind = f"the CRL at {r.url}"
            i, n = _crl_dates(r)
        if i > issued:
            issued = i
        if nxt == _go.ZERO_NS or n < nxt:
            nxt, next_item = n, kind
    if not tcb or not qe:
        raise CannotVerify("the capture lacks TCB Info or QE Identity")
    return issued, nxt, next_item


_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _issuer_chain(r: _Response, phrase: str) -> tuple[str, list]:
    """go-tdx-guest headerToIssuerChain: the header by its exact name, query-unescaped,
    read with encoding/pem as the signing certificate and then the root, with nothing
    after. Returns the two as PEM, for dcap-qvl to see the certificates Go saw."""
    v = (r.headers or {}).get(phrase)
    if v is None:
        raise ValueError(f'"{phrase}" is empty')
    if v == "":
        raise ValueError(f'issuer chain certificates missing in "{phrase}"')
    if _BAD_ESCAPE.search(v):
        raise ValueError(f'unable to decode issuer chain in "{phrase}"')

    def cert(block, what):
        if block[0] != b"CERTIFICATE":
            raise ValueError(f'the "{phrase}" {what} PEM block type is {block[0]!r}, not CERTIFICATE')
        return x509.load_der_x509_certificate(block[1])

    signing, rest = _go.pem_decode(unquote_to_bytes(v.replace("+", " ")))
    if signing is None or not rest:  # the root must follow
        raise ValueError(f'could not parse PEM formatted signing certificate in "{phrase}"')
    certs = [cert(signing, "signing")]
    root, rest = _go.pem_decode(rest)
    if root is None or rest:  # and nothing after it
        raise ValueError(f'could not parse PEM formatted root certificate in "{phrase}"')
    certs.append(cert(root, "root"))
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs), certs


def _signed_doc(r: _Response, member: str) -> tuple[str, str]:
    """The raw signed member of a TCB Info or QE Identity response and its signature, as
    go-tdx-guest reads them: the body into its struct (member names case-insensitively,
    the last of a repeated one winning), the signed member by its exact name."""
    sig = ""
    for f, x in _go.members(r.doc, member, "signature"):
        if f == "signature":
            sig = _go.string(x, sig, f)
        else:
            _go.struct(x, member)
    return raw_member(r.bytes().decode("utf-8", "surrogateescape"), member), sig


def _capture_collateral(raw: bytes, responses: list[_Response]):
    """go-tdx-guest's obtainCollateral, served by the capture as archived.go's
    captureGetter serves it, through the signed-member check pcverify puts over it.
    Raises CannotVerify for an item it lacks."""
    q = dcap_qvl.Quote.parse(bytes(raw))
    by_url = {r.url: r for r in responses}  # a repeated URL: the last one

    def get(url: str) -> _Response:
        r = by_url.get(url)
        if r is None or r.status != 200:
            raise CannotVerify(f"the capture lacks {url}")
        check_signed_member(url, r.bytes())
        return r

    r = get(f"{INTEL_PCS_URL}/tdx/certification/v4/tcb?fmspc={q.fmspc().lower()}")
    tcb_chain, _ = _issuer_chain(r, TCB_INFO_CHAIN)
    tcb_info, tcb_sig = _signed_doc(r, "tcbInfo")
    r = get(f"{INTEL_PCS_URL}/tdx/certification/v4/qe/identity")
    qe_chain, (_, qe_root) = _issuer_chain(r, QE_IDENTITY_CHAIN)
    qe_identity, qe_sig = _signed_doc(r, "enclaveIdentity")
    r = get(f"{INTEL_PCS_URL}/sgx/certification/v4/pckcrl?ca={q.ca()}&encoding=der")
    pck_chain, _ = _issuer_chain(r, PCK_CRL_CHAIN)
    pck_crl = r.bytes()
    x509.load_der_x509_crl(pck_crl)

    # The root CA CRL: at the first of the QE Identity root's distribution points that
    # serves one. A point the capture lacks still makes the check one that cannot run.
    try:
        dps = qe_root.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        dps = []
    urls = [n.value for dp in dps for n in dp.full_name or () if isinstance(n, x509.UniformResourceIdentifier)]
    if not urls:
        raise ValueError("the QE Identity root certificate names no CRL")
    root_crl, lacks = None, []
    for u in urls:
        rr = by_url.get(u)
        if rr is None or rr.status != 200:
            lacks.append(u)
            continue
        try:
            x509.load_der_x509_crl(rr.bytes())
        except ValueError:
            continue
        root_crl = rr.bytes()
        break
    if lacks:
        raise CannotVerify(f"the capture lacks {', '.join(lacks)}")
    if root_crl is None:
        raise ValueError("no root CA CRL")
    return _collateral(
        pck_crl_issuer_chain=pck_chain,
        root_ca_crl=root_crl,
        pck_crl=pck_crl,
        tcb_info_issuer_chain=tcb_chain,
        tcb_info=tcb_info,
        tcb_info_signature=binascii.unhexlify(tcb_sig),
        qe_identity_issuer_chain=qe_chain,
        qe_identity=qe_identity,
        qe_identity_signature=binascii.unhexlify(qe_sig),
    )


def verify_archived(raw: bytes, capture: bytes, floor_secs: float) -> float:
    """V2 with one archived capture: DCAP at t = max(floor_secs, issued) (§7). Returns t;
    raises CannotVerify when the capture cannot vouch for t, and any other exception
    when the quote fails."""
    v = quote_version(raw)
    if v != 4:
        raise CannotVerify(f"quote version {_js(v)}; only version 4 is defined (§3.3)")
    responses = _parse_capture(capture)
    issued, nxt, next_item = _window(responses)
    floor = math.floor(Fraction(floor_secs) * 10**9)
    t = floor if floor > issued else issued
    if not t < nxt:
        raise CannotVerify(
            f"the capture expired at {iso(nxt / 1e9)} ({next_item} nextUpdate), not after the evaluation time {iso(t / 1e9)}"
        )
    collateral = _capture_collateral(raw, responses)
    verify_quote(raw, collateral, t // 10**9)
    return t / 1e9
