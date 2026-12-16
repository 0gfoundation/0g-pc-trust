"""V2: DCAP verification of the quote, with go-tdx-guest's semantics as
0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §6.2 and §7 define them, on top of Phala's
dcap-qvl (the Rust verifier; it checks the QE identity policy and the TDX module).

Two sources of collateral:
  - a capture archived with an evidence record (§5.2), evaluated at the §7 time;
  - Intel PCS now (live checks), evaluated now.
"""

import base64
import json
import math
from collections.abc import Callable
from datetime import datetime, timezone
from urllib.parse import unquote

import dcap_qvl
from cryptography import x509

from .tdx import quote_version

INTEL_PCS_URL = "https://api.trustedservices.intel.com"
INTEL_ROOT_CA_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
ACCEPTED = "UpToDate"  # §6.2: for the platform and the QE alike (dcap-qvl merges the two)


class CannotVerify(Exception):
    """A check that could not run (the outcome is incomplete, not fail)."""


def iso(s: float) -> str:
    d = datetime.fromtimestamp(s, timezone.utc)
    out = d.strftime("%Y-%m-%dT%H:%M:%S")
    ms = int(round((s - math.floor(s)) * 1000))
    return f"{out}.{ms:03d}Z" if ms else f"{out}Z"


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


def _capture_header(r: dict, *names: str) -> str:
    for k, v in (r.get("headers") or {}).items():
        if any(n.lower() == k.lower() for n in names):
            return unquote(v)
    raise CannotVerify(f"{r.get('url')} has no {names[0]} header")


def raw_member(text: str, key: str) -> str:
    """The raw text of a top-level member of a JSON object, so a signature over Intel's
    exact bytes is checked against those bytes, not a re-serialization of them."""
    obj = json.loads(text)
    if not isinstance(obj, dict) or key not in obj:
        raise CannotVerify(f'no "{key}" member')
    needle = json.dumps(key, ensure_ascii=False)
    n = len(text)

    def skip_string(i: int) -> int:  # i at the opening quote; returns the closing quote's index
        i += 1
        while text[i] != '"':
            if text[i] == "\\":
                i += 1
            i += 1
        return i

    depth = 0
    i = 0
    while i < n:
        c = text[i]
        if c == '"':
            start = i
            i = skip_string(i)
            if depth == 1 and text[start : i + 1] == needle:
                j = i + 1
                while j < n and text[j].isspace():
                    j += 1
                if j < n and text[j] == ":":
                    j += 1
                    while j < n and text[j].isspace():
                        j += 1
                    frm = j
                    d = 0
                    while j < n:
                        cj = text[j]
                        if cj == '"':
                            j = skip_string(j)
                        elif cj in "{[":
                            d += 1
                        elif cj in "}]":
                            if d == 0:
                                break
                            d -= 1
                            if d == 0:
                                j += 1
                                break
                        elif cj == "," and d == 0:
                            break
                        j += 1
                    return text[frm:j].strip()
        elif c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
        i += 1
    raise CannotVerify(f'no "{key}" member')


def _crl_dates(der: bytes) -> tuple[float, float]:
    try:
        crl = x509.load_der_x509_crl(der)
    except Exception as e:
        raise CannotVerify(f"not a CRL: {e}") from e
    if crl.next_update_utc is None:
        raise CannotVerify("the CRL has no nextUpdate")
    return crl.last_update_utc.timestamp(), crl.next_update_utc.timestamp()


def _secs(s, what: str) -> float:
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError):
        raise CannotVerify(f"{what} has no readable date") from None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def capture_collateral(capture: bytes):
    """A capture file as dcap-qvl collateral, and the window it vouches for: from the
    latest Intel issue date in it (`issued`) to the earliest nextUpdate (`next`), in
    seconds. Raises CannotVerify when it lacks an item or an item is unreadable.

    Returns (collateral, issued, next, next_item)."""
    try:
        cap = json.loads(bytes(capture).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise CannotVerify(f"collateral capture: {e}") from e
    responses = cap.get("responses") if isinstance(cap, dict) else None
    if not isinstance(responses, list):
        responses = []
    issued, nxt, next_item = -math.inf, math.inf, ""
    items: dict[str, dict] = {}

    def window(kind, i, n):
        nonlocal issued, nxt, next_item
        if i > issued:
            issued = i
        if n < nxt:
            nxt, next_item = n, kind

    def body(r):
        return base64.b64decode(r.get("body_base64") or "")

    def member(j, k):
        return j.get(k) if isinstance(j, dict) and isinstance(j.get(k), dict) else {}

    for r in responses:
        b = body(r)
        url = r["url"]
        if "/tdx/certification/v4/tcb?" in url:
            t = member(json.loads(b.decode()), "tcbInfo")
            window("TCB Info", _secs(t.get("issueDate"), "TCB Info"), _secs(t.get("nextUpdate"), "TCB Info"))
            if r.get("status") == 200:
                items["tcb"] = r
        elif "/tdx/certification/v4/qe/identity" in url:
            e = member(json.loads(b.decode()), "enclaveIdentity")
            window("QE Identity", _secs(e.get("issueDate"), "QE Identity"), _secs(e.get("nextUpdate"), "QE Identity"))
            if r.get("status") == 200:
                items["qe"] = r
        else:
            i, n = _crl_dates(b)
            window(f"the CRL at {url}", i, n)
            if r.get("status") == 200:
                items["pckCrl" if "/pckcrl?" in url else "rootCrl"] = r
    missing = [name for k, name in (("tcb", "TCB Info"), ("qe", "QE Identity"), ("pckCrl", "the PCK CRL"),
                                    ("rootCrl", "the root CA CRL")) if k not in items]
    if missing:
        raise CannotVerify(f"the capture lacks {', '.join(missing)}")

    tcb_text = body(items["tcb"]).decode()
    qe_text = body(items["qe"]).decode()
    collateral = _collateral(
        pck_crl_issuer_chain=_capture_header(items["pckCrl"], "Sgx-Pck-Crl-Issuer-Chain"),
        root_ca_crl=body(items["rootCrl"]),
        pck_crl=body(items["pckCrl"]),
        tcb_info_issuer_chain=_capture_header(items["tcb"], "Tcb-Info-Issuer-Chain", "Sgx-Tcb-Info-Issuer-Chain"),
        tcb_info=raw_member(tcb_text, "tcbInfo"),
        tcb_info_signature=bytes.fromhex(json.loads(tcb_text)["signature"]),
        qe_identity_issuer_chain=_capture_header(items["qe"], "Sgx-Enclave-Identity-Issuer-Chain"),
        qe_identity=raw_member(qe_text, "enclaveIdentity"),
        qe_identity_signature=bytes.fromhex(json.loads(qe_text)["signature"]),
    )
    return collateral, issued, nxt, next_item


def verify_archived(raw: bytes, capture: bytes, floor_secs: float) -> float:
    """V2 with one archived capture: DCAP at t = max(floor_secs, issued) (§7). Returns t;
    raises CannotVerify when the capture cannot vouch for t, and any other exception
    when the quote fails."""
    v = quote_version(raw)
    if v != 4:
        raise CannotVerify(f"quote version {_js(v)}; only version 4 is defined (§3.3)")
    collateral, issued, nxt, next_item = capture_collateral(capture)
    t = max(floor_secs, issued)
    if not t < nxt:
        raise CannotVerify(
            f"the capture expired at {iso(nxt)} ({next_item} nextUpdate), not after the evaluation time {iso(t)}"
        )
    verify_quote(raw, collateral, math.floor(t))
    return t
