"""An archived collateral capture gets the verdict pcverify gives it.

The capture is the one unsigned input of the offline DCAP check (GATEWAY-EVIDENCE.md
§5.2), so a damaged or doctored one is where two verifiers part ways. Each case below
changes one thing in positive-staging-side-b's capture; EXPECTED is pcverify's verdict
on it (0g-pc-e2ee client/dcap at web.yml's PCVERIFY_REF: ParseCapture, then
VerifyArchived at the leaf's notBefore; an error wrapping ErrCannotVerify is
incomplete, any other error fail). scripts/capture_parity.py re-records it from a
checkout: run it after changing a case or moving PCVERIFY_REF.

DIVERGES lists the cases where this verifier deliberately does not agree, and why.
"""

import base64
import copy
import json
from urllib.parse import quote, unquote

import pytest
from e2ee import MISSING, needs_e2ee

from pc_gateway_verify.attest.dcap import CannotVerify, verify_archived
from pc_gateway_verify.attest.x509 import not_before_secs, pem_certificates
from pc_gateway_verify.dstack.evidence import decode_quote_json

VECTOR = "positive-staging-side-b.json"


class Raw(str):
    """JSON text, written as is."""


def enc(v) -> str:
    return v if isinstance(v, Raw) else json.dumps(v)


def obj(*members) -> Raw:
    """A JSON object from (name, value) pairs: repeated names stay repeated."""
    return Raw("{" + ",".join(f"{json.dumps(k)}:{enc(v)}" for k, v in members) + "}")


def arr(*items) -> Raw:
    return Raw("[" + ",".join(enc(x) for x in items) + "]")


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _tlv(b: bytes, i: int) -> int:
    """The end of the DER element at i."""
    n, j = b[i + 1], i + 2
    if n & 0x80:
        n, j = int.from_bytes(b[j : j + (n & 0x7F)], "big"), j + (n & 0x7F)
    return j + n


def _children(b: bytes) -> list[bytes]:  # b: a SEQUENCE
    j = _tlv(b, 0)
    i = 2 + (b[1] & 0x7F if b[1] & 0x80 else 0)
    out = []
    while i < j:
        out.append(b[i : _tlv(b, i)])
        i = _tlv(b, i)
    return out


def _der(tag: int, v: bytes) -> bytes:
    n = len(v)
    k = (n.bit_length() + 7) // 8
    return bytes([tag]) + (bytes([n]) if n < 0x80 else bytes([0x80 | k]) + n.to_bytes(k, "big")) + v


def crl_dates(crl: bytes, f) -> bytes:
    """crl with the TBS elements from thisUpdate on replaced by f(those elements).
    The signature no longer matches: the date stage comes first."""
    outer = _children(crl)
    tbs = _children(outer[0])
    i = next(k for k, x in enumerate(tbs) if x[0] in (0x17, 0x18))  # thisUpdate
    outer[0] = _der(0x30, b"".join(tbs[:i] + f(tbs[i:])))
    return _der(0x30, b"".join(outer))


def vector_capture():
    """(raw quote, capture bytes, floor) from the vector record."""
    from test_vectors import content, load

    v = load(VECTOR)
    r = v["records"][0]
    files = {p: content(x) for p, x in r["files"].items()}
    cap = next(b for p, b in files.items() if p.startswith("collateral/"))
    raw = decode_quote_json(files["bundle/quote.json"])
    leaf = pem_certificates(files[f"bundle/cert-{v['domain']}.pem"])[0]
    return raw, cap, not_before_secs(leaf)


def cases(capture: bytes) -> dict[str, bytes]:
    cap = json.loads(capture)
    rs = cap["responses"]

    def at(sub):
        return next(i for i, x in enumerate(rs) if sub in x["url"])

    TCB, QE, PCK = at("/tcb?"), at("/qe/identity"), at("/pckcrl?")
    ROOT = next(i for i in range(len(rs)) if i not in (TCB, QE, PCK))
    tcb_text = base64.b64decode(rs[TCB]["body_base64"]).decode()
    qe_text = base64.b64decode(rs[QE]["body_base64"]).decode()
    out: dict[str, bytes] = {}

    def edit(name, f):  # f edits a copy of the capture in place
        c = copy.deepcopy(cap)
        f(c)
        out[name] = json.dumps(c).encode()

    def text(name, t):  # the capture written out by hand
        out[name] = t.encode() if isinstance(t, str) else t

    def resp(i, *extra, drop=()):  # response i as members, with extra members after
        return obj(*[(k, v) for k, v in rs[i].items() if k not in drop], *extra)

    def capture_of(*responses, head=()):
        return obj(*head, ("captured_at", cap["captured_at"]), ("responses", arr(*responses)))

    def with_resp(i, r):  # the capture with response i replaced by r (JSON text)
        return capture_of(*[r if j == i else resp(j) for j in range(len(rs))])

    def body(i, t):  # response i with body t
        def f(c):
            c["responses"][i]["body_base64"] = b64(t.encode() if isinstance(t, str) else t)
        return f

    def once(t, old, new):
        assert t.count(old) == 1, old
        return t.replace(old, new)

    def set_(i, **kv):
        return lambda c: c["responses"][i].update(kv)

    def pop(i, k):
        return lambda c: c["responses"][i].pop(k)

    def drop_headers(i):
        return lambda c: c["responses"][i]["headers"].clear()

    edit("baseline", lambda c: None)

    # The capture's own structure (archived.go ParseCapture): unreadable is incomplete.
    text("capture_not_json", "{")
    text("capture_not_utf8", b"\xff\xfe")
    text("capture_array", "[]")
    text("capture_string", '"x"')
    text("capture_null", "null")
    text("capture_bom", b"\xef\xbb\xbf" + capture)
    text("capture_trailing_garbage", capture + b" x")
    text("capture_nan_member", capture_of(*[resp(j) for j in range(len(rs))], head=[("x", Raw("NaN"))]))
    edit("responses_not_list", lambda c: c.update(responses={}))
    edit("responses_null", lambda c: c.update(responses=None))
    edit("no_responses", lambda c: c.update(responses=[]))
    edit("response_not_object", lambda c: c["responses"].__setitem__(PCK, "x"))
    edit("response_null", lambda c: c["responses"].__setitem__(PCK, None))
    edit("tcb_missing_url", pop(TCB, "url"))
    edit("pck_missing_url", pop(PCK, "url"))
    edit("pck_url_null", set_(PCK, url=None))
    edit("pck_url_not_string", set_(PCK, url=5))
    edit("tcb_status_missing", pop(TCB, "status"))
    edit("tcb_status_string", set_(TCB, status="200"))
    edit("tcb_status_true", set_(TCB, status=True))
    text("tcb_status_float", with_resp(TCB, resp(TCB, ("status", Raw("200.0")), drop=("status",))))
    text("tcb_status_exponent", with_resp(TCB, resp(TCB, ("status", Raw("2e2")), drop=("status",))))
    text("tcb_status_overflow", with_resp(TCB, resp(TCB, ("status", Raw("9223372036854775808")), drop=("status",))))
    edit("tcb_headers_not_object", set_(TCB, headers="x"))
    edit("tcb_header_value_not_string", lambda c: c["responses"][TCB]["headers"].update({"Tcb-Info-Issuer-Chain": 5}))
    edit("tcb_body_base64_invalid", set_(TCB, body_base64="!!!"))
    edit("pck_body_base64_invalid", set_(PCK, body_base64="!!!"))
    edit("tcb_body_base64_not_string", set_(TCB, body_base64=5))
    edit("tcb_body_base64_unpadded", set_(TCB, body_base64=rs[TCB]["body_base64"] + "QQ"))
    edit("captured_at_unreadable", lambda c: c.update(captured_at="2026-12-07t07:20:19z"))
    edit("captured_at_number", lambda c: c.update(captured_at=1))
    text("captured_at_escaped", capture.replace(  # Time.UnmarshalJSON parses the literal, escapes and all
        json.dumps(cap["captured_at"]).encode(), b'"\\u0032' + cap["captured_at"][1:].encode() + b'"'))

    # ... and what Go's encoding/json reads the same as the original.
    edit("captured_at_comma_fraction", lambda c: c.update(captured_at="2026-12-07T07:20:19,5Z"))
    edit("captured_at_offset_24h", lambda c: c.update(captured_at="2026-12-06T07:20:19+24:00"))
    edit("captured_at_null", lambda c: c.update(captured_at=None))
    edit("captured_at_missing", lambda c: c.pop("captured_at"))
    up = lambda r: obj(*[(k.upper(), v) for k, v in r.items()])  # noqa: E731
    text("member_names_upper_case", obj(("CAPTURED_AT", cap["captured_at"]), ("RESPONSES", arr(*[up(r) for r in rs]))))
    text("member_name_long_s", with_resp(TCB, resp(TCB, ("\u017ftatus", 200), drop=("status",))))
    text("url_repeated_null", with_resp(TCB, resp(TCB, ("url", None))))
    text("headers_repeated_merge", with_resp(TCB, resp(TCB, ("headers", obj(("X", "y"))))))
    text("headers_repeated_null", with_resp(TCB, resp(TCB, ("headers", None))))
    text("header_value_null_other", with_resp(TCB, resp(TCB, ("headers", obj(("X", None))))))
    edit("tcb_headers_null", set_(TCB, headers=None))
    text("body_repeated_null", with_resp(ROOT, resp(ROOT, ("body_base64", None))))
    edit("body_base64_line_breaks", set_(PCK, body_base64="\r\n".join(
        rs[PCK]["body_base64"][i : i + 76] for i in range(0, len(rs[PCK]["body_base64"]), 76))))
    pck = rs[PCK]["body_base64"]
    assert pck.endswith("Q==")
    edit("body_base64_trailing_bits", set_(PCK, body_base64=pck[:-3] + "R=="))
    edit("body_as_byte_array", set_(ROOT, body_base64=list(base64.b64decode(rs[ROOT]["body_base64"]))))
    edit("body_byte_array_out_of_range", set_(ROOT, body_base64=[256]))
    text("status_negative_zero_extra", capture_of(*[resp(j) for j in range(len(rs))],
                                                 obj(("url", "x"), ("status", Raw("-0")), ("body_base64", rs[ROOT]["body_base64"]))))
    text("responses_repeated_empty_objects", obj(("captured_at", cap["captured_at"]), ("responses", arr(*[resp(j) for j in range(len(rs))])),
                                                 ("responses", arr(*[obj() for _ in rs]))))
    text("responses_repeated_nulls", obj(("captured_at", cap["captured_at"]), ("responses", arr(*[resp(j) for j in range(len(rs))])),
                                         ("responses", arr(*[None for _ in rs]))))
    text("responses_repeated_empty", obj(("captured_at", cap["captured_at"]), ("responses", arr(*[resp(j) for j in range(len(rs))])),
                                         ("responses", arr())))
    text("url_escaped", capture.replace(b'"https://api.trustedservices.intel.com/tdx/certification/v4/tcb?',
                                        b'"\\u0068ttps://api.trustedservices.intel.com/tdx/certification/v4/tcb?', 1))

    # Dates: every item's (archived.go itemDates), whatever its status; unreadable is incomplete.
    edit("tcb_body_not_json", body(TCB, "not json"))
    edit("tcb_body_not_utf8", body(TCB, b"\xff\xfe{"))
    edit("tcb_body_empty", set_(TCB, body_base64=""))
    edit("tcb_body_null", set_(TCB, body_base64=None))
    edit("qe_body_not_json", body(QE, "not json"))
    edit("tcb_doc_array", body(TCB, "[]"))
    edit("tcb_doc_null", body(TCB, "null"))
    edit("tcbinfo_not_object", body(TCB, once(tcb_text, '"tcbInfo":{', '"tcbInfo":5,"x":{')))
    edit("tcb_status_404", set_(TCB, status=404))
    edit("pck_crl_garbage", body(PCK, "garbage"))
    # The CRL dates (archived.go itemDates): a nextUpdate that is Go's zero time is as
    # good as none.
    pck_crl, root_crl = base64.b64decode(rs[PCK]["body_base64"]), base64.b64decode(rs[ROOT]["body_base64"])
    zero = _der(0x18, b"00010101000000Z")
    edit("pck_crl_next_update_zero_time", body(PCK, crl_dates(pck_crl, lambda d: [d[0], zero, *d[2:]])))
    edit("root_crl_next_update_zero_time", body(ROOT, crl_dates(root_crl, lambda d: [d[0], zero, *d[2:]])))
    edit("pck_crl_no_next_update", body(PCK, crl_dates(pck_crl, lambda d: [d[0], *d[2:]])))
    edit("pck_crl_this_update_zero_time", body(PCK, crl_dates(pck_crl, lambda d: [zero, *d[1:]])))
    edit("pck_crl_rebuilt_unchanged", body(PCK, crl_dates(pck_crl, lambda d: d)))
    edit("root_crl_garbage", body(ROOT, "garbage"))
    edit("extra_unknown_response", lambda c: c["responses"].append(
        {"url": "https://example.com/x", "status": 200, "headers": {}, "body_base64": b64(b"garbage")}))
    edit("extra_response_404_garbage", lambda c: c["responses"].append(
        {"url": "https://example.com/x", "status": 404, "body_base64": b64(b"garbage")}))
    issue = '"issueDate":"2026-12-07T06:34:32Z"'
    for name, date in [
        ("fraction", "2026-12-07T06:34:32.000Z"), ("comma_fraction", "2026-12-07T06:34:32,5Z"),
        ("plus_zero", "2026-12-07T06:34:32+00:00"), ("minus_zero", "2026-12-07T06:34:32-00:00"),
        ("offset_24h", "2026-12-08T06:34:32+24:00"), ("offset_60m", "2026-12-07T07:34:32+00:60"),
        ("one_digit_hour", "2026-12-07T6:34:32Z"), ("ten_digit_fraction", "2026-12-07T06:34:32.1234567891Z"),
        ("lower_t", "2026-12-07t06:34:32Z"), ("lower_z", "2026-12-07T06:34:32z"), ("space", "2026-12-07 06:34:32Z"),
        ("trailing_space", "2026-12-07T06:34:32Z "), ("date_only", "2026-12-07"), ("second_60", "2026-12-07T06:34:60Z"),
        ("hour_24", "2026-12-07T24:00:00Z"), ("offset_25h", "2026-12-08T07:34:32+25:00"),
        ("empty_fraction", "2026-12-07T06:34:32.Z"), ("zero_time", "0001-01-01T00:00:00Z"),
        ("feb_29_non_leap", "2026-02-29T06:34:32Z"), ("five_digit_year", "12026-12-07T06:34:32Z"),
    ]:
        edit(f"tcb_issue_{name}", body(TCB, once(tcb_text, issue, f'"issueDate":"{date}"')))
    edit("tcb_issue_escaped", body(TCB, once(tcb_text, issue, '"issueDate":"\\u0032026-12-07T06:34:32Z"')))
    edit("tcb_issue_null", body(TCB, once(tcb_text, issue, '"issueDate":null')))
    edit("tcb_issue_number", body(TCB, once(tcb_text, issue, '"issueDate":5')))
    edit("tcb_issue_missing", body(TCB, once(tcb_text, issue + ",", "")))

    # Fetching (go-tdx-guest obtainCollateral, through the capture by exact URL): an item
    # it asks for and the capture lacks is incomplete; anything else wrong is fail, and
    # it stops at the first error, in its order: TCB Info, QE Identity, PCK CRL, root CRL.
    edit("drop_root_crl", lambda c: c["responses"].pop(ROOT))
    edit("qe_status_404", set_(QE, status=404))
    edit("pck_status_404", set_(PCK, status=404))
    edit("root_status_404", set_(ROOT, status=404))
    head, _, fmspc = rs[TCB]["url"].partition("fmspc=")
    edit("tcb_url_upper_fmspc", set_(TCB, url=f"{head}fmspc={fmspc.upper()}"))
    edit("tcb_url_extra_query", set_(TCB, url=rs[TCB]["url"] + "&update=standard"))
    edit("qe_url_query", set_(QE, url=rs[QE]["url"] + "?update=standard"))
    edit("root_crl_other_url", set_(ROOT, url="https://example.com/root.crl"))
    edit("tcb_repeated_404_last", lambda c: c["responses"].append(dict(rs[TCB], status=404)))
    edit("tcb_repeated_404_first", lambda c: c["responses"].insert(0, dict(rs[TCB], status=404)))
    edit("tcb_no_issuer_chain", drop_headers(TCB))
    edit("qe_no_issuer_chain", drop_headers(QE))
    edit("pck_no_issuer_chain", drop_headers(PCK))
    edit("tcb_issuer_chain_lower_case", lambda c: c["responses"][TCB].update(
        headers={"tcb-info-issuer-chain": rs[TCB]["headers"]["Tcb-Info-Issuer-Chain"]}))
    edit("tcb_issuer_chain_empty", lambda c: c["responses"][TCB]["headers"].update({"Tcb-Info-Issuer-Chain": ""}))
    edit("tcb_issuer_chain_bad_escape", lambda c: c["responses"][TCB]["headers"].update(
        {"Tcb-Info-Issuer-Chain": rs[TCB]["headers"]["Tcb-Info-Issuer-Chain"] + "%zz"}))
    edit("pck_issuer_chain_plus", lambda c: c["responses"][PCK]["headers"].update(
        {"Sgx-Pck-Crl-Issuer-Chain": rs[PCK]["headers"]["Sgx-Pck-Crl-Issuer-Chain"].replace("%2B", "+", 1)}))
    edit("tcb_issuer_chain_one_cert", lambda c: c["responses"][TCB]["headers"].update(
        {"Tcb-Info-Issuer-Chain": rs[TCB]["headers"]["Tcb-Info-Issuer-Chain"].split("-----END%20CERTIFICATE-----%0A")[0]
         + "-----END%20CERTIFICATE-----%0A"}))

    # The chain itself, query-unescaped, as encoding/pem Decode reads it: the signing
    # certificate, then the root, then nothing; text before a block is passed over.
    def tcb_chain(f):
        k = "Tcb-Info-Issuer-Chain"
        return lambda c: c["responses"][TCB]["headers"].update({k: quote(f(unquote(rs[TCB]["headers"][k])), safe="")})

    first_end = "-----END CERTIFICATE-----\n"

    def first(t, old, new):
        assert old in t, old
        return t.replace(old, new, 1)

    edit("chain_requoted", tcb_chain(lambda t: t))
    edit("chain_leading_text", tcb_chain(lambda t: "Intel chain\n" + t))
    edit("chain_other_block_first", tcb_chain(lambda t: "-----BEGIN NOTE-----\nAAAA\n-----END NOTE-----\n" + t))
    edit("chain_other_block_between", tcb_chain(lambda t: first(t, first_end, first_end + "-----BEGIN NOTE-----\nAAAA\n-----END NOTE-----\n")))
    edit("chain_x509_certificate_type", tcb_chain(lambda t: t.replace("CERTIFICATE-----", "X509 CERTIFICATE-----")))
    edit("chain_trailing_newline", tcb_chain(lambda t: t + "\n"))
    edit("chain_trailing_text", tcb_chain(lambda t: t + "x"))
    edit("chain_no_final_newline", tcb_chain(lambda t: t.rstrip("\n")))
    edit("chain_crlf", tcb_chain(lambda t: t.replace("\n", "\r\n")))
    edit("chain_trailing_spaces", tcb_chain(lambda t: t.replace("-----\n", "----- \t\n")))
    edit("chain_header_line", tcb_chain(lambda t: t.replace("-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nNote: x\n")))
    edit("chain_base64_spaces", tcb_chain(lambda t: t.replace("\nMII", "\n M I I")))
    edit("chain_base64_unpadded", tcb_chain(lambda t: once(t, "=\n-----END", "\n-----END")))
    edit("chain_three_certs", tcb_chain(lambda t: t + t[t.index(first_end) + len(first_end):]))
    edit("chain_type_mismatch", tcb_chain(lambda t: first(t, "-----END CERTIFICATE-----", "-----END CERTIFICATES-----")))
    edit("chain_begin_mid_line", tcb_chain(lambda t: "x" + t))
    # A lone surrogate escape is U+FFFD to Go: here a line of text before the chain.
    edit("chain_lone_surrogate_escape", lambda c: c["responses"][TCB]["headers"].update(
        {"Tcb-Info-Issuer-Chain": "\ud800%0A" + rs[TCB]["headers"]["Tcb-Info-Issuer-Chain"]}))
    edit("url_lone_surrogate_escape", set_(ROOT, url=rs[ROOT]["url"] + "\udfff"))

    def both(*fs):
        return lambda c: [f(c) for f in fs]

    edit("tcb_missing_and_qe_no_chain", both(drop_headers(QE), lambda c: c["responses"].pop(TCB)))
    edit("tcb_no_chain_and_qe_missing", both(drop_headers(TCB), set_(QE, status=404)))
    edit("qe_no_chain_and_pck_missing", both(drop_headers(QE), set_(PCK, status=404)))
    edit("pck_no_chain_and_root_missing", both(drop_headers(PCK), set_(ROOT, status=404)))
    edit("tcb_signature_bad_and_qe_missing", both(body(TCB, tcb_text.replace('"signature":"', '"signature":"zz')),
                                                  set_(QE, status=404)))

    # Intel's documents: the signed member is read by its exact name, the rest as encoding/json reads them.
    edit("tcb_signature_missing", body(TCB, tcb_text[: tcb_text.index(',"signature":')] + "}"))
    edit("tcb_signature_not_hex", body(TCB, tcb_text.replace('"signature":"', '"signature":"zz')))
    edit("tcb_signature_not_string", body(TCB, tcb_text[: tcb_text.index(',"signature":')] + ',"signature":5}'))
    edit("tcb_signature_name_case", body(TCB, once(tcb_text, '"signature":', '"Signature":')))
    edit("tcb_signature_repeated_bad_first", body(TCB, once(tcb_text, '{"tcbInfo":', '{"signature":"00","tcbInfo":')))
    edit("tcb_signature_repeated_bad_last", body(TCB, tcb_text[:-1] + ',"signature":"00"}'))
    edit("tcbinfo_name_case", body(TCB, once(tcb_text, '{"tcbInfo":', '{"TcbInfo":')))
    edit("enclaveidentity_name_case", body(QE, once(qe_text, '{"enclaveIdentity":', '{"EnclaveIdentity":')))
    edit("tcbinfo_repeated_null", body(TCB, tcb_text[:-1] + ',"tcbInfo":null}'))
    edit("tcbinfo_repeated_case_null", body(TCB, tcb_text[:-1] + ',"TcbInfo":null}'))
    edit("tcb_extra_member_not_utf8", body(TCB, tcb_text[:-1].encode() + b',"x":"\xff"}'))
    signed = tcb_text[len('{"tcbInfo":') : tcb_text.index(',"signature":')]
    edit("tcbinfo_doctored_case_variant", body(TCB, tcb_text[:-1] + ',"TcbInfo":' + signed.replace('"UpToDate"', '"OutOfDate"') + "}"))

    # A repeated signed member (GATEWAY-EVIDENCE.md §5.2): more than one top-level member
    # whose name, unescaped, is "tcbInfo" or "enclaveIdentity" in some letter case fails,
    # whatever the copy holds. A name encoding/json would not read into that field is not
    # a copy.
    qe_signed = qe_text[len('{"enclaveIdentity":') : qe_text.index(',"signature":')]

    def tcb_copy(name, value=signed, first=False):
        member = enc(name)
        if first:
            return body(TCB, once(tcb_text, '{"tcbInfo":', "{" + member + ":" + value + ',"tcbInfo":'))
        return body(TCB, tcb_text[:-1] + "," + member + ":" + value + "}")

    edit("tcbinfo_copy_signed_name", tcb_copy("tcbInfo"))
    edit("tcbinfo_copy_case_variant", tcb_copy("TcbInfo"))
    edit("tcbinfo_copy_upper", tcb_copy("TCBINFO"))
    edit("tcbinfo_copy_first", tcb_copy("TcbInfo", first=True))
    edit("tcbinfo_copy_escaped_name", tcb_copy(Raw('"tcb\\u0049nfo"')))
    edit("tcbinfo_copy_empty_object", tcb_copy("tcbinfo", "{}"))
    edit("tcbinfo_copy_underscore", tcb_copy("tcb_info"))
    edit("tcbinfo_copy_trailing_space", tcb_copy("tcbInfo "))
    edit("tcbinfo_copy_dotless_i", tcb_copy("tcb\u0131nfo"))
    edit("tcbinfo_copy_nested", tcb_copy("x", "{\"TcbInfo\":" + signed + "}"))
    edit("qe_copy_signed_name", body(QE, qe_text[:-1] + ',"enclaveIdentity":' + qe_signed + "}"))
    edit("qe_copy_case_variant", body(QE, qe_text[:-1] + ',"EnclaveIdentity":' + qe_signed + "}"))
    edit("qe_copy_null", body(QE, qe_text[:-1] + ',"ENCLAVEIDENTITY":null}'))
    edit("qe_copy_first", body(QE, once(qe_text, '{"enclaveIdentity":', '{"EnclaveIdentity":' + qe_signed + ',"enclaveIdentity":')))

    def shadowed(c):  # an earlier response for the TCB Info URL, with a copy: the last one is served
        c["responses"].insert(0, dict(rs[TCB], body_base64=b64((tcb_text[:-1] + ',"TcbInfo":' + signed + "}").encode())))

    edit("tcb_copy_in_shadowed_response", shadowed)
    return out


# pcverify's verdicts (scripts/capture_parity.py), keyed by case.
EXPECTED = {
    'baseline': 'pass',
    'body_as_byte_array': 'pass',
    'body_base64_line_breaks': 'pass',
    'body_base64_trailing_bits': 'pass',
    'body_byte_array_out_of_range': 'incomplete',
    'body_repeated_null': 'incomplete',
    'capture_array': 'incomplete',
    'capture_bom': 'incomplete',
    'capture_nan_member': 'incomplete',
    'capture_not_json': 'incomplete',
    'capture_not_utf8': 'incomplete',
    'capture_null': 'incomplete',
    'capture_string': 'incomplete',
    'capture_trailing_garbage': 'incomplete',
    'captured_at_comma_fraction': 'pass',
    'captured_at_escaped': 'pass',
    'captured_at_missing': 'pass',
    'captured_at_null': 'pass',
    'captured_at_number': 'incomplete',
    'captured_at_offset_24h': 'pass',
    'captured_at_unreadable': 'incomplete',
    'chain_base64_spaces': 'pass',
    'chain_base64_unpadded': 'fail',
    'chain_begin_mid_line': 'fail',
    'chain_crlf': 'pass',
    'chain_header_line': 'pass',
    'chain_leading_text': 'pass',
    'chain_lone_surrogate_escape': 'pass',
    'chain_no_final_newline': 'pass',
    'chain_other_block_between': 'fail',
    'chain_other_block_first': 'fail',
    'chain_requoted': 'pass',
    'chain_three_certs': 'fail',
    'chain_trailing_newline': 'fail',
    'chain_trailing_spaces': 'pass',
    'chain_trailing_text': 'fail',
    'chain_type_mismatch': 'fail',
    'chain_x509_certificate_type': 'fail',
    'drop_root_crl': 'incomplete',
    'enclaveidentity_name_case': 'fail',
    'extra_response_404_garbage': 'incomplete',
    'extra_unknown_response': 'incomplete',
    'header_value_null_other': 'pass',
    'headers_repeated_merge': 'pass',
    'headers_repeated_null': 'fail',
    'member_name_long_s': 'pass',
    'member_names_upper_case': 'pass',
    'no_responses': 'incomplete',
    'pck_body_base64_invalid': 'incomplete',
    'pck_crl_garbage': 'incomplete',
    'pck_crl_next_update_zero_time': 'incomplete',
    'pck_crl_no_next_update': 'incomplete',
    'pck_crl_rebuilt_unchanged': 'pass',
    'pck_crl_this_update_zero_time': 'fail',
    'pck_issuer_chain_plus': 'fail',
    'pck_missing_url': 'incomplete',
    'pck_no_chain_and_root_missing': 'fail',
    'pck_no_issuer_chain': 'fail',
    'pck_status_404': 'incomplete',
    'pck_url_not_string': 'incomplete',
    'pck_url_null': 'incomplete',
    'qe_body_not_json': 'incomplete',
    'qe_copy_case_variant': 'fail',
    'qe_copy_first': 'fail',
    'qe_copy_null': 'fail',
    'qe_copy_signed_name': 'fail',
    'qe_no_chain_and_pck_missing': 'fail',
    'qe_no_issuer_chain': 'fail',
    'qe_status_404': 'incomplete',
    'qe_url_query': 'incomplete',
    'response_not_object': 'incomplete',
    'response_null': 'incomplete',
    'responses_not_list': 'incomplete',
    'responses_null': 'incomplete',
    'responses_repeated_empty': 'incomplete',
    'responses_repeated_empty_objects': 'pass',
    'responses_repeated_nulls': 'pass',
    'root_crl_garbage': 'incomplete',
    'root_crl_next_update_zero_time': 'incomplete',
    'root_crl_other_url': 'incomplete',
    'root_status_404': 'incomplete',
    'status_negative_zero_extra': 'pass',
    'tcb_body_base64_invalid': 'incomplete',
    'tcb_body_base64_not_string': 'incomplete',
    'tcb_body_base64_unpadded': 'incomplete',
    'tcb_body_empty': 'incomplete',
    'tcb_body_not_json': 'incomplete',
    'tcb_body_not_utf8': 'incomplete',
    'tcb_body_null': 'incomplete',
    'tcb_copy_in_shadowed_response': 'pass',
    'tcb_doc_array': 'incomplete',
    'tcb_doc_null': 'incomplete',
    'tcb_extra_member_not_utf8': 'pass',
    'tcb_header_value_not_string': 'incomplete',
    'tcb_headers_not_object': 'incomplete',
    'tcb_headers_null': 'fail',
    'tcb_issue_comma_fraction': 'fail',
    'tcb_issue_date_only': 'incomplete',
    'tcb_issue_empty_fraction': 'incomplete',
    'tcb_issue_escaped': 'fail',
    'tcb_issue_feb_29_non_leap': 'incomplete',
    'tcb_issue_five_digit_year': 'incomplete',
    'tcb_issue_fraction': 'fail',
    'tcb_issue_hour_24': 'incomplete',
    'tcb_issue_lower_t': 'incomplete',
    'tcb_issue_lower_z': 'incomplete',
    'tcb_issue_minus_zero': 'fail',
    'tcb_issue_missing': 'incomplete',
    'tcb_issue_null': 'incomplete',
    'tcb_issue_number': 'incomplete',
    'tcb_issue_offset_24h': 'fail',
    'tcb_issue_offset_25h': 'incomplete',
    'tcb_issue_offset_60m': 'fail',
    'tcb_issue_one_digit_hour': 'fail',
    'tcb_issue_plus_zero': 'fail',
    'tcb_issue_second_60': 'incomplete',
    'tcb_issue_space': 'incomplete',
    'tcb_issue_ten_digit_fraction': 'fail',
    'tcb_issue_trailing_space': 'incomplete',
    'tcb_issue_zero_time': 'incomplete',
    'tcb_issuer_chain_bad_escape': 'fail',
    'tcb_issuer_chain_empty': 'fail',
    'tcb_issuer_chain_lower_case': 'fail',
    'tcb_issuer_chain_one_cert': 'fail',
    'tcb_missing_and_qe_no_chain': 'incomplete',
    'tcb_missing_url': 'incomplete',
    'tcb_no_chain_and_qe_missing': 'fail',
    'tcb_no_issuer_chain': 'fail',
    'tcb_repeated_404_first': 'pass',
    'tcb_repeated_404_last': 'incomplete',
    'tcb_signature_bad_and_qe_missing': 'incomplete',
    'tcb_signature_missing': 'fail',
    'tcb_signature_name_case': 'pass',
    'tcb_signature_not_hex': 'fail',
    'tcb_signature_not_string': 'fail',
    'tcb_signature_repeated_bad_first': 'pass',
    'tcb_signature_repeated_bad_last': 'fail',
    'tcb_status_404': 'incomplete',
    'tcb_status_exponent': 'incomplete',
    'tcb_status_float': 'incomplete',
    'tcb_status_missing': 'incomplete',
    'tcb_status_overflow': 'incomplete',
    'tcb_status_string': 'incomplete',
    'tcb_status_true': 'incomplete',
    'tcb_url_extra_query': 'incomplete',
    'tcb_url_upper_fmspc': 'incomplete',
    'tcbinfo_copy_case_variant': 'fail',
    'tcbinfo_copy_dotless_i': 'pass',
    'tcbinfo_copy_empty_object': 'fail',
    'tcbinfo_copy_escaped_name': 'fail',
    'tcbinfo_copy_first': 'fail',
    'tcbinfo_copy_nested': 'pass',
    'tcbinfo_copy_signed_name': 'fail',
    'tcbinfo_copy_trailing_space': 'pass',
    'tcbinfo_copy_underscore': 'pass',
    'tcbinfo_copy_upper': 'fail',
    'tcbinfo_doctored_case_variant': 'fail',
    'tcbinfo_name_case': 'fail',
    'tcbinfo_not_object': 'incomplete',
    'tcbinfo_repeated_case_null': 'fail',
    'tcbinfo_repeated_null': 'fail',
    'url_escaped': 'pass',
    'url_lone_surrogate_escape': 'incomplete',
    'url_repeated_null': 'pass',
}
# Where this verifier does not follow pcverify, on purpose: (pcverify, here, why).
DIVERGES: dict[str, tuple[str, str, str]] = {}


def verdict(raw, capture, floor) -> str:
    try:
        verify_archived(raw, capture, floor)
    except CannotVerify:
        return "incomplete"
    except Exception:
        return "fail"
    return "pass"


@pytest.fixture(scope="module")
def vector():
    return vector_capture()


@needs_e2ee
def test_every_case_has_a_recorded_verdict(vector):
    _, capture, _ = vector
    assert sorted(cases(capture)) == sorted(EXPECTED)


@needs_e2ee
@pytest.mark.parametrize("name", sorted(EXPECTED) if not MISSING else [])
def test_capture_verdict(vector, name):
    raw, capture, floor = vector
    got = verdict(raw, cases(capture)[name], floor)
    want = DIVERGES[name][1] if name in DIVERGES else EXPECTED[name]
    assert got == want, f"{name}: pcverify says {EXPECTED[name]}"
