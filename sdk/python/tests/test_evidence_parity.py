"""The certificate file and quote.json get the reading pcverify gives them.

Neither file is signed as a whole: the certificate file is the gateway's, and quote.json
wraps the one thing Intel signs (the quote) in JSON the gateway writes, beside an event
log that is only as good as its replay. So two verifiers agree on a record only if they
read those bytes the same way. pcverify reads them with Go (0g-pc-e2ee client/evidence):

- the certificate file with parseCertChain: every block encoding/pem decodes, in file
  order, skipping a block it cannot read and any that is not a CERTIFICATE; each
  CERTIFICATE must parse as one (x509.ParseCertificate), and the first is the leaf;
- quote.json's quote with attest.DecodeQuoteResponse, and its event log with eventLogOf
  and replayRTMR3, both encoding/json into structs: member names match
  case-insensitively, a repeated member is read again, null leaves a field as it was, a
  value of the wrong type anywhere in the log is an error, and invalid UTF-8 reads as
  U+FFFD;
- a key-provider event's payload with parseKeyProvider, the same way.

Each case below changes one thing in positive-staging-side-b's certificate file or
quote.json, or writes a key-provider payload. EXPECTED is what pcverify reads, at
web.yml's PCVERIFY_REF: for a certificate file the chain's length and its leaf's digest;
for quote.json the quote's; for an event log "none" (V5 incomplete), "error" (V5 fails)
or the RTMR3 entries it replays and what they replay to; for a key-provider payload its
kind and id. scripts/evidence_parity.py re-records it from a checkout: run it after
changing a case or moving PCVERIFY_REF.

Not covered, and only reachable by a file written to tell the two apart: nesting deeper
than Python's parser recurses into (attest/_go.py), and DER that Go's x509 and this
verifier's parse differently.
"""

import base64
import hashlib
import json
import re

import pytest
from e2ee import MISSING, needs_e2ee

from pc_gateway_verify.attest.x509 import pem_certificates
from pc_gateway_verify.dstack.evidence import decode_quote_json
from pc_gateway_verify.dstack.mrconfig import NoEventLog, _parse_key_provider, event_log_of, replay_entries

VECTOR = "positive-staging-side-b.json"


class Raw(str):
    """JSON text, written as is."""


def enc(v) -> str:
    return v if isinstance(v, Raw) else json.dumps(v)


def text(members) -> str:
    """A JSON object from (name, value) pairs: repeated names stay repeated, and a Raw
    name is written as is."""
    return "{" + ",".join(f"{enc(k)}:{enc(v)}" for k, v in members) + "}"


def vector_files() -> tuple[bytes, bytes]:
    """(the vector's certificate file, its quote.json)."""
    from test_vectors import content, load

    v = load(VECTOR)
    files = v["records"][0]["files"]
    return content(files[f"bundle/cert-{v['domain']}.pem"]), content(files["bundle/quote.json"])


# ---- the certificate file ----

_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----\n(.*?)-----END CERTIFICATE-----\n", re.S)


def block(der: bytes, typ: bytes = b"CERTIFICATE", *, body: bytes | None = None, headers: bytes = b"",
          end: bytes | None = None) -> bytes:
    if body is None:
        b64 = base64.b64encode(der)
        body = b"".join(b64[i:i + 64] + b"\n" for i in range(0, len(b64), 64))
    return (b"-----BEGIN " + typ + b"-----\n" + headers + body
            + b"-----END " + (typ if end is None else end) + b"-----\n")


def lines(b64: bytes) -> bytes:
    return b"".join(b64[i:i + 64] + b"\n" for i in range(0, len(b64), 64))


def cert_cases(pem: bytes) -> dict[str, bytes]:
    ders = [base64.b64decode(m.group(1)) for m in _BLOCK.finditer(pem)]
    assert len(ders) >= 3 and b"".join(block(d) for d in ders) == pem, "the vector's file is canonical PEM"
    leaf, inter, *more = ders
    rest = b"".join(block(d) for d in more)
    padded = next(d for d in ders[1:] if len(d) % 3)
    padded_at = ders.index(padded)
    unpadded = lines(base64.b64encode(padded).rstrip(b"="))
    spki = base64.b64decode(b"MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=")

    def at(i: int, b: bytes) -> bytes:
        return b"".join(b if j == i else block(d) for j, d in enumerate(ders))

    def bad_char(der: bytes) -> bytes:
        b = lines(base64.b64encode(der))
        return b[:100] + b"!" + b[100:]

    leaf_block = block(leaf)
    return {
        "cert_genuine": pem,
        "cert_leaf_only": leaf_block,
        "cert_leaf_twice": leaf_block + pem,
        # The intermediates are not read beyond parsing, so this verifier read only the
        # leaf: a broken one passed here and failed in pcverify.
        "cert_intermediate_truncated": at(1, block(inter[:-10])),
        "cert_last_truncated": at(len(ders) - 1, block(ders[-1][:-10])),
        "cert_intermediate_trailing_byte": at(1, block(inter + b"\x00")),
        "cert_intermediate_not_a_certificate": at(1, block(spki)),
        "cert_intermediate_empty": at(1, block(b"")),
        "cert_leaf_truncated": at(0, block(leaf[:-10])),
        "cert_leaf_not_a_certificate": at(0, block(spki)),
        # encoding/pem passes over a block whose base64 it cannot read.
        "cert_intermediate_bad_base64": at(1, block(inter, body=bad_char(inter))),
        "cert_intermediate_missing_padding": at(padded_at, block(padded, body=unpadded)),
        "cert_intermediate_extra_padding": at(1, block(inter, body=lines(base64.b64encode(inter)) + b"==\n")),
        "cert_leaf_bad_base64": at(0, block(leaf, body=bad_char(leaf))),
        "cert_only_bad_base64": block(leaf, body=bad_char(leaf)),
        # ... and over one whose END line names another type.
        "cert_leaf_end_mismatch": at(0, block(leaf, end=b"X509 CERTIFICATE")),
        "cert_intermediate_end_mismatch": at(1, block(inter, end=b"CERTIFICATE REQUEST")),
        "cert_leaf_end_trailing_text": at(0, block(leaf)[:-1] + b" x\n"),
        "cert_leaf_end_trailing_space": at(0, block(leaf)[:-1] + b" \t\n"),
        # A BEGIN line counts only at the start of a line.
        "cert_leaf_begin_indented": b"  " + pem,
        "cert_leaf_begin_mid_line": b"x" + pem,
        "cert_leaf_begin_trailing_space": at(0, block(leaf).replace(b"-----\n", b"----- \t\n", 1)),
        "cert_lowercase_begin": block(leaf).replace(b"BEGIN CERTIFICATE", b"begin certificate") + rest,
        # Headers are read past; the block's type alone decides.
        "cert_leaf_headers": at(0, block(leaf, headers=b"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n")),
        "cert_leaf_header_no_blank_line": at(0, block(leaf, headers=b"Comment: x\n")),
        "cert_other_block_first": block(spki, b"PUBLIC KEY") + pem,
        "cert_other_type_only": block(leaf, b"X509 CERTIFICATE"),
        "cert_trusted_certificate": block(leaf, b"TRUSTED CERTIFICATE") + rest,
        "cert_preamble": b"Bag Attributes\n    friendlyName: x\nsubject=/CN=x\n" + pem + b"trailing\n",
        "cert_crlf": pem.replace(b"\n", b"\r\n"),
        "cert_spaces_in_base64": at(0, block(leaf, body=lines(base64.b64encode(leaf)).replace(b"\n", b" \t\n"))),
        "cert_space_mid_base64": at(0, block(leaf, body=lines(base64.b64encode(leaf))[:30] + b" "
                                             + lines(base64.b64encode(leaf))[30:])),
        "cert_one_line_base64": at(0, block(leaf, body=base64.b64encode(leaf) + b"\n")),
        "cert_no_final_newline": pem[:-1],
        "cert_empty": b"",
        "cert_text_only": b"hello\n",
    }


# ---- quote.json: the quote ----

def quote_members(quote_json: bytes) -> list:
    return json.loads(quote_json, object_pairs_hook=list)


def quote_cases(quote_json: bytes) -> dict[str, bytes]:
    m = quote_members(quote_json)
    assert [k for k, _ in m][0] == "quote"
    q = m[0][1]

    def put(members) -> bytes:
        return text(members).encode()

    def named(name) -> bytes:
        return put([(name, q)] + m[1:])

    return {
        "quote_genuine": quote_json,
        "quote_rebuilt": put(m),
        "quote_upper_name": named("QUOTE"),
        "quote_title_name": named("Quote"),
        "quote_escaped_name": named(Raw('"\\u0071uote"')),
        "quote_then_null": put(m + [("quote", None)]),
        "quote_then_case_null": put(m + [("QUOTE", None)]),
        "quote_then_other_case": put(m + [("QUOTE", "0400")]),
        "quote_then_bad": put(m + [("quote", "zz")]),
        "quote_case_then_genuine": put([("QUOTE", "zz")] + m),
        "quote_number": put([("quote", 5)] + m[1:]),
        "quote_empty": put([("quote", "")] + m[1:]),
        "quote_null": put([("quote", None)] + m[1:]),
        "quote_missing": put(m[1:]),
        "quote_upper_hex": put([("quote", q.upper())] + m[1:]),
        "quote_odd_hex": put([("quote", q[:-1])] + m[1:]),
        "quote_hex_space": put([("quote", q[:10] + " " + q[10:])] + m[1:]),
        "quote_invalid_utf8_elsewhere": put(m).replace(b'"vm_config":"', b'"vm_config":"\xff\xfe', 1),
        "quote_invalid_utf8_name": put(m)[:-1] + b',"x\xff":1}',
        "quote_lone_surrogate_elsewhere": put(m + [("x", Raw('"\\ud800"'))]),
        "quote_nan_elsewhere": put(m + [("x", Raw("NaN"))]),
        "quote_infinity_elsewhere": put(m + [("x", Raw("-Infinity"))]),
        "quote_huge_number_elsewhere": put(m + [("x", Raw("1e999"))]),
        "quote_top_array": b"[" + put(m) + b"]",
        "quote_top_null": b"null",
        "quote_top_string": json.dumps(put(m).decode()).encode(),
        "quote_trailing_garbage": quote_json + b" x",
        "quote_trailing_whitespace": quote_json + b" \r\n\t",
        "quote_bom": b"\xef\xbb\xbf" + quote_json,
    }


# ---- quote.json: the event log ----

MARK = "@@MARK@@"

def log_cases(quote_json: bytes) -> dict[str, bytes]:
    m = quote_members(quote_json)
    others = [(k, v) for k, v in m if k != "event_log"]
    [log_text] = [v for k, v in m if k == "event_log"]
    entries = json.loads(log_text, object_pairs_hook=list)
    # r: an RTMR3 entry with a payload, f: a firmware entry.
    rt = [i for i, e in enumerate(entries) if dict(e).get("imr") == 3 and dict(e).get("event_payload")]
    fw = [i for i, e in enumerate(entries) if dict(e).get("imr") != 3]
    assert rt and fw
    r, f = rt[0], fw[0]

    def put(members) -> bytes:
        return text(members).encode()

    def log_json(es) -> str:
        return "[" + ",".join(e if isinstance(e, Raw) else text(e) for e in es) + "]"

    def with_log(es, *, as_array=False) -> bytes:
        s = log_json(es)
        return put([("event_log", Raw(s) if as_array else s)] + others)

    def edit(i, fn, **kw) -> bytes:
        es = list(entries)
        es[i] = fn(list(es[i]))
        return with_log(es, **kw)

    def rename(i, old, new, **kw) -> bytes:
        return edit(i, lambda e: [(new if k == old else k, v) for k, v in e], **kw)

    def setv(i, name, value, **kw) -> bytes:
        return edit(i, lambda e: [(k, value if k == name else v) for k, v in e], **kw)

    def add(i, name, value, **kw) -> bytes:
        return edit(i, lambda e: e + [(name, value)], **kw)

    def insert(x) -> bytes:
        return with_log(entries[:1] + [x] + entries[1:])

    payload = dict(entries[r])["event_payload"]
    ev = dict(entries[r])["event"]

    def mark(b: bytes) -> bytes:
        return b.replace(MARK.encode(), b"\xff")
    return {
        "log_genuine": quote_json,
        "log_rebuilt": with_log(entries),
        "log_as_array": with_log(entries, as_array=True),
        "log_empty_array": with_log([]),
        "log_in_tcb_info": put(others + [("tcb_info", Raw(text([("event_log", log_text)])))]),
        "log_in_tcb_info_string": put(others + [("tcb_info", text([("event_log", log_text)]))]),
        "log_in_tcb_info_array": put(others + [("tcb_info", Raw(text([("event_log", Raw(log_json(entries)))])))]),
        "log_in_tcb_info_upper": put(others + [("tcb_info", Raw(text([("EVENT_LOG", log_text)])))]),
        "log_in_tcb_info_upper_member": put(others + [("TCB_INFO", Raw(text([("event_log", log_text)])))]),
        "log_and_tcb_info": put(m + [("tcb_info", Raw(text([("event_log", log_json(entries[:1]))])))]),
        "log_empty_and_tcb_info": put([("event_log", "")] + others
                                      + [("tcb_info", Raw(text([("event_log", log_text)])))]),
        "log_absent": put(others),
        "log_null": put([("event_log", None)] + others),
        "log_empty_string": put([("event_log", "")] + others),
        "log_string_null": put([("event_log", "null")] + others),
        "log_string_spaces": put([("event_log", " \t ")] + others),
        "log_string_nbsp_null": put([("event_log", "\u00a0null\u2003")] + others),
        "log_string_quoted_empty": put([("event_log", '""')] + others),
        "log_string_twice": put([("event_log", json.dumps(log_text))] + others),
        "log_upper_name": put([("EVENT_LOG", log_text)] + others),
        "log_then_null": put(m + [("event_log", None)]),
        "log_then_case_null": put(m + [("Event_Log", None)]),
        "log_null_then_log": put([("event_log", None)] + m),
        "log_then_empty": put(m + [("event_log", "")]),
        "log_tcb_info_empty": put(others + [("tcb_info", Raw("{}"))]),
        "log_tcb_info_null": put(others + [("tcb_info", None)]),
        "log_tcb_info_array": put(others + [("tcb_info", Raw("[1]"))]),
        "log_tcb_info_number": put(others + [("tcb_info", 5)]),
        "log_tcb_info_garbage_string": put(others + [("tcb_info", "abc")]),
        "log_tcb_info_string_of_string": put(others + [("tcb_info", '"x"')]),
        "log_tcb_info_string_spaces": put(others + [("tcb_info", "  ")]),
        "log_top_array": b"[" + quote_json + b"]",
        "log_top_null": b"null",
        "log_not_array": put([("event_log", "{}")] + others),
        "log_number": put([("event_log", 5)] + others),
        "log_entry_null": insert(Raw("null")),
        "log_entry_number": insert(Raw("5")),
        "log_entry_string": insert(Raw('"x"')),
        "log_entry_array": insert(Raw("[]")),
        "log_entry_empty_object": insert(Raw("{}")),
        # Names match case-insensitively.
        "log_imr_upper": rename(r, "imr", "IMR"),
        "log_event_upper": rename(r, "event", "Event"),
        "log_event_type_upper": rename(r, "event_type", "EVENT_TYPE"),
        "log_payload_upper": rename(r, "event_payload", "Event_Payload"),
        "log_imr_escaped_name": rename(r, "imr", Raw('"\\u0069mr"')),
        # The registers are integers: Go takes no 3.0, no "3" and no true.
        "log_imr_float": setv(r, "imr", Raw("3.0")),
        "log_imr_exponent": setv(r, "imr", Raw("3e0")),
        "log_imr_string": setv(r, "imr", "3"),
        "log_imr_true": setv(r, "imr", True),
        "log_imr_null": setv(r, "imr", None),
        "log_imr_negative": setv(r, "imr", -1),
        "log_imr_huge": setv(f, "imr", Raw("1" + "0" * 30)),
        "log_firmware_imr_float": setv(f, "imr", Raw("0.0")),
        "log_firmware_imr_string": setv(f, "imr", "0"),
        "log_imr_repeated": add(f, "imr", 3),
        "log_imr_case_repeated": add(r, "IMR", 0),
        "log_imr_then_null": add(r, "imr", None),
        "log_event_type_negative": setv(r, "event_type", -1),
        "log_event_type_too_big": setv(r, "event_type", 2**32),
        "log_event_type_max": setv(r, "event_type", 2**32 - 1),
        "log_event_type_float": setv(r, "event_type", Raw("134217729.0")),
        "log_event_type_null": setv(r, "event_type", None),
        "log_firmware_event_type_string": setv(f, "event_type", "x"),
        "log_event_number": setv(r, "event", 5),
        "log_event_null": setv(r, "event", None),
        "log_event_then_case": add(r, "EVENT", "other"),
        "log_payload_null": setv(r, "event_payload", None),
        "log_payload_upper_hex": setv(r, "event_payload", payload.upper()),
        "log_payload_odd": setv(r, "event_payload", payload + "a"),
        "log_payload_space": setv(r, "event_payload", payload[:2] + " " + payload[2:]),
        "log_firmware_payload_number": setv(f, "event_payload", 5),
        "log_digest_number": setv(r, "digest", 5),
        "log_unknown_nan": add(r, "x", Raw("NaN")),
        "log_unknown_nested": add(r, "x", Raw('{"y":[1,{"z":null}]}')),
        # A string that is not UTF-8 reads as U+FFFD, and so does a lone surrogate escape,
        # inside the log's string or in a log written as an array.
        "log_event_invalid_utf8": mark(setv(r, "event", MARK + ev)),
        "log_event_invalid_utf8_array": mark(setv(r, "event", MARK + ev, as_array=True)),
        "log_event_lone_surrogate": setv(r, "event", Raw('"\\ud800"')),
        "log_event_lone_surrogate_array": setv(r, "event", Raw('"\\ud800"'), as_array=True),
        "log_event_outer_surrogate": setv(r, "event", MARK + ev).replace(MARK.encode(), b"\\ud800"),
    }


def kp_cases(quote_json: bytes) -> dict[str, bytes]:
    m = dict(quote_members(quote_json))
    entries = json.loads(m["event_log"])
    [kp] = [bytes.fromhex(e["event_payload"]) for e in entries if e.get("event") == "key-provider"]
    k = json.loads(kp)
    name, kid = k["name"], k["id"]

    def put(members) -> bytes:
        return text(members).encode()

    return {
        "kp_genuine": kp,
        "kp_rebuilt": put([("name", name), ("id", kid)]),
        "kp_upper_names": put([("NAME", name), ("ID", kid)]),
        "kp_name_then_null": put([("name", name), ("id", kid), ("name", None)]),
        "kp_id_then_null": put([("name", name), ("id", kid), ("Id", None)]),
        "kp_name_case_repeat": put([("name", name), ("id", kid), ("NAME", "tpm")]),
        "kp_name_number": put([("name", 5), ("id", kid)]),
        "kp_id_number": put([("name", name), ("id", 5)]),
        "kp_missing_id": put([("name", name)]),
        "kp_local_sgx": put([("name", "local-sgx"), ("id", "")]),
        "kp_unknown_name": put([("name", name.upper()), ("id", kid)]),
        "kp_upper_hex_id": put([("name", name), ("id", "ABCDEF")]),
        "kp_odd_hex_id": put([("name", name), ("id", "abc")]),
        "kp_null": b"null",
        "kp_array": b"[]",
        "kp_string": b'"kms"',
        "kp_invalid_utf8_elsewhere": put([("name", name), ("id", kid)])[:-1] + b',"x":"\xff"}',
        "kp_invalid_utf8_id": put([("name", name)])[:-1] + b',"id":"ab\xff"}',
        "kp_nan_elsewhere": put([("name", name), ("id", kid), ("x", Raw("NaN"))]),
        "kp_trailing": put([("name", name), ("id", kid)]) + b" x",
        "kp_bom": b"\xef\xbb\xbf" + put([("name", name), ("id", kid)]),
        "kp_empty": b"",
    }


def cases(pem: bytes, quote_json: bytes) -> dict[str, bytes]:
    out = {}
    for group in (cert_cases(pem), quote_cases(quote_json), log_cases(quote_json), kp_cases(quote_json)):
        assert not set(group) & set(out)
        out.update(group)
    return out


def short(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


def reading(name: str, b: bytes) -> str:
    """What this verifier reads in case `name`, in EXPECTED's terms."""
    if name.startswith("cert_"):
        try:
            chain = pem_certificates(b)
        except ValueError:
            return "error"
        return f"{len(chain)} {short(chain[0])}"
    if name.startswith("quote_"):
        try:
            q = decode_quote_json(b)
        except ValueError:
            return "error"
        return f"ok {len(q)} {short(q)}"
    if name.startswith("log_"):
        try:
            mr, events = replay_entries(event_log_of(b))
        except NoEventLog:
            return "none"
        except ValueError:
            return "error"
        return f"ok {len(events)} {mr[:8].hex()}"
    if name.startswith("kp_"):
        try:
            kind, kid = _parse_key_provider(b)
        except ValueError:
            return "error"
        return f"{kind} {kid}"
    raise AssertionError(name)


EXPECTED: dict[str, str] = {
    'cert_crlf': '4 05bd9f458eff6f6d',
    'cert_empty': 'error',
    'cert_genuine': '4 05bd9f458eff6f6d',
    'cert_intermediate_bad_base64': '3 05bd9f458eff6f6d',
    'cert_intermediate_empty': 'error',
    'cert_intermediate_end_mismatch': '3 05bd9f458eff6f6d',
    'cert_intermediate_extra_padding': '3 05bd9f458eff6f6d',
    'cert_intermediate_missing_padding': '3 05bd9f458eff6f6d',
    'cert_intermediate_not_a_certificate': 'error',
    'cert_intermediate_trailing_byte': 'error',
    'cert_intermediate_truncated': 'error',
    'cert_last_truncated': 'error',
    'cert_leaf_bad_base64': '3 a2372d06431e9716',
    'cert_leaf_begin_indented': '3 a2372d06431e9716',
    'cert_leaf_begin_mid_line': '3 a2372d06431e9716',
    'cert_leaf_begin_trailing_space': '4 05bd9f458eff6f6d',
    'cert_leaf_end_mismatch': '3 a2372d06431e9716',
    'cert_leaf_end_trailing_space': '4 05bd9f458eff6f6d',
    'cert_leaf_end_trailing_text': '3 a2372d06431e9716',
    'cert_leaf_header_no_blank_line': '4 05bd9f458eff6f6d',
    'cert_leaf_headers': '4 05bd9f458eff6f6d',
    'cert_leaf_not_a_certificate': 'error',
    'cert_leaf_only': '1 05bd9f458eff6f6d',
    'cert_leaf_truncated': 'error',
    'cert_leaf_twice': '5 05bd9f458eff6f6d',
    'cert_lowercase_begin': '2 0fc0901cca2bae9e',
    'cert_no_final_newline': '4 05bd9f458eff6f6d',
    'cert_one_line_base64': '4 05bd9f458eff6f6d',
    'cert_only_bad_base64': 'error',
    'cert_other_block_first': '4 05bd9f458eff6f6d',
    'cert_other_type_only': 'error',
    'cert_preamble': '4 05bd9f458eff6f6d',
    'cert_space_mid_base64': '4 05bd9f458eff6f6d',
    'cert_spaces_in_base64': '4 05bd9f458eff6f6d',
    'cert_text_only': 'error',
    'cert_trusted_certificate': '2 0fc0901cca2bae9e',
    'kp_array': 'error',
    'kp_bom': 'error',
    'kp_empty': 'error',
    'kp_genuine': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_id_number': 'error',
    'kp_id_then_null': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_invalid_utf8_elsewhere': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_invalid_utf8_id': 'error',
    'kp_local_sgx': 'local ',
    'kp_missing_id': 'kms ',
    'kp_name_case_repeat': 'tpm 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_name_number': 'error',
    'kp_name_then_null': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_nan_elsewhere': 'error',
    'kp_null': 'error',
    'kp_odd_hex_id': 'error',
    'kp_rebuilt': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'kp_string': 'error',
    'kp_trailing': 'error',
    'kp_unknown_name': 'error',
    'kp_upper_hex_id': 'kms ABCDEF',
    'kp_upper_names': 'kms 3059301306072a8648ce3d020106082a8648ce3d03010703420004e8e325a477b0bf22800dc927a46c68638938d283fe73d1f9028eeac7028193f3470122193875f598b7addc503e534712ab437b4120776bbac32ddf8897f844ee',
    'log_absent': 'none',
    'log_and_tcb_info': 'ok 11 e5bfb09cedf978fa',
    'log_as_array': 'ok 11 e5bfb09cedf978fa',
    'log_digest_number': 'ok 11 e5bfb09cedf978fa',
    'log_empty_and_tcb_info': 'ok 11 e5bfb09cedf978fa',
    'log_empty_array': 'ok 0 0000000000000000',
    'log_empty_string': 'none',
    'log_entry_array': 'error',
    'log_entry_empty_object': 'ok 11 e5bfb09cedf978fa',
    'log_entry_null': 'ok 11 e5bfb09cedf978fa',
    'log_entry_number': 'error',
    'log_entry_string': 'error',
    'log_event_invalid_utf8': 'ok 11 a5709d1e79c1f770',
    'log_event_invalid_utf8_array': 'ok 11 a5709d1e79c1f770',
    'log_event_lone_surrogate': 'ok 11 47f645184e20e975',
    'log_event_lone_surrogate_array': 'ok 11 47f645184e20e975',
    'log_event_null': 'ok 11 10cc449c0ffb1661',
    'log_event_number': 'error',
    'log_event_outer_surrogate': 'ok 11 a5709d1e79c1f770',
    'log_event_then_case': 'ok 11 fb22bbaa7d6ded31',
    'log_event_type_float': 'error',
    'log_event_type_max': 'ok 11 3c78fb227531f884',
    'log_event_type_negative': 'error',
    'log_event_type_null': 'ok 11 a9eccaaf099637b4',
    'log_event_type_too_big': 'error',
    'log_event_type_upper': 'ok 11 e5bfb09cedf978fa',
    'log_event_upper': 'ok 11 e5bfb09cedf978fa',
    'log_firmware_event_type_string': 'error',
    'log_firmware_imr_float': 'error',
    'log_firmware_imr_string': 'error',
    'log_firmware_payload_number': 'error',
    'log_genuine': 'ok 11 e5bfb09cedf978fa',
    'log_imr_case_repeated': 'ok 10 d92d5a45de524e4a',
    'log_imr_escaped_name': 'ok 11 e5bfb09cedf978fa',
    'log_imr_exponent': 'error',
    'log_imr_float': 'error',
    'log_imr_huge': 'error',
    'log_imr_negative': 'ok 10 d92d5a45de524e4a',
    'log_imr_null': 'ok 10 d92d5a45de524e4a',
    'log_imr_repeated': 'ok 12 d6a82b99068ee039',
    'log_imr_string': 'error',
    'log_imr_then_null': 'ok 11 e5bfb09cedf978fa',
    'log_imr_true': 'error',
    'log_imr_upper': 'ok 11 e5bfb09cedf978fa',
    'log_in_tcb_info': 'ok 11 e5bfb09cedf978fa',
    'log_in_tcb_info_array': 'ok 11 e5bfb09cedf978fa',
    'log_in_tcb_info_string': 'ok 11 e5bfb09cedf978fa',
    'log_in_tcb_info_upper': 'ok 11 e5bfb09cedf978fa',
    'log_in_tcb_info_upper_member': 'ok 11 e5bfb09cedf978fa',
    'log_not_array': 'error',
    'log_null': 'none',
    'log_null_then_log': 'ok 11 e5bfb09cedf978fa',
    'log_number': 'error',
    'log_payload_null': 'ok 11 e39cf88b6f56094e',
    'log_payload_odd': 'error',
    'log_payload_space': 'error',
    'log_payload_upper': 'ok 11 e5bfb09cedf978fa',
    'log_payload_upper_hex': 'ok 11 e5bfb09cedf978fa',
    'log_rebuilt': 'ok 11 e5bfb09cedf978fa',
    'log_string_nbsp_null': 'none',
    'log_string_null': 'none',
    'log_string_quoted_empty': 'none',
    'log_string_spaces': 'none',
    'log_string_twice': 'error',
    'log_tcb_info_array': 'error',
    'log_tcb_info_empty': 'none',
    'log_tcb_info_garbage_string': 'error',
    'log_tcb_info_null': 'none',
    'log_tcb_info_number': 'error',
    'log_tcb_info_string_of_string': 'error',
    'log_tcb_info_string_spaces': 'none',
    'log_then_case_null': 'none',
    'log_then_empty': 'none',
    'log_then_null': 'none',
    'log_top_array': 'error',
    'log_top_null': 'none',
    'log_unknown_nan': 'error',
    'log_unknown_nested': 'ok 11 e5bfb09cedf978fa',
    'log_upper_name': 'ok 11 e5bfb09cedf978fa',
    'quote_bom': 'error',
    'quote_case_then_genuine': 'ok 5006 504bf73276e1c84f',
    'quote_empty': 'error',
    'quote_escaped_name': 'ok 5006 504bf73276e1c84f',
    'quote_genuine': 'ok 5006 504bf73276e1c84f',
    'quote_hex_space': 'error',
    'quote_huge_number_elsewhere': 'ok 5006 504bf73276e1c84f',
    'quote_infinity_elsewhere': 'error',
    'quote_invalid_utf8_elsewhere': 'ok 5006 504bf73276e1c84f',
    'quote_invalid_utf8_name': 'ok 5006 504bf73276e1c84f',
    'quote_lone_surrogate_elsewhere': 'ok 5006 504bf73276e1c84f',
    'quote_missing': 'error',
    'quote_nan_elsewhere': 'error',
    'quote_null': 'error',
    'quote_number': 'error',
    'quote_odd_hex': 'error',
    'quote_rebuilt': 'ok 5006 504bf73276e1c84f',
    'quote_then_bad': 'error',
    'quote_then_case_null': 'ok 5006 504bf73276e1c84f',
    'quote_then_null': 'ok 5006 504bf73276e1c84f',
    'quote_then_other_case': 'ok 2 c0ba8a33ac67f44a',
    'quote_title_name': 'ok 5006 504bf73276e1c84f',
    'quote_top_array': 'error',
    'quote_top_null': 'error',
    'quote_top_string': 'error',
    'quote_trailing_garbage': 'error',
    'quote_trailing_whitespace': 'ok 5006 504bf73276e1c84f',
    'quote_upper_hex': 'ok 5006 504bf73276e1c84f',
    'quote_upper_name': 'ok 5006 504bf73276e1c84f',
}

# Where this verifier does not follow pcverify, on purpose: (pcverify, here, why).
DIVERGES: dict[str, tuple[str, str, str]] = {}


@pytest.fixture(scope="module")
def all_cases():
    return cases(*vector_files())


@needs_e2ee
def test_every_case_has_a_recorded_reading(all_cases):
    assert sorted(all_cases) == sorted(EXPECTED)


@needs_e2ee
@pytest.mark.parametrize("name", sorted(EXPECTED) if not MISSING else [])
def test_reading(all_cases, name):
    got = reading(name, all_cases[name])
    want = DIVERGES[name][1] if name in DIVERGES else EXPECTED[name]
    assert got == want, f"{name}: pcverify reads {EXPECTED[name]}"


# pcverify's V1 fails a certificate file that holds a certificate that does not parse,
# any of them, before it compares the file with the manifest (archive.go,
# parseCertChain). The gateway writes that file, manifest and quote included.
@needs_e2ee
def test_v1_fails_a_certificate_file_whose_intermediate_does_not_parse(all_cases):
    from test_vectors import load, vector_input

    from pc_gateway_verify.gateway.archive import verify_archived_cert

    v = load(VECTOR)
    store, cfg = vector_input(v)
    d = v["records"][0]["dir"]
    store.files[f"{d['cert_sha256']}/{d['quote_sha256']}/bundle/cert-{v['domain']}.pem"] = all_cases[
        "cert_intermediate_truncated"]
    [r] = verify_archived_cert(store, v["domain"], v["cert_sha256"], cfg).records
    assert r.steps[0].outcome == "fail", r.steps[0].detail
    assert r.steps[0].detail.startswith(f"cert-{v['domain']}.pem: parse certificate 2: "), r.steps[0].detail
