"""Go's readings of JSON, RFC 3339 times, base64 and PEM, as pcverify reads an archived
collateral capture with them (0g-pc-e2ee client/dcap/archived.go: encoding/json into
typed structs, time.Time as RFC 3339, []byte as base64; go-tdx-guest: the issuer chain
headers with encoding/pem).

The capture is the one input of the offline check that is not signed: Intel signs the
TCB Info, the QE Identity and the CRLs inside it, not the file around them. So two
verifiers agree on a capture only if they read that file the same way, including where
Go's reading is lenient (member names match case-insensitively, a repeated member is
read again, null leaves a field as it was) and where it is strict (an integer field
takes no 200.0, a time no lower-case "t").

pcverify builds with Go 1.27, whose encoding/json runs on encoding/json/v2 with the v1
options; the rules here are that combination's, checked against it case by case
(tests/test_capture_parity.py). Not mirrored, and only reachable by a capture written to
tell the two apart: nesting deeper than Python's parser recurses into."""

import base64
import codecs
import json
import re


class Bad(ValueError):
    """Go's encoding/json (or time, or base64) would have returned an error."""


class Obj(list):
    """A JSON object: its members in order, repeated names kept."""


class IntLit:
    """An integer literal, kept as written."""

    def __init__(self, text: str):
        self.text = text


class FracLit:
    """A number literal with a fraction or an exponent: no Go integer type takes it."""

    def __init__(self, text: str):
        self.text = text


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


_SURROGATE = re.compile("[\ud800-\udfff]")


def _scrub(v):
    """A lone surrogate escape (\\ud800) reads as U+FFFD, as invalid UTF-8 does."""
    if isinstance(v, str):
        return _SURROGATE.sub("\ufffd", v)
    if isinstance(v, Obj):
        return Obj((_scrub(k), _scrub(x)) for k, x in v)
    if isinstance(v, list):
        return [_scrub(x) for x in v]
    return v


def _byte_by_byte(e: UnicodeError):
    """U+FFFD for the first byte that is not UTF-8, then decoding goes on from the next
    one, as Go's utf8.DecodeRune does: b"\\xe2\\x82" is two of them, where Python's
    "replace" makes it one."""
    if not isinstance(e, UnicodeDecodeError):
        raise e
    return "\ufffd", e.start + 1


codecs.register_error("pc_gateway_verify.go_utf8", _byte_by_byte)


def utf8(b: bytes) -> str:
    """b as a Go string converted to runes: each byte that is not UTF-8 reads as U+FFFD."""
    return bytes(b).decode("utf-8", "pc_gateway_verify.go_utf8")


def loads(b: bytes):
    """Parses b as encoding/json does: each byte of invalid UTF-8 inside a string, and a
    lone surrogate escape, read as U+FFFD; NaN and Infinity are not JSON. Objects come
    back as Obj, numbers as IntLit or FracLit."""
    text = utf8(b)
    try:
        return _scrub(json.loads(text, object_pairs_hook=Obj, parse_int=IntLit, parse_float=FracLit,
                                 parse_constant=_no_constant))
    except (ValueError, RecursionError) as e:
        raise Bad(f"not JSON: {e}") from None


# encoding/json matches a member to a struct field by name, case-insensitively: ASCII
# letters fold to upper case, and the two non-ASCII letters that fold to ASCII ones
# (U+017F long s, U+212A Kelvin sign) fold with them. Every field read here is ASCII.
_FOLD = {"ſ": "S", "K": "K"}


def fold(name: str) -> str:
    return "".join(_FOLD.get(c, c.upper() if c < "\x80" else c) for c in name)


def members(obj: Obj, *fields: str):
    """(field, value) for each member of obj that Go reads into one of fields, in order:
    a field named twice is read twice, the later reading over the earlier."""
    by = {fold(f): f for f in fields}
    for k, v in obj:
        f = by.get(fold(k))
        if f is not None:
            yield f, v


# unicode.IsSpace, which strings.TrimSpace trims: Python's str.strip() also takes the
# information separators U+001C..U+001F.
_GO_SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"


def trim_space(s: str) -> str:
    return s.strip(_GO_SPACE)


def struct(v, what: str) -> Obj | None:
    """v as a JSON object for a struct field: None for null (which leaves it as it was)."""
    if v is None or isinstance(v, Obj):
        return v
    raise Bad(f"{what} is not an object")


def string(v, old: str, what: str) -> str:
    if v is None:
        return old
    if isinstance(v, str):
        return str(v)
    raise Bad(f"{what} is not a string")


def integer(v, old: int, lo: int, hi: int, what: str) -> int:
    if v is None:
        return old
    if isinstance(v, IntLit) and len(v.text) <= 40:
        n = int(v.text)
        if lo <= n <= hi:
            return n
    raise Bad(f"{what} is not an integer Go can hold")


def string_map(v, old: dict | None, what: str) -> dict | None:
    """map[string]string: null clears it; an object adds to the map already there, and a
    member whose value is null holds ""."""
    if v is None:
        return None
    if not isinstance(v, Obj):
        raise Bad(f"{what} is not an object")
    m = {} if old is None else old
    for k, x in v:
        if x is not None and not isinstance(x, str):
            raise Bad(f"{what}[{k!r}] is not a string")
        m[k] = "" if x is None else str(x)
    return m


class Slice:
    """A Go slice as encoding/json leaves it: `items` is its backing array, of which the
    first `n` are the slice. A later array is read into that backing array, so an
    element past the slice's end but still in it is read over, not made anew."""

    def __init__(self, items: list, n: int):
        self.items, self.n = items, n

    def __iter__(self):
        return iter(self.items[: self.n])

    def __len__(self):
        return self.n


def slice_of(v, old: Slice | None, decode, new, what: str) -> Slice | None:
    """A slice: null clears it, an empty array makes a new one, and any other array is
    read element by element into the backing array already there; a null element leaves
    its element as it was."""
    if v is None:
        return None
    if not isinstance(v, list) or isinstance(v, Obj):
        raise Bad(f"{what} is not an array")
    if not v:
        return Slice([], 0)
    items = old.items if old is not None else []
    for i, x in enumerate(v):
        if i == len(items):
            items.append(new())
        if x is not None:
            items[i] = decode(x, items[i])
    return Slice(items, len(v))


_B64_FORM = r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
_B64 = re.compile(_B64_FORM)
_B64_BYTES = re.compile(_B64_FORM.encode())


def std_base64(b: bytes) -> bytes | None:
    """base64.StdEncoding.Decode: CR and LF ignored, padding required; None where Go
    returns an error."""
    t = b.replace(b"\r", b"").replace(b"\n", b"")
    return base64.b64decode(t) if _B64_BYTES.fullmatch(t) else None


def byte_slice(v, old: Slice | None, what: str) -> Slice | None:
    """[]byte: a string is standard base64 (CR and LF ignored, padding required); an
    array is the bytes themselves."""
    if v is None:
        return None
    if isinstance(v, str):
        t = v.replace("\r", "").replace("\n", "")
        if not _B64.fullmatch(t):
            raise Bad(f"{what}: illegal base64 data")
        b = list(base64.b64decode(t))
        return Slice(b, len(b))
    return slice_of(v, old, lambda x, e: integer(x, e, 0, 255, what), lambda: 0, what)


def as_bytes(s: Slice | None) -> bytes:
    return bytes(s) if s is not None else b""


# ---- encoding/pem ----
#
# go-tdx-guest reads each issuer chain header with pem.Decode, twice: the signing
# certificate, then the root, then nothing may be left. Decode passes over text before a
# block, and over a block it cannot read, so what counts as "the next block" is its own.

_PEM_START, _PEM_END, _PEM_EOL = b"\n-----BEGIN ", b"\n-----END ", b"-----"


def _pem_line(data: bytes) -> tuple[bytes, bytes, int]:  # pem.go getLine
    i = data.find(b"\n")
    if i < 0:
        i = j = len(data)
    else:
        j = i + 1
        if i > 0 and data[i - 1] == 0x0D:
            i -= 1
    return data[:i].rstrip(b" \t"), data[j:], j


def pem_decode(data: bytes) -> tuple[tuple[bytes, bytes] | None, bytes]:
    """pem.Decode: ((type, contents), rest) for the first block it reads, or (None,
    data) when there is none."""
    rest, end_trailer = data, 0
    while True:
        if end_trailer < 0 or end_trailer > len(rest):
            return None, data
        rest = rest[end_trailer:]
        end = rest.find(_PEM_END)
        if end < 0:
            return None, data
        end_trailer = end + len(_PEM_END)
        begin = rest.rfind(_PEM_START[1:], 0, end)
        if begin < 0 or (begin > 0 and rest[begin - 1] != 0x0A):
            continue
        k = begin + len(_PEM_START) - 1
        rest, end, end_trailer = rest[k:], end - k, end_trailer - k
        type_line, rest, n = _pem_line(rest)
        end, end_trailer = end - n, end_trailer - n
        if not type_line.endswith(_PEM_EOL):
            continue
        type_line = type_line[: -len(_PEM_EOL)]
        headers = False
        while True:
            if not rest:
                return None, data
            line, nxt, n = _pem_line(rest)
            if b":" not in line:
                break
            headers = True
            rest, end, end_trailer = nxt, end - n, end_trailer - n
        if headers and end < 0:
            continue
        trailer = rest[end_trailer:]
        trailer_len = len(type_line) + len(_PEM_EOL)
        if len(trailer) < trailer_len:
            continue
        rest_of_end_line, trailer = trailer[trailer_len:], trailer[:trailer_len]
        if not trailer.startswith(type_line) or not trailer.endswith(_PEM_EOL):
            continue
        if _pem_line(rest_of_end_line)[0]:
            continue
        contents = b""
        if end > 0:
            b = std_base64(rest[:end].replace(b" ", b"").replace(b"\t", b""))
            if b is None:
                continue
            contents = b
        return (type_line, contents), _pem_line(rest[end + len(_PEM_END) - 1 :])[1]


# ---- time.Time ----

ZERO_NS = -62135596800 * 10**9  # time.Time{}: 0001-01-01T00:00:00Z, as ns from the Unix epoch


def go_time(v, what: str) -> int | None:
    """A time.Time field: None for null (which leaves it as it was), else ns since the
    Unix epoch. The string is unescaped first, then read as time.Time.UnmarshalText reads
    it."""
    if v is None:
        return None
    if not isinstance(v, str):
        raise Bad(f"{what} is not a JSON string")
    t = rfc3339_ns(v)
    if t is None:
        raise Bad(f"{what} is not an RFC 3339 time Go reads")
    return t


def _days_in(month: int, year: int) -> int:
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _civil_ns(year, month, day, hour, minute, sec, nsec) -> int:
    y = year - (month <= 2)
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    days = era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468
    return ((days * 24 + hour) * 60 + minute) * 60 * 10**9 + sec * 10**9 + nsec


def _digit(s: str, i: int) -> bool:
    return i < len(s) and "0" <= s[i] <= "9"


def _nanos(s: str, n: int) -> int:  # time.parseNanoseconds: s[0] is the separator
    n = min(n, 10)
    return int(s[1:n]) * 10 ** (10 - n)


def rfc3339_ns(s: str) -> int | None:
    """time.parseStrictRFC3339, which Time.UnmarshalJSON uses: the strict fast path, then
    time.Parse(time.RFC3339, s), which is more lenient (a one-digit hour, a comma before
    the fraction, a zone offset of +24:00 or +00:60). None where Go returns an error."""
    if not s.isascii():
        return None
    t = _rfc3339_fast(s)
    return t if t is not None else _rfc3339_layout(s)


def _rfc3339_fast(s: str) -> int | None:  # time.parseRFC3339
    if len(s) < 19:
        return None
    ok = True

    def num(p: str, lo: int, hi: int) -> int:
        nonlocal ok
        if not p.isdigit():
            ok = False
            return lo
        x = int(p)
        if not lo <= x <= hi:
            ok = False
            return lo
        return x

    year = num(s[0:4], 0, 9999)
    month = num(s[5:7], 1, 12)
    day = num(s[8:10], 1, _days_in(month, year))
    hour = num(s[11:13], 0, 23)
    minute = num(s[14:16], 0, 59)
    sec = num(s[17:19], 0, 59)
    if not ok or (s[4], s[7], s[10], s[13], s[16]) != ("-", "-", "T", ":", ":"):
        return None
    s = s[19:]
    nsec = 0
    if len(s) >= 2 and s[0] == "." and _digit(s, 1):
        n = 2
        while _digit(s, n):
            n += 1
        nsec = _nanos(s, n)
        s = s[n:]
    offset = 0
    if s != "Z":
        if len(s) != 6:
            return None
        hr = num(s[1:3], 0, 23)
        mm = num(s[4:6], 0, 59)
        if not ok or s[0] not in "+-" or s[3] != ":":
            return None
        offset = (hr * 60 + mm) * 60 * (-1 if s[0] == "-" else 1)
    return _civil_ns(year, month, day, hour, minute, sec, nsec) - offset * 10**9


def _getnum(s: str, fixed: bool) -> tuple[int | None, str]:  # time.getnum
    if not _digit(s, 0):
        return None, s
    if not _digit(s, 1):
        if fixed:
            return None, s
        return int(s[0]), s[1:]
    return int(s[0:2]), s[2:]


def _rfc3339_layout(v: str) -> int | None:  # time.Parse("2006-01-02T15:04:05Z07:00", v)
    if len(v) < 4 or not _digit(v, 0) or not v[0:4].isdigit():
        return None
    year, v = int(v[0:4]), v[4:]

    def lit(v: str, c: str) -> str | None:
        return v[1:] if v[:1] == c else None

    if (v := lit(v, "-")) is None:
        return None
    month, v = _getnum(v, True)
    if month is None or not 1 <= month <= 12 or (v := lit(v, "-")) is None:
        return None
    day, v = _getnum(v, True)
    if day is None or (v := lit(v, "T")) is None:
        return None
    hour, v = _getnum(v, False)
    if hour is None or not hour < 24 or (v := lit(v, ":")) is None:
        return None
    minute, v = _getnum(v, True)
    if minute is None or not minute < 60 or (v := lit(v, ":")) is None:
        return None
    sec, v = _getnum(v, True)
    if sec is None or not sec < 60:
        return None
    nsec = 0
    if len(v) >= 2 and v[0] in ",." and _digit(v, 1):
        n = 2
        while _digit(v, n):
            n += 1
        nsec = _nanos(v, n)
        v = v[n:]
    if v[:1] == "Z":
        v, offset = v[1:], 0
    else:
        if len(v) < 6 or v[3] != ":":
            return None
        sign, hr, mm, v = v[0], _getnum(v[1:3], True)[0], _getnum(v[4:6], True)[0], v[6:]
        if hr is None or mm is None or hr > 24 or mm > 60 or sign not in "+-":
            return None
        offset = (hr * 60 + mm) * 60 * (-1 if sign == "-" else 1)
    if v or not 1 <= day <= _days_in(month, year):
        return None
    return _civil_ns(year, month, day, hour, minute, sec, nsec) - offset * 10**9
