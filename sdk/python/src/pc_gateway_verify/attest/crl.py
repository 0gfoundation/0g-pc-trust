"""Has the CA revoked a certificate: read from the CRL the certificate names, verified
with the CA that issued it (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §6.4; a port of
client/evidence/crl.go). sdk/testdata/revocation holds what pcverify concludes case by
case, and this must conclude the same."""

import contextlib
import datetime
import functools
import math
import queue
import ssl
import time
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import partial
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtensionOID, SignatureAlgorithmOID

from .._util import UNCACHED, UNCOMPRESSED, read_body, run_apart

MAX_CRL = 16 << 20  # Let's Encrypt's shards are a few hundred kB; a mass revocation makes one larger
FETCH_TIMEOUT = 10.0
# For the response to begin. Well within a connection's connect timeout (5 s in OpenAI's
# client), so that a CA that does not answer is what the refused connection reports, and not
# only that the check took too long.
ANSWER_TIMEOUT = 3.0
HEAD_START = 0.25  # what a way to the CRL has before the next is tried beside it
CLOCK_SKEW = datetime.timedelta(minutes=5)  # a clock slightly behind the CA's
MAX_SIGNATURE_CHECKS = 100  # for one path, as crypto/x509 has it

# The signature algorithms accepted, for certificates and CRLs.
_SIGNATURES = {
    SignatureAlgorithmOID.ECDSA_WITH_SHA256, SignatureAlgorithmOID.ECDSA_WITH_SHA384, SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    SignatureAlgorithmOID.RSA_WITH_SHA256, SignatureAlgorithmOID.RSA_WITH_SHA384, SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.ED25519,
}  # fmt: skip


@dataclass(frozen=True)
class Revocation:
    """state: 'not_revoked', 'revoked', 'unknown' (it could not be decided, which is not a
    pass) or 'expired' (a CA drops expired certificates from its CRL, so nothing is
    fetched). Times are RFC 3339."""

    state: str
    detail: str
    url: str | None = None
    revoked_at: str | None = None
    reason: str | None = None  # the RFC 5280 CRLReason name
    this_update: str | None = None
    next_update: str | None = None


def _iso(t: datetime.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- the issuer ----


def _extension(cert, cls):
    try:
        return cert.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def _valid_at(cert, now) -> bool:
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def _signed_by(cert, issuer) -> bool:
    if cert.signature_algorithm_oid not in _SIGNATURES:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
    except Exception:  # the names, the key type or the signature
        return False
    return True


def issuing_ca(leaf, intermediates, roots, now):
    """The CA certificate that signed leaf: the certificate above it on a path to one of
    roots, valid at now, through intermediates. None when there is no such path.

    Verifying the leaf's signature is not enough to name the issuer: whoever writes the
    certificate file can put in it a certificate with the CA's name and public key but not
    its right to sign CRLs, or another key the same signature verifies under. A path to a
    root holds only certificates a CA issued.

    roots are DER, and only those that bear a name on the path are parsed: `cryptography`
    warns of each old root whose serial number RFC 5280 no longer allows, and a library
    cannot silence that without changing the warnings of the whole process."""
    if not _valid_at(leaf, now):
        return None
    trusted = dict.fromkeys(roots)
    der = functools.cache(lambda c: c.public_bytes(Encoding.DER))
    by_subject = defaultdict(list)
    for c in intermediates:
        by_subject[c.subject].append(c)

    @functools.cache
    def named(name):
        encoded = name.public_bytes()
        found = [c for c in map(_load, (r for r in trusted if encoded in r)) if c is not None and c.subject == name]
        return [*found, *by_subject.get(name, ())]

    seen, checks = set(), 0
    # Breadth first, so a certificate is first met with the fewest CAs below it, which is
    # when its path length constraint allows most.
    level, below = [(leaf, None)], 0
    while level:
        above = []
        for cert, first in level:
            for c in named(cert.issuer):
                if der(c) in seen or not _valid_at(c, now):
                    continue
                bc, ku = _extension(c, x509.BasicConstraints), _extension(c, x509.KeyUsage)
                if not (bc and bc.ca) or (ku and not ku.key_cert_sign):
                    continue
                checks += 1
                if checks > MAX_SIGNATURE_CHECKS:
                    return None
                if not _signed_by(cert, c) or (bc.path_length is not None and below > bc.path_length):
                    continue
                if der(c) in trusted:
                    return first or c
                seen.add(der(c))
                above.append((c, first or c))
        level, below = above, below + 1
    return None


def _load(der: bytes):
    try:
        c = x509.load_der_x509_certificate(der)
        _ = c.extensions, c.subject, c.issuer
    except Exception:
        return None  # a root that does not parse vouches for nothing
    return c


@functools.cache
def _mozilla_roots() -> tuple[tuple[bytes, ...], str | None]:
    import certifi

    with open(certifi.where(), encoding="ascii", errors="ignore") as f:
        text = f.read()
    blocks, ders = text.split(ssl.PEM_HEADER)[1:], []
    for block in blocks:
        with contextlib.suppress(ValueError):
            der = ssl.PEM_cert_to_DER_cert(ssl.PEM_HEADER + block.split(ssl.PEM_FOOTER)[0] + ssl.PEM_FOOTER)
            if _is_one_element(der):  # base64 decoding skips what is not base64
                ders.append(der)
    if not blocks or len(ders) < len(blocks):
        return tuple(ders), f"{certifi.where()} is damaged: {len(ders)} of {len(blocks)} certificates can be read"
    return tuple(ders), None


def trusted_roots(ctx=None) -> tuple[list[bytes], str | None]:
    """The roots a certificate may chain to, as DER: Mozilla's, and those ctx (an
    SSLContext) has loaded. A context that leaves verification to the platform may not list
    any. Second, what kept Mozilla's from being read, all of them, if anything did."""
    try:
        own = ctx.get_ca_certs(binary_form=True) if ctx is not None else []
    except Exception:
        own = []
    try:
        mozilla, problem = _mozilla_roots()
    except Exception as e:
        mozilla, problem = (), str(e)
    return [*mozilla, *own], problem and f"Mozilla's roots could not be read from the certifi package: {problem}"


# ---- the CRL ----


def _crl_url(leaf) -> str | None:
    """The first http or https URI among the certificate's CRL distribution points."""
    for dp in _extension(leaf, x509.CRLDistributionPoints) or ():
        for name in dp.full_name or ():
            if isinstance(name, x509.UniformResourceIdentifier):
                u = urlsplit(name.value)
                if u.scheme in ("http", "https") and u.netloc:
                    return name.value
    return None


def _not_covered(crl, url: str) -> str | None:
    """Why crl does not cover every certificate that names url, or None when it does. A
    sharded CA's other shards are validly signed too: without this, one that does not list
    the certificate could stand in for the one that does."""
    for ext in crl.extensions:
        if ext.oid == ExtensionOID.DELTA_CRL_INDICATOR:
            return "CRL is a delta CRL, which does not list every revocation"
        if ext.oid == ExtensionOID.ISSUING_DISTRIBUTION_POINT:
            idp = ext.value
            if idp.indirect_crl:
                return "CRL is indirect"
            if idp.only_some_reasons is not None:
                return "CRL covers only some revocation reasons"
            if idp.only_contains_ca_certs or idp.only_contains_attribute_certs:
                return "CRL covers only CA or attribute certificates"
            if idp.relative_name is not None:
                return "CRL names its distribution point relative to its issuer, which this verifier does not resolve"
            uris = [n.value for n in idp.full_name or () if isinstance(n, x509.UniformResourceIdentifier)]
            if not uris:
                return "CRL has an issuing distribution point that names no URL, so what it covers is not known"
            if url not in uris:
                return f"CRL is for {', '.join(uris)}, not {url}"
        elif ext.critical and ext.oid not in (ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.CRL_NUMBER):
            return f"CRL carries critical extension {ext.oid.dotted_string}, which this verifier does not understand"
    return None


def _reason(entry) -> str:
    try:
        return entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.value
    except x509.ExtensionNotFound:
        return "unspecified"
    except Exception:
        return "unrecognized"  # a code RFC 5280 does not define: revoked all the same


def _is_one_element(der: bytes) -> bool:
    return der[:1] == b"\x30" and len(der) > 2 and _first_element(der + b"\0") == der


def _first_element(der: bytes) -> bytes:
    """der without what follows its first element, which nothing signs and pcverify does not read."""
    if len(der) < 2:
        return der
    n, off = der[1], 2
    if n & 0x80:
        off += n & 0x7F
        n = int.from_bytes(der[2:off], "big")
    return der[: off + n]


def _judge(der: bytes, url: str, leaf, issuer, now) -> Revocation:
    """§6.4's judgement of leaf from der, the CRL read from url. issuer is from issuing_ca."""
    try:
        crl = x509.load_der_x509_crl(_first_element(der))
        this, nxt = crl.last_update_utc, crl.next_update_utc
    except Exception as e:
        return Revocation("unknown", f"CRL does not parse: {e}", url)
    if crl.issuer != leaf.issuer:
        return Revocation("unknown", "CRL issuer is not the certificate's issuer", url)
    ku = _extension(issuer, x509.KeyUsage)
    if ku and not ku.crl_sign:
        return Revocation("unknown", "the certificate's issuer may not sign CRLs", url)
    if crl.signature_algorithm_oid not in _SIGNATURES or not crl.is_signature_valid(issuer.public_key()):
        return Revocation("unknown", "CRL signature does not verify with the certificate's issuer", url)
    dates = {"this_update": _iso(this), "next_update": _iso(nxt) if nxt else None}

    def unknown(detail):
        return Revocation("unknown", detail, url, **dates)

    if this > now + CLOCK_SKEW:
        return unknown(f"CRL thisUpdate {_iso(this)} is in the future")
    if nxt is None:
        return unknown("CRL has no nextUpdate, so its freshness cannot be judged")
    if now >= nxt:
        return unknown(f"CRL is stale: nextUpdate {_iso(nxt)} has passed")
    try:
        why = _not_covered(crl, url)
    except Exception as e:
        why = f"CRL extensions do not parse: {e}"
    if why:
        return unknown(why)
    entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    if entry is not None:
        at, reason = _iso(entry.revocation_date_utc), _reason(entry)
        return Revocation("revoked", f"revoked by the CA at {at} ({reason})", url, revoked_at=at, reason=reason, **dates)
    return Revocation("not_revoked", f"not on the CA's CRL (issued {_iso(this)}, next update by {_iso(nxt)})", url, **dates)


@dataclass
class Limit:
    """The time.monotonic() by which what a client is doing must be done."""

    at: float

    def extend(self, at: float) -> None:
        self.at = at if self.at != -math.inf else self.at

    def end(self) -> None:
        self.at = -math.inf


def _read_and_judge(ways: list, url: str, timeout: float, judged) -> Revocation:
    """What judged(der) makes of the CRL, read by whichever way first gets one it can decide
    by. Which way it came does not matter, since its signature is checked, and a proxy can
    answer 200 with a page of its own or a CRL it kept too long. A way starts when the one
    before it has failed, or is slow, which does not end that one: each has the whole time
    to answer, and the wait is not the sum of them."""
    until = time.monotonic() + timeout
    events: queue.SimpleQueue = queue.SimpleQueue()  # (way, what happened, with what)

    def read(i: int, limit: Limit) -> None:
        try:
            with ways[i](limit) as client:
                r = judged(_get(client, url, limit, until, lambda: events.put((i, "answered", None))))
            events.put((i, "judged", r))
        except Exception as e:
            events.put((i, "failed", str(e) or type(e).__name__))

    undecided, found, errors, limits = Revocation("unknown", "", url), [], [], []
    running, next_at = 0, until
    while True:
        now = time.monotonic()
        if len(limits) < len(ways) and (not limits or now >= next_at):
            limits.append(Limit(now + min(ANSWER_TIMEOUT, until - now)))
            running, next_at = running + 1, now + HEAD_START
            run_apart(partial(read, len(limits) - 1, limits[-1]), f"CRL {url}")
        if not running:
            break
        try:
            wait_until = next_at if len(limits) < len(ways) else until + 0.25  # each says itself what it ran out of time at
            i, what, r = events.get(timeout=max(wait_until - time.monotonic(), 0))
        except queue.Empty:
            if len(limits) < len(ways) and time.monotonic() < until:
                continue
            errors.append("timed out")
            break
        latest = i == len(limits) - 1
        if what == "answered":
            if latest:
                next_at = time.monotonic() + min(ANSWER_TIMEOUT, timeout / 3)  # it reads now: let it, unless it stalls
            continue
        running -= 1
        if latest:
            next_at = 0
        if what == "failed":
            errors.append(r)
        elif r.state != "unknown":
            undecided, found, errors = r, [r.detail], []
            break
        else:
            undecided = r if r.this_update else undecided
            found.append(r.detail)
    for limit in limits:
        limit.end()
    if errors:
        found.append(f"CRL not obtained from {url}: {'; then '.join(dict.fromkeys(errors))}")
    return replace(undecided, detail="; ".join(dict.fromkeys(found)))


def _get(client, url: str, limit: Limit, until: float, answered) -> bytes:
    timeout = max(until - time.monotonic(), 0.001)
    # A redirect is not followed: the certificate names this address, nobody else.
    with client.stream("GET", url, headers={**UNCOMPRESSED, **UNCACHED}, timeout=timeout, follow_redirects=False) as res:
        limit.extend(until)
        answered()
        if res.status_code != 200:
            raise RuntimeError(f"status {res.status_code}")
        return read_body(res, MAX_CRL)


def check_revocation(chain: list[bytes], *, ways_for, roots, now: datetime.datetime | None = None,
                     timeout: float = FETCH_TIMEOUT) -> Revocation:
    """Whether the CA has revoked a certificate. chain is its certificate file, as DER,
    leaf first; the rest may complete its path to one of roots(), which returns what
    trusted_roots does. ways_for(url) gives the ways to fetch the CRL, each tried when
    those before it have not got one that decides, or not yet: a function giving a client (httpx's or httpx2's) that
    ends everything it does within the Limit it is given, headers included. It is asked only
    for a certificate that chains to a trusted root: anyone else's names any address it likes.
    Never raises: what cannot be decided is 'unknown'."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    url = None
    try:
        leaf, *rest = (x509.load_der_x509_certificate(der) for der in chain)
        if now >= leaf.not_valid_after_utc:
            return Revocation("expired", f"expired {_iso(leaf.not_valid_after_utc)}; CAs drop expired certificates from their CRLs")
        url = _crl_url(leaf)
        if url is None:
            return Revocation("unknown", "the certificate names no CRL distribution point")
        trusted, problem = roots()
        issuer = issuing_ca(leaf, rest, trusted, now)
        if issuer is None:
            why = f" ({problem})" if problem else ""
            return Revocation("unknown", f"CRL not fetched: the certificate does not chain to a trusted CA{why}", url)
        return _read_and_judge(ways_for(url), url, min(timeout, FETCH_TIMEOUT), lambda der: _judge(der, url, leaf, issuer, now))
    except Exception as e:
        return Revocation("unknown", f"the revocation check could not be made: {e}", url)
