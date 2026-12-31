"""The certificate file (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md §3.5) and the leaf's
issuance time from its embedded SCTs (§8, "Issuance time")."""

import hashlib

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from . import _go


def pem_certificates(text: bytes | str) -> list[bytes]:
    """DER bytes of the certificates in a certificate file, in order, as pcverify's
    parseCertChain reads them: every block encoding/pem decodes, skipping a block it
    cannot read and any that is not a CERTIFICATE; each CERTIFICATE must parse as one.
    Raises ValueError when one does not, or there is none."""
    rest = text.encode() if isinstance(text, str) else bytes(text)
    out = []
    while True:
        blk, rest = _go.pem_decode(rest)
        if blk is None:
            break
        typ, der = blk
        if typ != b"CERTIFICATE":
            continue
        try:
            c = x509.load_der_x509_certificate(der)
            # Parsed now, as x509.ParseCertificate does, not when a caller first reads them.
            _ = c.extensions, c.not_valid_before_utc, c.not_valid_after_utc
        except Exception as e:
            raise ValueError(f"parse certificate {len(out) + 1}: {e}") from None
        out.append(der)
    if not out:
        raise ValueError("no CERTIFICATE block found")
    return out


def sha256hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _cert(der: bytes) -> x509.Certificate:
    return x509.load_der_x509_certificate(bytes(der))


def leaf_names_domain(der: bytes, domain: str) -> bool:
    """The leaf names `domain` as a DNS name (case-insensitive); a wildcard does not satisfy it."""
    try:
        san = _cert(der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    want = domain.lower()
    return any(name.lower() == want for name in san.get_values_for_type(x509.DNSName))


def not_before_secs(der: bytes) -> int:
    return int(_cert(der).not_valid_before_utc.timestamp())


def not_after_secs(der: bytes) -> int:
    return int(_cert(der).not_valid_after_utc.timestamp())


def issuance_secs(der: bytes) -> int | None:
    """The earliest timestamp among the leaf's embedded version-1 SCTs, in seconds, or
    None when it carries none. The SCT signatures are not verified (§8: they are part
    of what the CA signed)."""
    try:
        ext = _cert(der).extensions.get_extension_for_oid(ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS)
    except x509.ExtensionNotFound:
        return None
    # A DER OCTET STRING holding the TLS-encoded SCT list (RFC 6962 §3.3).
    b = _der_octet_string(ext.value.public_bytes())
    if len(b) < 2:
        return None
    total = int.from_bytes(b[0:2], "big")
    p = 2
    end = min(2 + total, len(b))
    earliest = None
    while p + 2 <= end:
        n = int.from_bytes(b[p : p + 2], "big")
        p += 2
        sct = b[p : p + n]
        p += n
        if len(sct) < 41 or sct[0] != 0:
            continue  # v1 only: version 0, log id 32, timestamp 8
        s = int.from_bytes(sct[33:41], "big") // 1000
        if earliest is None or s < earliest:
            earliest = s
    return earliest


def _der_octet_string(b: bytes) -> bytes:
    if not b or b[0] != 0x04:
        return b
    n = b[1]
    off = 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[2 : 2 + k], "big")
        off = 2 + k
    return b[off : off + n]
