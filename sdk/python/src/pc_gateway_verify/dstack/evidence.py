"""The evidence bundle dstack-ingress serves at /evidences/ (0g-pc-e2ee
protocol/GATEWAY-EVIDENCE.md §3): the manifest sha256sum.txt, quote.json, and the
binding between them."""

import hashlib
import json
import re

_LINE = re.compile(r"([0-9a-fA-F]{64}) ([ *])(.*)")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")


class ManifestError(ValueError):
    pass


def parse_manifest(data: bytes | str) -> dict[str, str]:
    """name -> lowercase hex SHA-256, in manifest order."""
    if isinstance(data, str):
        text = data
    else:
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as e:
            raise ManifestError(f"the manifest is not UTF-8: {e}") from e
    out: dict[str, str] = {}
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if line.strip() == "":
            continue
        if line.startswith("\\"):
            raise ManifestError(f'escaped name (GNU "\\" marker): {json.dumps(line)}')
        m = _LINE.fullmatch(line)
        if not m:
            raise ManifestError(f'not "<digest> <mode><name>": {json.dumps(line)}')
        digest, _, name = m.groups()
        _check_name(name)
        if name in out:
            raise ManifestError(f"duplicate name {json.dumps(name)}")
        out[name] = digest.lower()
    if not out:
        raise ManifestError("the manifest lists no file")
    return out


def _check_name(name: str) -> None:
    if name in ("", ".", "..") or name.startswith("-") or "/" in name or "\\" in name:
        raise ManifestError(f"not a plain basename: {json.dumps(name)}")


def check_required_names(manifest: dict[str, str], domain: str) -> None:
    """The members §3.2 requires (and forbids) for a domain."""
    for required in (f"cert-{domain}.pem", "acme-account.json"):
        if required not in manifest:
            raise ManifestError(f"{required} is not listed")
    if "quote.json" in manifest:
        raise ManifestError("quote.json is listed, and must not be")


def decode_quote_json(data: bytes) -> bytes:
    """The raw quote in a quote.json; raises ValueError saying why there is none."""
    try:
        j = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"quote.json is not JSON: {e}") from e
    q = j.get("quote") if isinstance(j, dict) else None
    if not isinstance(q, str) or q == "":
        raise ValueError('quote.json has no "quote" field')
    if not _HEX.fullmatch(q):
        raise ValueError("quote.json's quote is not hex")
    return bytes.fromhex(q)


def check_report_data(report_data: bytes, manifest: bytes) -> str | None:
    """V3: report_data = SHA-256(manifest) ‖ 0×32. None when it holds, otherwise what differs."""
    want = hashlib.sha256(manifest).digest()
    if report_data[:32] != want:
        return f"report_data binds {report_data[:32].hex()}, the manifest hashes to {want.hex()}"
    for i, x in enumerate(report_data[32:]):
        if x != 0:
            return f"report_data padding byte {32 + i} is 0x{x:02x}, want zero"
    return None
