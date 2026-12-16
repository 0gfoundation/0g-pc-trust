"""Small rules, checked on their own."""

import hashlib

from servers import CA

from pc_gateway_verify.attest.dcap import iso
from pc_gateway_verify.gateway.record import _check_bundle_files


def test_an_empty_bundle_file_is_a_file():
    # pcverify (fs.ReadFile) and sdk/node read an empty file as present: its digest is
    # compared like any other. Only a missing one fails as missing.
    leaf = CA().issue("localhost").der
    files = {"cert-localhost.pem": b"pem", "acme-account.json": b"{}", "empty.txt": b""}
    manifest = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in files.items()).encode()
    s = _check_bundle_files(manifest, files.get, "localhost", leaf)
    assert s.outcome == "pass", s.detail

    del files["empty.txt"]
    s = _check_bundle_files(manifest, files.get, "localhost", leaf)
    assert s.outcome == "fail" and "empty.txt: not in the bundle" in s.detail


def test_iso_carries_rounded_milliseconds():
    assert iso(5.9996) == "1970-01-01T00:00:06Z"
    assert iso(5.25) == "1970-01-01T00:00:05.250Z"
    assert iso(5) == "1970-01-01T00:00:05Z"
