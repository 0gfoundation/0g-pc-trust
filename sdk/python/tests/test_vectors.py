"""Runs 0g-pc-e2ee protocol/testdata/gateway-evidence (GATEWAY-EVIDENCE.md §9) through
the Python verifier, offline, with the real DCAP verifier and each record's own
collateral: the same vectors its client/evidence TestGatewayEvidenceVectors runs, and
sdk/node's test/vectors.test.js. tests/e2ee.py says where the checkout comes from.

ONE DEVIATION, test-only: the Sigstore timestamp (§5.4) is not cryptographically
verified here. unverified_timestamp below accepts a bundle whose messageDigest is
SHA-256(quote.json) and reads its integratedTime. That exercises every rule this
prototype implements around timestamps (which file counts, which is earliest, a
timestamp over another quote not counting), not the Sigstore chain itself. The live
check does not use timestamps: it evaluates the quote against collateral fetched now.
"""

import base64
import hashlib
import json

import pytest
from e2ee import MISSING, VECTORS, needs_e2ee

from pc_gateway_verify.attest.dcap import iso
from pc_gateway_verify.dstack.appcompose import Release
from pc_gateway_verify.dstack.osimages import OsImage
from pc_gateway_verify.gateway.archive import verify_archived_cert
from pc_gateway_verify.gateway.record import STEPS, Config
from pc_gateway_verify.gateway.store import DirStore, MapStore


def content(v: str) -> bytes:
    if v.startswith("sha256:"):
        h = v[7:]
        b = (VECTORS / "blobs" / h).read_bytes()
        assert hashlib.sha256(b).hexdigest() == h, f"blob {h} does not hash to its name"
        return b
    return base64.b64decode(v)


def unverified_timestamp(digest: bytes, bundle: bytes):
    b = json.loads(bundle)
    md = (b.get("messageSignature") or {}).get("messageDigest") or {}
    if md.get("algorithm") != "SHA2_256" or base64.b64decode(md.get("digest", "")) != digest:
        raise ValueError("the bundle is not over this quote.json")
    t = int(((b.get("verificationMaterial") or {}).get("tlogEntries") or [{}])[0].get("integratedTime"))
    return t, "UNVERIFIED (test stub)"


def vector_input(v):
    files = {}
    for r in v.get("records") or []:
        for p, val in r["files"].items():
            files[f"{r['dir']['cert_sha256']}/{r['dir']['quote_sha256']}/{p}"] = content(val)
    for h, val in (v.get("app_compose") or {}).items():
        files[f"app-compose/{h}.json"] = content(val)
    cfg = Config(
        verify_timestamp=unverified_timestamp,
        releases=[Release(r["tag"], content(r["docker_compose_release_yml"])) for r in v["approval"]["releases"]],
        os_images=[OsImage(i["name"], i["mrtd"], i["rtmr1"], i["rtmr2"]) for i in v["approval"]["os_images"]],
    )
    return MapStore(files), cfg


def load(name):
    return json.loads((VECTORS / name).read_text())


VECTOR_FILES = [] if MISSING else sorted(p.name for p in VECTORS.glob("*.json"))


@needs_e2ee
def test_vectors_present():
    assert len(VECTOR_FILES) >= 19


@needs_e2ee
@pytest.mark.parametrize("f", VECTOR_FILES)
def test_vector(f):
    v = load(f)
    if v.get("online"):
        pytest.skip("online vector")
    store, cfg = vector_input(v)
    res = verify_archived_cert(store, v["domain"], v["cert_sha256"], cfg)
    detail = "\n--\n".join("\n".join(f"{STEPS[i]} {s.outcome}: {s.detail}" for i, s in enumerate(r.steps)) for r in res.records)
    assert res.status == v["expect"]["status"], detail
    want_records = v["expect"].get("records") or []
    assert len(res.records) == len(want_records)
    for i, want in enumerate(want_records):
        d = v["records"][i]["dir"]
        got = next((r for r in res.records if r.cert_sha256 == d["cert_sha256"] and r.quote_sha256 == d["quote_sha256"]), None)
        assert got, f"record {i} not verified"
        assert got.outcome == want["outcome"], detail
        for k, name in enumerate(STEPS):
            assert got.steps[k].outcome == want["steps"][name], f"record {i} {name}: {got.steps[k].detail}"
        for fld, g in (("compose_hash", got.compose_hash), ("release", got.release), ("os_image", got.os_image)):
            if want.get(fld):
                assert g == want[fld], f"record {i} {fld}"
        if want.get("dcap_time"):
            assert iso(got.dcap_time) == want["dcap_time"], f"record {i} dcap_time"
        if want.get("timestamp"):
            assert iso(got.timestamp) == want["timestamp"], f"record {i} timestamp"
        if want.get("mr_config_version"):
            assert got.mr_config_version == want["mr_config_version"]


# 0g-pc-e2ee client/evidence TestArchiveNamesTheCVM: the CVM's identity, from the replayed log.
@needs_e2ee
@pytest.mark.parametrize(
    "vector,app_id,instance_id",
    [
        ("positive-staging-side-b.json", "62bf10ab42d908e263d7b291927932ac02813908", "c5dbd4a35b636065944983b73b93de6b175409ea"),
        ("positive-staging-side-c.json", "fd91232bc71f507da914e8fce70b9c7e3d291cd0", "6eda4d855e1d9e299d714ce0f02a70509b5fa7b4"),
        ("v5-event-log-edited.json", None, None),
    ],
)
def test_names_the_cvm(vector, app_id, instance_id):
    v = load(vector)
    store, cfg = vector_input(v)
    r = verify_archived_cert(store, v["domain"], v["cert_sha256"], cfg).records[0]
    assert r.app_id == app_id
    assert r.instance_id == instance_id


# A verifier that keeps its release list must not call a compose released after the list
# was read unreleased: it asks for a newer list first.
@needs_e2ee
def test_stand_in_reloads_a_stale_release_list():
    v = load("positive-mainnet-side-b.json")
    want = v["expect"]["records"][0]["release"]

    def run(reload):
        store, cfg = vector_input(v)
        full = cfg.releases
        stale = [r for r in full if r.label != want] + [Release("release-older", "services: {}\n")]
        cfg.releases = None
        cfg.load_releases = lambda: stale
        cfg.reload_releases = (lambda: reload(full, stale)) if reload else None
        return verify_archived_cert(store, v["domain"], v["cert_sha256"], cfg).records[0]

    found = run(lambda full, stale: full)
    assert found.steps[5].outcome == "pass", found.steps[5].detail
    assert found.release == want

    def down(full, stale):
        raise RuntimeError("GitHub is down")

    unreadable = run(down)
    assert unreadable.steps[5].outcome == "incomplete"
    assert "GitHub is down" in unreadable.steps[5].detail

    assert run(lambda full, stale: stale).steps[5].outcome == "fail"
    assert run(None).steps[5].outcome == "fail", "without reload_releases (archive mode) the list read is final"


# The live verifier's mainnet stand-in does not read the release list (not implemented):
# where the registry does not decide V6, the outcome is incomplete, never pass or fail.
@needs_e2ee
def test_stand_in_without_a_release_list_is_incomplete():
    v = load("positive-mainnet-side-b.json")
    store, cfg = vector_input(v)
    cfg.releases = None

    def not_implemented():
        raise NotImplementedError("reading the published release list is not implemented")

    cfg.load_releases = not_implemented
    r = verify_archived_cert(store, v["domain"], v["cert_sha256"], cfg).records[0]
    assert r.steps[5].outcome == "incomplete", r.steps[5].detail
    assert "not implemented" in r.steps[5].detail
    assert r.outcome == "incomplete"


# A collateral or timestamp file that is listed but cannot be read (here a dangling
# symlink) is one the check could not use: pcverify notes the read error and moves on to
# the next file (evidence/archive.go checkQuote, quoteTimestamp). It is not a finding
# against the record.
@needs_e2ee
def test_an_unreadable_file_is_passed_over(tmp_path):
    v = load("positive-staging-side-b.json")
    files, cfg = vector_input(v)
    for p, b in files.files.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_bytes(b)
    d = tmp_path / v["records"][0]["dir"]["cert_sha256"] / v["records"][0]["dir"]["quote_sha256"]
    (cap,) = (d / "collateral").iterdir()
    (stamp,) = (d / "timestamps").iterdir()

    def v2():
        r = verify_archived_cert(DirStore(str(tmp_path)), v["domain"], v["cert_sha256"], cfg).records[0]
        return r.steps[1]

    # Another, unreadable file next to each readable one: the readable one decides.
    (d / "collateral/00000000T000000Z.json").symlink_to(tmp_path / "nowhere")
    (d / "timestamps/00000000T000000Z.sigstore.json").symlink_to(tmp_path / "nowhere")
    s = v2()
    assert s.outcome == "pass", s.detail

    # Only the unreadable timestamp: V2 runs, without a time for the quote.
    stamp.unlink()
    s = v2()
    assert s.outcome == "incomplete", s.detail
    assert "00000000T000000Z.sigstore.json: could not be read" in s.detail

    # Only the unreadable capture: incomplete, not fail.
    cap.unlink()
    s = v2()
    assert s.outcome == "incomplete", s.detail
    assert s.detail == "00000000T000000Z.json: could not be read"


# A link in the archive is not a directory: pcverify reads the tree through os.DirFS,
# whose entries report a symlink as a symlink, so a linked record directory is not a
# record (evidence/archive.go VerifyArchivedCert skips entries that are not
# directories). Here the link points at a real record, which would otherwise be
# counted twice.
@needs_e2ee
def test_a_linked_record_directory_is_not_a_record(tmp_path):
    v = load("positive-staging-side-b.json")
    files, cfg = vector_input(v)
    for p, b in files.files.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_bytes(b)
    cert = tmp_path / v["records"][0]["dir"]["cert_sha256"]
    (cert / ("f" * 64)).symlink_to(cert / v["records"][0]["dir"]["quote_sha256"], target_is_directory=True)
    res = verify_archived_cert(DirStore(str(tmp_path)), v["domain"], v["cert_sha256"], cfg)
    assert [r.quote_sha256 for r in res.records] == [v["records"][0]["dir"]["quote_sha256"]]
