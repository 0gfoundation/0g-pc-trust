#!/usr/bin/env python3
"""What still stands between a built SDK package and its registry (sdk-publish.yml).

    check.py node DIST_DIR [--version X] [--publish]
    check.py python DIST_DIR [--version X] [--publish]

Reads the built files, not the sources: they are what a user gets. Prints each problem;
with --publish a problem fails the run, without it (a dry run) it is only listed."""

import argparse
import email
import io
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

NAMES = {"node": "@0gfoundation/0g-gateway-verify", "python": "0g-gateway-verify"}
REPOSITORY = "git+https://github.com/0gfoundation/0g-pc-trust.git"


def _one(dist: Path, pattern: str) -> Path:
    found = sorted(dist.glob(pattern))
    if len(found) != 1:
        raise SystemExit(f"{dist}: expected one {pattern}, found {[f.name for f in found]}")
    return found[0]


def _tar(path: Path) -> dict[str, bytes]:
    with tarfile.open(path, "r:gz") as t:
        # Everything is under one folder: package/ for npm, NAME-VERSION/ for an sdist.
        return {m.name.split("/", 1)[1]: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}


def _links(readme: str) -> list[str]:
    """Links that only work inside the repository: the registries' pages show the README."""
    targets = re.findall(r"\]\(([^)\s]+)", readme) + re.findall(r"^\[[^\]]+\]:\s*(\S+)", readme, re.M)
    return [t for t in targets if not re.match(r"https://|#|mailto:", t)]


def node(dist: Path) -> tuple[str, list[str]]:
    files = _tar(_one(dist, "*.tgz"))
    pkg = json.loads(files["package.json"])
    problems = []
    if pkg.get("name") != NAMES["node"]:
        problems.append(f"the package is named {pkg.get('name')!r}, not {NAMES['node']!r}")
    if pkg.get("private"):
        problems.append("package.json says private: true, so npm refuses it")
    if not pkg.get("license"):
        problems.append("package.json names no license")
    if not any(re.fullmatch(r"LICEN[CS]E(\..+)?", f) for f in files):
        problems.append("the package holds no LICENSE file")
    # npm compares it with the repository that signs in, and refuses anything else.
    if (pkg.get("repository") or {}).get("url") != REPOSITORY:
        problems.append(f"package.json's repository.url is not {REPOSITORY}")
    readme = files["README.md"].decode()
    problems += [f"README.md links to {t}, which does not work on npm's page" for t in _links(readme)]
    # Where the package is not installed, npx downloads and runs whatever has that name.
    problems += [f"README.md says npx {n}, which is somebody else's to register" for n in re.findall(r"\bnpx\s+([^\s`]+)", readme) if n != NAMES["node"]]
    return pkg.get("version", ""), problems


def python(dist: Path) -> tuple[str, list[str]]:
    with zipfile.ZipFile(_one(dist, "*.whl")) as z:
        wheel = z.read(next(n for n in z.namelist() if n.endswith(".dist-info/METADATA")))
    sdist = _tar(_one(dist, "*.tar.gz"))["PKG-INFO"]
    problems = []
    meta = email.message_from_file(io.TextIOWrapper(io.BytesIO(wheel), "utf-8"))
    if wheel != sdist:
        problems.append("the wheel and the sdist do not carry the same metadata")
    if meta["Name"] != NAMES["python"]:
        problems.append(f"the package is named {meta['Name']!r}, not {NAMES['python']!r}")
    private = [c for c in meta.get_all("Classifier", []) if c.startswith("Private ::")]
    if private:
        problems.append(f"pyproject.toml has the classifier {private[0]!r}, so PyPI refuses it")
    if not meta["License-Expression"]:
        problems.append("pyproject.toml names no license")
    if not meta.get_all("License-File"):
        problems.append("the package holds no LICENSE file")
    problems += [f"README.md links to {t}, which does not work on PyPI's page" for t in _links(meta.get_payload())]
    return meta["Version"] or "", problems


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("package", choices=("node", "python"))
    p.add_argument("dist", type=Path)
    p.add_argument("--version", help="the version this run was asked to publish")
    p.add_argument("--publish", action="store_true")
    a = p.parse_args(argv)
    version, problems = (node if a.package == "node" else python)(a.dist)
    if a.version is not None and a.version != version:
        # Also in a dry run: it would show another version than the one asked for.
        print(f"asked for {a.version}, but the package on this commit is {version}")
        return 1
    print(f"{NAMES[a.package]} {version}: " + ("ready to publish" if not problems else "not ready to publish"))
    for problem in problems:
        print(f"- {problem}")
    return 1 if problems and a.publish else 0


if __name__ == "__main__":
    sys.exit(main())
