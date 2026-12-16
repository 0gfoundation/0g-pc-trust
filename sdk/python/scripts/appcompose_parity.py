"""Records pcverify's V6 verdict on each app-compose case in
tests/test_appcompose_parity.py, for its EXPECTED table, and says where this verifier
gives another.

Needs Go and a 0g-pc-e2ee checkout at web.yml's PCVERIFY_REF ($PC_E2EE_DIR, default
<repo>/.e2ee). The recorder runs from a directory it puts inside the checkout's client
module, and removes afterwards.

    uv run python scripts/appcompose_parity.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(here / "tests"))

from e2ee import E2EE_DIR, MISSING  # noqa: E402
from test_appcompose_parity import DIVERGES, EXPECTED, cases, releases, vector_app_compose, verdict  # noqa: E402

# checkCodeIdentityArchived's V6 past the registry and the release list's loading
# (client/evidence/archive.go), on an app-compose whose digest is the compose hash.
RECORDER = """package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

func main() {
	dir := os.Args[1]
	var releases []evidence.ExpectedCompose
	rels, _ := filepath.Glob(filepath.Join(dir, "releases", "*"))
	for _, p := range rels {
		b, _ := os.ReadFile(p)
		releases = append(releases, evidence.ExpectedCompose{Label: filepath.Base(p), Content: b})
	}
	names, _ := filepath.Glob(filepath.Join(dir, "cases", "*"))
	out := map[string]string{}
	for _, p := range names {
		raw, _ := os.ReadFile(p)
		ac, err := evidence.VerifyAppCompose(raw, sha256.Sum256(raw))
		v := ""
		switch {
		case errors.Is(err, evidence.ErrNoDockerCompose):
			v = "no docker-compose"
		case err != nil:
			v = "incomplete"
		default:
			if label, err := evidence.MatchCompose([]byte(ac.DockerComposeFile), releases); err != nil {
				v = "unreleased"
			} else {
				v = "release " + label
			}
		}
		out[filepath.Base(p)] = v
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
"""


def main():
    if MISSING:
        sys.exit(MISSING)
    raw, release_yml = vector_app_compose()
    all_cases = cases(raw)
    work = Path(tempfile.mkdtemp())
    rec = E2EE_DIR / "client" / "zz_appcompose_parity_recorder"
    try:
        (work / "cases").mkdir()
        (work / "releases").mkdir()
        for name, b in all_cases.items():
            (work / "cases" / name).write_bytes(b)
        rels = releases(release_yml)
        assert [r.label for r in rels] == sorted(r.label for r in rels), "MatchCompose tries them sorted"
        for r in rels:
            (work / "releases" / r.label).write_bytes(r.content)
        rec.mkdir()
        (rec / "main.go").write_text(RECORDER)
        env = dict(os.environ, GOFLAGS="-mod=readonly")
        res = subprocess.run(["go", "run", "./" + rec.name, str(work)], cwd=rec.parent, env=env,
                             capture_output=True, text=True, check=True)
        go = json.loads(res.stdout)
    finally:
        shutil.rmtree(rec, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)

    print("EXPECTED = {")
    for name in sorted(go):
        print(f"    {name!r}: {go[name]!r},")
    print("}")
    changed = sorted(n for n in go if EXPECTED.get(n) != go[n]) + sorted(set(EXPECTED) - set(go))
    differ = []
    for name in sorted(go):
        here_ = verdict(all_cases[name], release_yml)
        if here_ != go[name] and name not in DIVERGES:
            differ.append(f"{name}: pcverify {go[name]}, here {here_}")
    print(f"\n{len(go)} cases; {len(changed)} differ from EXPECTED: {changed}", file=sys.stderr)
    print(f"{len(differ)} disagree with this verifier outside DIVERGES:", *differ, sep="\n  ", file=sys.stderr)


if __name__ == "__main__":
    main()
